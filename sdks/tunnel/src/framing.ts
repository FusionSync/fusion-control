/**
 * Bounded length-prefixed JSON control framing & buffered stream readers.
 *
 * Ensures coalesced chunks (handshake header + immediate payload bytes) and
 * fragmented chunks (handshake split across multiple reads) are both handled
 * losslessly with strict maximum frame size enforcement (16 KiB).
 */

import type net from 'node:net';

import {
  DEFAULT_HANDSHAKE_TIMEOUT_MS,
  MAX_CONTROL_FRAME_BYTES,
  type TunnelChannel,
} from './types.js';

export class ControlFrameError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'ControlFrameError';
    this.code = code;
  }
}

/**
 * Encodes a JSON-serializable control object as a 4-byte big-endian length prefix
 * followed by UTF-8 JSON bytes. Enforces `MAX_CONTROL_FRAME_BYTES` (16 KiB).
 */
export function encodeControlFrame(payload: unknown, maxBytes = MAX_CONTROL_FRAME_BYTES): Uint8Array {
  const jsonBytes = Buffer.from(JSON.stringify(payload), 'utf8');
  if (jsonBytes.byteLength === 0 || jsonBytes.byteLength > maxBytes) {
    throw new ControlFrameError(
      'tunnel/frame-too-large',
      `Control frame size ${jsonBytes.byteLength} exceeds maximum ${maxBytes} bytes`,
    );
  }
  const frame = Buffer.allocUnsafe(4 + jsonBytes.byteLength);
  frame.writeUInt32BE(jsonBytes.byteLength, 0);
  jsonBytes.copy(frame, 4);
  return frame;
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  if (!timeoutMs || timeoutMs <= 0) return promise;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new ControlFrameError('tunnel/handshake-timeout', `${label} timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        timer.unref?.();
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Buffered reader over a `TunnelChannel` that supports exact byte reads and
 * length-prefixed JSON control frame reads without losing trailing payload bytes.
 */
export class BufferedChannelReader {
  private readonly channel: TunnelChannel;
  private buffer: Buffer = Buffer.alloc(0);
  private eof = false;

  constructor(channel: TunnelChannel) {
    this.channel = channel;
  }

  /** Returns any already-buffered bytes that arrived after the handshake frame and clears the buffer. */
  drainBuffered(): Uint8Array | null {
    if (this.buffer.byteLength === 0) return null;
    const out = this.buffer;
    this.buffer = Buffer.alloc(0);
    return out;
  }

  /** Reads the next available chunk (draining buffered leftovers first). */
  async readChunk(): Promise<Uint8Array | null> {
    const leftover = this.drainBuffered();
    if (leftover) return leftover;
    if (this.eof) return null;
    const chunk = await this.channel.read();
    if (chunk === null) {
      this.eof = true;
      return null;
    }
    return chunk;
  }

  /** Reads exactly `n` bytes from the channel, throwing on premature EOF. */
  async readExact(n: number): Promise<Buffer> {
    if (n === 0) return Buffer.alloc(0);
    while (this.buffer.byteLength < n) {
      if (this.eof) {
        throw new ControlFrameError('tunnel/unexpected-eof', `Unexpected EOF reading ${n} bytes`);
      }
      const chunk = await this.channel.read();
      if (chunk === null) {
        this.eof = true;
        throw new ControlFrameError('tunnel/unexpected-eof', `Unexpected EOF reading ${n} bytes`);
      }
      if (chunk.byteLength > 0) {
        this.buffer = this.buffer.byteLength === 0
          ? Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength)
          : Buffer.concat([this.buffer, chunk]);
      }
    }
    const result = this.buffer.subarray(0, n);
    this.buffer = this.buffer.subarray(n);
    return Buffer.from(result);
  }

  /** Reads one bounded length-prefixed JSON object frame. */
  async readJsonFrame<T = Record<string, unknown>>(
    options?: { readonly maxBytes?: number; readonly timeoutMs?: number },
  ): Promise<T> {
    const maxBytes = options?.maxBytes ?? MAX_CONTROL_FRAME_BYTES;
    const timeoutMs = options?.timeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;

    const readFrame = async (): Promise<T> => {
      const lenBuf = await this.readExact(4);
      const length = lenBuf.readUInt32BE(0);
      if (length === 0 || length > maxBytes) {
        throw new ControlFrameError(
          'tunnel/frame-too-large',
          `Control frame length ${length} outside allowed bounds (1..${maxBytes})`,
        );
      }
      const body = await this.readExact(length);
      let parsed: unknown;
      try {
        parsed = JSON.parse(body.toString('utf8'));
      } catch (err) {
        throw new ControlFrameError(
          'tunnel/invalid-frame-json',
          `Malformed control frame JSON: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new ControlFrameError('tunnel/invalid-frame-json', 'Control frame must be a JSON object');
      }
      return parsed as T;
    };

    return withTimeout(readFrame(), timeoutMs, 'Control frame read');
  }
}

/**
 * Buffered exact-byte reader for a `net.Socket` during protocol handshakes (e.g. SOCKS5).
 * Detaches its listeners cleanly via `detach()` and returns any trailing pipelined bytes.
 */
export class BufferedSocketReader {
  private readonly socket: net.Socket;
  private chunks: Buffer[] = [];
  private bufferedBytes = 0;
  private closed = false;
  private error: Error | null = null;
  private waiter: (() => void) | null = null;
  private detached = false;

  private readonly onData = (chunk: Buffer) => {
    this.chunks.push(chunk);
    this.bufferedBytes += chunk.byteLength;
    this.socket.pause();
    this.wake();
  };

  private readonly onEnd = () => {
    this.closed = true;
    this.wake();
  };

  private readonly onClose = () => {
    this.closed = true;
    this.wake();
  };

  private readonly onError = (err: Error) => {
    this.error = err;
    this.closed = true;
    this.wake();
  };

  constructor(socket: net.Socket) {
    this.socket = socket;
    this.socket.on('data', this.onData);
    this.socket.on('end', this.onEnd);
    this.socket.on('close', this.onClose);
    this.socket.on('error', this.onError);
  }

  private wake(): void {
    const fn = this.waiter;
    this.waiter = null;
    fn?.();
  }

  async readExact(n: number, timeoutMs = DEFAULT_HANDSHAKE_TIMEOUT_MS): Promise<Buffer> {
    if (n === 0) return Buffer.alloc(0);

    const doRead = async (): Promise<Buffer> => {
      while (this.bufferedBytes < n) {
        if (this.error) throw this.error;
        if (this.closed) {
          throw new ControlFrameError('tunnel/socket-eof', `Socket closed before reading ${n} bytes`);
        }
        this.socket.resume();
        await new Promise<void>((resolve) => {
          this.waiter = resolve;
        });
      }

      const merged = this.chunks.length === 1 ? this.chunks[0]! : Buffer.concat(this.chunks, this.bufferedBytes);
      const out = Buffer.from(merged.subarray(0, n));
      const rest = merged.subarray(n);
      this.chunks = rest.byteLength > 0 ? [Buffer.from(rest)] : [];
      this.bufferedBytes = rest.byteLength;
      return out;
    };

    return withTimeout(doRead(), timeoutMs, 'Socket handshake read');
  }

  /** Detaches handshake listeners, pauses the socket, and returns any trailing buffered bytes. */
  detach(): Buffer | null {
    if (!this.detached) {
      this.detached = true;
      this.socket.pause();
      this.socket.off('data', this.onData);
      this.socket.off('end', this.onEnd);
      this.socket.off('close', this.onClose);
      this.socket.off('error', this.onError);
      this.wake();
    }
    if (this.bufferedBytes === 0) return null;
    const leftover = this.chunks.length === 1 ? this.chunks[0]! : Buffer.concat(this.chunks, this.bufferedBytes);
    this.chunks = [];
    this.bufferedBytes = 0;
    return leftover;
  }
}
