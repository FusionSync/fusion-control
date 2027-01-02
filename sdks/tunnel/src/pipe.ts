/**
 * Full-duplex streaming pipe between a Node.js `net.Socket` and a DeviceNet `TunnelChannel`.
 *
 * Guarantees:
 *   - Proper TCP/channel half-close (`FIN`) propagation in both directions.
 *   - Backpressure in both directions (pauses `net.Socket` during `channel.write`, waits
 *     for `'drain'` when `socket.write` returns `false`).
 *   - Lossless flushing of any leftover bytes captured after the handshake frame.
 *   - Optional idle timeout reset on data activity in either direction.
 *   - Instant deterministic teardown via `AbortSignal` (for `< 1s` revocation enforcement).
 */

import type net from 'node:net';

import type { BufferedChannelReader } from './framing.js';
import type { TunnelChannel } from './types.js';

export interface PipeOptions {
  /** Reader holding any trailing bytes after the channel handshake. */
  readonly channelReader?: BufferedChannelReader;
  /** Any trailing bytes already read from the socket after a local handshake (e.g. SOCKS5). */
  readonly initialSocketBytes?: Uint8Array | null;
  /** Optional idle timeout in milliseconds; closes both ends when no data flows. */
  readonly idleTimeoutMs?: number;
  /** Optional abort signal for immediate live revocation teardown. */
  readonly signal?: AbortSignal;
}

export interface PipeStats {
  readonly bytesFromSocket: number;
  readonly bytesFromChannel: number;
  readonly durationMs: number;
  readonly aborted: boolean;
  readonly closeReason: string;
}

function writeToSocket(socket: net.Socket, chunk: Uint8Array, signal: AbortSignal): Promise<void> {
  if (signal.aborted || socket.destroyed || !socket.writable) {
    return Promise.reject(new Error('socket closed'));
  }
  return new Promise<void>((resolve, reject) => {
    const cleanup = () => {
      socket.off('drain', onDrain);
      socket.off('error', onErr);
      socket.off('close', onClose);
      signal.removeEventListener('abort', onAbort);
    };
    const onDrain = () => {
      cleanup();
      resolve();
    };
    const onErr = (err: Error) => {
      cleanup();
      reject(err);
    };
    const onClose = () => {
      cleanup();
      reject(new Error('socket closed while draining'));
    };
    const onAbort = () => {
      cleanup();
      reject(new Error('pipe aborted'));
    };

    const ok = socket.write(chunk);
    if (ok) {
      resolve();
      return;
    }
    socket.once('drain', onDrain);
    socket.once('error', onErr);
    socket.once('close', onClose);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

export async function pipeSocketAndChannel(
  socket: net.Socket,
  channel: TunnelChannel,
  options: PipeOptions = {},
): Promise<PipeStats> {
  const startedAt = Date.now();
  const internalAbort = new AbortController();
  let aborted = false;
  let closeReason = 'normal';
  let bytesFromSocket = 0;
  let bytesFromChannel = 0;

  let idleTimer: ReturnType<typeof setTimeout> | undefined;
  const resetIdleTimer = () => {
    if (!options.idleTimeoutMs || options.idleTimeoutMs <= 0) return;
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      triggerAbort('idle_timeout');
    }, options.idleTimeoutMs);
    idleTimer.unref?.();
  };

  const triggerAbort = (reason: string, err?: Error) => {
    if (aborted) return;
    aborted = true;
    closeReason = reason;
    internalAbort.abort(err ?? new Error(reason));
    try {
      if (!socket.destroyed) {
        // Destroy without passing an Error so detached sockets never emit unhandled 'error' events.
        socket.destroy();
      }
    } catch {
      // ignore socket teardown error
    }
    try {
      channel.abort(err ?? new Error(reason));
    } catch {
      // ignore channel abort error
    }
  };

  const onExternalAbort = () => {
    const reason =
      typeof options.signal?.reason === 'string'
        ? options.signal.reason
        : options.signal?.reason instanceof Error
          ? options.signal.reason.message
          : 'revoked';
    triggerAbort(reason, new Error(reason));
  };

  if (options.signal?.aborted) {
    onExternalAbort();
    return {
      bytesFromSocket: 0,
      bytesFromChannel: 0,
      durationMs: 0,
      aborted: true,
      closeReason,
    };
  }
  options.signal?.addEventListener('abort', onExternalAbort, { once: true });
  resetIdleTimer();

  // Direction 1: channel -> socket
  const channelToSocket = (async () => {
    try {
      for (;;) {
        if (internalAbort.signal.aborted) break;
        const chunk = options.channelReader
          ? await options.channelReader.readChunk()
          : await channel.read();
        if (chunk === null) {
          // Propagate half-close FIN to local TCP socket
          if (!socket.destroyed && socket.writable) {
            socket.end();
          }
          break;
        }
        if (chunk.byteLength > 0) {
          bytesFromChannel += chunk.byteLength;
          resetIdleTimer();
          await writeToSocket(socket, chunk, internalAbort.signal);
        }
      }
    } catch (err) {
      if (!internalAbort.signal.aborted) {
        triggerAbort('channel_read_error', err instanceof Error ? err : new Error(String(err)));
      }
    }
  })();

  // Direction 2: socket -> channel (with backpressure via pause/resume)
  const socketToChannel = new Promise<void>((resolve) => {
    let writing = false;
    let ended = false;
    let finished = false;
    const queue: Uint8Array[] = [];

    if (options.initialSocketBytes && options.initialSocketBytes.byteLength > 0) {
      queue.push(options.initialSocketBytes);
    }

    const done = () => {
      if (finished) return;
      finished = true;
      socket.off('data', onData);
      socket.off('end', onEnd);
      socket.off('error', onError);
      socket.off('close', onClose);
      internalAbort.signal.removeEventListener('abort', onAbort);
      // Keep a silent error sink if the socket is still alive during teardown.
      if (!socket.destroyed && socket.listenerCount('error') === 0) {
        socket.on('error', () => {});
      }
      resolve();
    };

    const flush = async () => {
      if (writing || finished) return;
      writing = true;
      try {
        while (queue.length > 0 && !internalAbort.signal.aborted) {
          const chunk = queue.shift()!;
          bytesFromSocket += chunk.byteLength;
          resetIdleTimer();
          await channel.write(chunk);
        }
        if (internalAbort.signal.aborted) {
          done();
          return;
        }
        if (ended) {
          try {
            await channel.closeWrite();
          } catch {
            // channel may already be closing/aborted
          }
          done();
          return;
        }
        if (!socket.destroyed) {
          socket.resume();
        }
      } catch (err) {
        if (!internalAbort.signal.aborted) {
          triggerAbort('channel_write_error', err instanceof Error ? err : new Error(String(err)));
        }
        done();
      } finally {
        writing = false;
      }
    };

    const onData = (chunk: Buffer) => {
      if (internalAbort.signal.aborted || finished) return;
      socket.pause();
      queue.push(chunk);
      void flush();
    };

    const onEnd = () => {
      ended = true;
      void flush();
    };

    const onError = (err: Error) => {
      if (!internalAbort.signal.aborted) {
        triggerAbort('socket_error', err);
      }
      done();
    };

    const onClose = (hadError: boolean) => {
      if (hadError && !internalAbort.signal.aborted) {
        triggerAbort('socket_closed_with_error');
      } else if (!ended) {
        ended = true;
        void flush();
        return;
      }
      done();
    };

    const onAbort = () => {
      done();
    };

    socket.on('data', onData);
    socket.on('end', onEnd);
    socket.on('error', onError);
    socket.on('close', onClose);
    internalAbort.signal.addEventListener('abort', onAbort, { once: true });

    if (queue.length > 0) {
      socket.pause();
      void flush();
    } else if (socket.readableEnded) {
      ended = true;
      void flush();
    } else if (!socket.destroyed) {
      socket.resume();
    }
  });

  await Promise.all([channelToSocket, socketToChannel]);

  if (idleTimer) clearTimeout(idleTimer);
  options.signal?.removeEventListener('abort', onExternalAbort);

  if (!aborted) {
    try {
      await channel.close();
    } catch {
      // ignore normal close race
    }
    if (!socket.destroyed) {
      socket.end();
    }
  }

  return {
    bytesFromSocket,
    bytesFromChannel,
    durationMs: Date.now() - startedAt,
    aborted,
    closeReason,
  };
}
