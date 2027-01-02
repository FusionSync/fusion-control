/**
 * Bounded HTTP payload decompression helpers for `@fusionsync/gatekeeper`.
 *
 * Prevents zip-bomb / decompression-bomb memory exhaustion when inspecting
 * or scrubbing compressed upstream HTTP responses by enforcing a hard output
 * byte limit (default 16 MiB) and aborting immediately on overflow.
 */

import { PassThrough, Transform, type Readable, type TransformCallback } from 'node:stream';
import zlib from 'node:zlib';

export const DEFAULT_MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024; // 16 MiB

export class DecompressionLimitError extends Error {
  readonly code = 'gatekeeper/decompression-limit-exceeded';
  readonly maxBytes: number;

  constructor(maxBytes: number) {
    super(`Decompressed payload exceeded limit of ${maxBytes} bytes`);
    this.name = 'DecompressionLimitError';
    this.maxBytes = maxBytes;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class UnsupportedEncodingError extends Error {
  readonly code = 'gatekeeper/unsupported-encoding';
  readonly encoding: string;

  constructor(encoding: string) {
    super(`Unsupported content-encoding "${encoding}"`);
    this.name = 'UnsupportedEncodingError';
    this.encoding = encoding;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface BoundedDecompressOptions {
  /** Maximum allowed decompressed output size in bytes (default: 16 MiB). */
  readonly maxBytes?: number;
}

function resolveMaxBytes(rawMaxBytes?: number): number {
  const maxBytes = rawMaxBytes ?? DEFAULT_MAX_DECOMPRESSED_BYTES;
  if (!Number.isFinite(maxBytes) || maxBytes < 0 || maxBytes > DEFAULT_MAX_DECOMPRESSED_BYTES) {
    if (!Number.isFinite(maxBytes) || maxBytes < 0) {
      throw new RangeError(`maxBytes must be a non-negative finite number, got ${maxBytes}`);
    }
    throw new RangeError(
      `maxBytes cannot exceed hard limit of ${DEFAULT_MAX_DECOMPRESSED_BYTES} bytes, got ${maxBytes}`,
    );
  }
  return maxBytes;
}

function normalizeEncoding(
  raw: string | readonly string[] | undefined,
): 'identity' | 'gzip' | 'deflate' | 'br' {
  if (Array.isArray(raw)) {
    if (raw.length === 0) return 'identity';
    if (raw.length > 1) {
      throw new UnsupportedEncodingError(raw.join(', '));
    }
    raw = raw[0];
  }
  const cleaned = (typeof raw === 'string' ? raw : 'identity').trim().toLowerCase();
  if (!cleaned || cleaned === 'identity') return 'identity';
  if (cleaned === 'gzip' || cleaned === 'x-gzip') return 'gzip';
  if (cleaned === 'deflate') return 'deflate';
  if (cleaned === 'br') return 'br';
  throw new UnsupportedEncodingError(typeof raw === 'string' ? raw : '');
}

/**
 * Creates a Transform stream that enforces a strict cumulative byte limit.
 */
export function createByteLimitTransform(maxBytes = DEFAULT_MAX_DECOMPRESSED_BYTES): Transform {
  const limit = resolveMaxBytes(maxBytes);
  let total = 0;
  return new Transform({
    transform(chunk: Buffer | Uint8Array, _enc: BufferEncoding, cb: TransformCallback) {
      total += chunk.byteLength;
      if (total > limit) {
        cb(new DecompressionLimitError(limit));
        return;
      }
      cb(null, chunk);
    },
  });
}

/**
 * Creates a decompressor Transform stream for the given encoding (`identity`, `gzip`, `deflate`, `br`).
 * Rejects unsupported or chained encodings fail-closed and aborts immediately on overflow.
 */
export function createBoundedDecompressStream(
  contentEncoding: string | readonly string[] | undefined,
  options: BoundedDecompressOptions = {},
): Transform {
  const maxBytes = resolveMaxBytes(options.maxBytes);
  const encoding = normalizeEncoding(contentEncoding);
  const limiter = createByteLimitTransform(maxBytes);

  if (encoding === 'identity') {
    return limiter;
  }

  const decoder =
    encoding === 'gzip'
      ? zlib.createGunzip({ maxOutputLength: maxBytes + 1 })
      : encoding === 'deflate'
        ? zlib.createInflate({ maxOutputLength: maxBytes + 1 })
        : zlib.createBrotliDecompress({ maxOutputLength: maxBytes + 1 });

  let failed = false;
  let flushCb: TransformCallback | null = null;

  const combined = new Transform({
    transform(chunk, _enc, cb) {
      if (failed) {
        cb();
        return;
      }
      decoder.write(chunk, (err) => {
        if (failed) {
          cb();
          return;
        }
        cb(err ?? undefined);
      });
    },
    flush(cb) {
      if (failed) {
        cb();
        return;
      }
      flushCb = cb;
      decoder.end();
    },
  });

  const fail = (err: Error) => {
    if (failed) return;
    failed = true;
    const mapped =
      err instanceof DecompressionLimitError || (err as NodeJS.ErrnoException)?.code === 'ERR_BUFFER_TOO_LARGE'
        ? new DecompressionLimitError(maxBytes)
        : err;
    decoder.destroy();
    limiter.destroy();
    const pendingFlush = flushCb;
    flushCb = null;
    if (pendingFlush) {
      pendingFlush(mapped);
    } else {
      combined.destroy(mapped);
    }
  };

  decoder.on('error', fail);
  limiter.on('error', fail);
  decoder.pipe(limiter);
  limiter.on('data', (chunk: Buffer) => {
    if (!failed) combined.push(chunk);
  });
  limiter.on('end', () => {
    if (failed) return;
    const pendingFlush = flushCb;
    flushCb = null;
    if (pendingFlush) {
      pendingFlush();
    } else {
      combined.push(null);
    }
  });

  return combined;
}

/**
 * Pipes an upstream response stream through a bounded decompressor (hard 16 MiB cap),
 * immediately destroying the source stream on overflow to prevent zip-bomb OOM.
 */
export async function decompressUpstreamStream(
  source: Readable,
  contentEncoding: string | readonly string[] | undefined,
  options: BoundedDecompressOptions = {},
): Promise<Buffer> {
  const maxBytes = resolveMaxBytes(options.maxBytes);
  const decompressor = createBoundedDecompressStream(contentEncoding, { maxBytes });
  const sink = new PassThrough();

  return await new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const abortAll = (err: Error) => {
      if (settled) return;
      settled = true;
      source.destroy();
      decompressor.destroy();
      sink.destroy();
      reject(err);
    };

    source.on('error', abortAll);
    decompressor.on('error', abortAll);
    sink.on('error', abortAll);

    sink.on('data', (chunk: Buffer) => {
      if (settled) return;
      total += chunk.byteLength;
      if (total > maxBytes) {
        abortAll(new DecompressionLimitError(maxBytes));
        return;
      }
      chunks.push(chunk);
    });

    sink.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, total));
    });

    source.pipe(decompressor).pipe(sink);
  });
}

/**
 * Decompresses a buffered payload while strictly bounding output size (hard limit 16 MiB).
 * Rejects with `DecompressionLimitError` if decompressed bytes exceed `maxBytes`,
 * or `UnsupportedEncodingError` for unknown or chained encodings.
 */
export async function decompressBounded(
  input: Uint8Array | Buffer,
  contentEncoding: string | readonly string[] | undefined,
  options: BoundedDecompressOptions = {},
): Promise<Buffer> {
  const maxBytes = resolveMaxBytes(options.maxBytes);
  const encoding = normalizeEncoding(contentEncoding);
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);

  if (encoding === 'identity') {
    if (buf.byteLength > maxBytes) {
      throw new DecompressionLimitError(maxBytes);
    }
    return buf;
  }

  return await new Promise<Buffer>((resolve, reject) => {
    const decoder =
      encoding === 'gzip'
        ? zlib.createGunzip({ maxOutputLength: maxBytes + 1 })
        : encoding === 'deflate'
          ? zlib.createInflate({ maxOutputLength: maxBytes + 1 })
          : zlib.createBrotliDecompress({ maxOutputLength: maxBytes + 1 });

    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const finishError = (err: Error) => {
      if (settled) return;
      settled = true;
      decoder.destroy();
      const mapped =
        err instanceof DecompressionLimitError || (err as NodeJS.ErrnoException)?.code === 'ERR_BUFFER_TOO_LARGE'
          ? new DecompressionLimitError(maxBytes)
          : err;
      reject(mapped);
    };

    decoder.on('data', (chunk: Buffer) => {
      if (settled) return;
      total += chunk.byteLength;
      if (total > maxBytes) {
        finishError(new DecompressionLimitError(maxBytes));
        return;
      }
      chunks.push(chunk);
    });

    decoder.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, total));
    });

    decoder.on('error', finishError);
    decoder.end(buf);
  });
}
