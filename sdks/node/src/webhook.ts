import { createHmac, timingSafeEqual } from 'node:crypto';
import type { WebhookEvent, WebhookEventType } from './types.js';

export const WEBHOOK_HEADER_ID = 'X-Fusion-Webhook-Id';
export const WEBHOOK_HEADER_TIMESTAMP = 'X-Fusion-Webhook-Timestamp';
export const WEBHOOK_HEADER_SIGNATURE = 'X-Fusion-Webhook-Signature';

export const WEBHOOK_EVENT_TYPES: readonly WebhookEventType[] = [
  'node.registered',
  'node.online',
  'node.offline',
  'node.archived',
  'policy.changed',
  'connection.opened',
  'connection.closed',
  'webhook.test',
] as const;

export class WebhookVerificationError extends Error {
  readonly code: 'invalid_signature' | 'timestamp_skew' | 'invalid_payload';

  constructor(
    code: 'invalid_signature' | 'timestamp_skew' | 'invalid_payload',
    message: string,
  ) {
    super(message);
    this.name = 'WebhookVerificationError';
    this.code = code;
  }
}

export interface VerifyWebhookOptions {
  /** Maximum allowed clock skew in seconds (default 300s / 5 minutes; <= 0 disables skew check). */
  maxSkewSeconds?: number;
  /** Optional clock override in Unix seconds (primarily for unit tests). */
  nowSeconds?: () => number;
}

/**
 * Verifies inbound signed fusion-control webhooks using HMAC-SHA256.
 * Matches Go controlv1.HMACWebhookVerifier byte-for-byte:
 * signature = hex(HMAC-SHA256(secret, "<timestamp>.<body>")).
 */
export class HMACWebhookVerifier {
  private readonly secret: Buffer;
  private readonly maxSkewSeconds: number;
  private readonly nowSeconds: () => number;

  constructor(secret: string | Uint8Array, options: VerifyWebhookOptions = {}) {
    this.secret = typeof secret === 'string' ? Buffer.from(secret, 'utf8') : Buffer.from(secret);
    this.maxSkewSeconds = options.maxSkewSeconds ?? 300;
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  /** Computes the canonical lowercase hex HMAC-SHA256 signature for `<timestamp>.<body>`. */
  sign(timestamp: string, body: string | Uint8Array): string {
    const raw = typeof body === 'string' ? Buffer.from(body, 'utf8') : Buffer.from(body);
    return createHmac('sha256', this.secret)
      .update(timestamp, 'utf8')
      .update('.', 'utf8')
      .update(raw)
      .digest('hex');
  }

  /** Verifies timestamp freshness and HMAC-SHA256 signature and decodes WebhookEvent. */
  verify<TData = Record<string, unknown>>(
    id: string | undefined | null,
    timestamp: string | undefined | null,
    signature: string | undefined | null,
    body: string | Uint8Array,
  ): WebhookEvent<TData> {
    const ts = (timestamp ?? '').trim();
    const sig = (signature ?? '').trim();
    if (!ts || !sig) {
      throw new WebhookVerificationError('invalid_signature', 'missing webhook timestamp or signature');
    }
    if (!/^-?\d+$/.test(ts)) {
      throw new WebhookVerificationError('invalid_signature', 'invalid webhook timestamp');
    }
    const tsUnix = Number.parseInt(ts, 10);
    if (!Number.isFinite(tsUnix)) {
      throw new WebhookVerificationError('invalid_signature', 'invalid webhook timestamp');
    }
    if (this.maxSkewSeconds > 0) {
      const skew = Math.abs(this.nowSeconds() - tsUnix);
      if (skew > this.maxSkewSeconds) {
        throw new WebhookVerificationError(
          'timestamp_skew',
          'webhook timestamp outside allowed window',
        );
      }
    }

    const expected = this.sign(ts, body);
    const expectedBuf = Buffer.from(expected, 'utf8');
    const actualBuf = Buffer.from(sig, 'utf8');
    if (expectedBuf.length !== actualBuf.length || !timingSafeEqual(expectedBuf, actualBuf)) {
      throw new WebhookVerificationError('invalid_signature', 'invalid webhook signature');
    }

    const text = typeof body === 'string' ? body : Buffer.from(body).toString('utf8');
    let parsed: WebhookEvent<TData>;
    try {
      parsed = JSON.parse(text) as WebhookEvent<TData>;
    } catch (err) {
      throw new WebhookVerificationError(
        'invalid_payload',
        `failed to decode webhook event: ${(err as Error).message}`,
      );
    }
    if (!parsed.id && id) {
      parsed.id = id;
    }
    return parsed;
  }

  /** Convenience helper that extracts X-Fusion-Webhook-* headers from a Headers or plain header map. */
  verifyHeaders<TData = Record<string, unknown>>(
    headers: Headers | Record<string, string | string[] | undefined>,
    body: string | Uint8Array,
  ): WebhookEvent<TData> {
    const getHeader = (name: string): string | undefined => {
      if (headers instanceof Headers) {
        return headers.get(name) ?? undefined;
      }
      const lower = name.toLowerCase();
      for (const [k, v] of Object.entries(headers)) {
        if (k.toLowerCase() === lower) {
          return Array.isArray(v) ? v[0] : v;
        }
      }
      return undefined;
    };

    return this.verify<TData>(
      getHeader(WEBHOOK_HEADER_ID),
      getHeader(WEBHOOK_HEADER_TIMESTAMP),
      getHeader(WEBHOOK_HEADER_SIGNATURE),
      body,
    );
  }
}
