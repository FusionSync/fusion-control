/**
 * Inbound and outbound HTTP header validation and scrubbing utilities for `@fusionsync/gatekeeper`.
 */

export type HeaderMap = Record<string, string | string[] | undefined>;

export const DEFAULT_STRIP_OUTBOUND_HEADERS: ReadonlySet<string> = new Set([
  'set-cookie',
  'set-cookie2',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'upgrade',
]);

export const DEFAULT_STRIP_INBOUND_HEADERS: ReadonlySet<string> = new Set([
  'host',
  'origin',
  'cookie',
  'authorization',
  'accept-encoding',
  'sec-fetch-site',
  'sec-fetch-mode',
  'sec-fetch-dest',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'upgrade',
  'proxy-authorization',
  'te',
  'trailer',
  'x-fusion-token',
  'x-fusion-role',
  'x-fusion-user-id',
  'x-fusion-peer-id',
  'x-fusion-allowed-roots',
  'x-fusion-allowed-workspaces',
  'x-fusion-allowed-sessions',
  'x-fusion-disable-terminal',
  'x-fusion-allow-terminal',
  'x-fusion-scope',
  'x-fusion-scope-signature',
  'x-fusion-internal-token',
]);

/**
 * Security-sensitive HTTP headers that MUST NOT carry duplicate keys, multi-element
 * `string[]` arrays, or comma-joined multiple values.
 */
export const DEFAULT_SENSITIVE_SINGLE_VALUE_HEADERS: ReadonlySet<string> = new Set([
  'host',
  'content-length',
  'transfer-encoding',
  'authorization',
  'content-encoding',
  'x-fusion-token',
  'x-fusion-policy-ticket',
  'x-policy-ticket',
  'x-fusion-internal-token',
]);

const HEADER_INJECTION_RE = /[\r\n\0]/;
const CONTENT_LENGTH_RE = /^\d+$/;

export type HeaderValidationResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly status: number;
      readonly code: string;
      readonly message: string;
      readonly header?: string;
    };

export function firstHeader(headers: HeaderMap, name: string): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== lower) continue;
    if (typeof v === 'string') return v;
    if (Array.isArray(v) && v.length > 0) return v[0];
  }
  return undefined;
}

/**
 * Extracts all raw values for a header name across case-insensitive keys.
 */
export function getAllHeaderValues(headers: HeaderMap, name: string): string[] {
  const lower = name.toLowerCase();
  const out: string[] = [];
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== lower || v === undefined) continue;
    if (Array.isArray(v)) {
      for (const item of v) {
        out.push(item);
      }
    } else {
      out.push(v);
    }
  }
  return out;
}

/**
 * Returns a single trimmed value for `name`, throwing if the header appears more
 * than once, is an array with >1 elements, contains comma-joined duplicates, or
 * carries CRLF/NUL characters.
 */
export function strictSingleHeader(headers: HeaderMap, name: string): string | undefined {
  const values = getAllHeaderValues(headers, name);
  if (values.length === 0) return undefined;
  if (values.length > 1) {
    throw new Error(`Duplicate security-sensitive header "${name.toLowerCase()}" is forbidden`);
  }
  const value = values[0]!;
  if (HEADER_INJECTION_RE.test(value)) {
    throw new Error(`Header "${name.toLowerCase()}" contains illegal control characters`);
  }
  if (value.includes(',')) {
    throw new Error(`Multi-value comma-joined header "${name.toLowerCase()}" is forbidden`);
  }
  return value.trim();
}

/**
 * Strictly validates security-sensitive HTTP headers against multi-value smuggling,
 * case-variant duplicate keys, comma-joined duplicates, CL+TE conflicts, and header injection.
 */
export function validateSensitiveHeaders(
  headers: HeaderMap | undefined,
  extraSensitiveHeaders?: Iterable<string>,
): HeaderValidationResult {
  if (!headers) return { ok: true };

  const sensitive = new Set<string>(DEFAULT_SENSITIVE_SINGLE_VALUE_HEADERS);
  if (extraSensitiveHeaders) {
    for (const h of extraSensitiveHeaders) {
      const cleaned = h.trim().toLowerCase();
      if (cleaned) sensitive.add(cleaned);
    }
  }

  const seenKeyCount = new Map<string, number>();
  const singleValues = new Map<string, string>();

  for (const [rawKey, rawVal] of Object.entries(headers)) {
    if (rawVal === undefined) continue;
    const key = rawKey.toLowerCase();

    if (HEADER_INJECTION_RE.test(rawKey)) {
      return {
        ok: false,
        status: 400,
        code: 'gatekeeper/invalid-headers',
        message: 'Header name contains illegal control characters',
        header: key,
      };
    }

    const items = Array.isArray(rawVal) ? rawVal : [rawVal];
    for (const item of items) {
      if (typeof item !== 'string' || HEADER_INJECTION_RE.test(item)) {
        return {
          ok: false,
          status: 400,
          code: 'gatekeeper/invalid-headers',
          message: `Header "${key}" contains illegal control characters`,
          header: key,
        };
      }
    }

    const prevCount = seenKeyCount.get(key) ?? 0;
    seenKeyCount.set(key, prevCount + 1);

    if (!sensitive.has(key)) continue;

    if (prevCount > 0 || items.length > 1) {
      return {
        ok: false,
        status: 400,
        code: 'gatekeeper/invalid-headers',
        message: `Duplicate or multi-value security-sensitive header "${key}" is forbidden`,
        header: key,
      };
    }

    if (items.length === 0) continue;
    const trimmed = items[0]!.trim();

    // Reject comma-joined duplicate values on sensitive headers.
    if (trimmed.includes(',')) {
      return {
        ok: false,
        status: 400,
        code: 'gatekeeper/invalid-headers',
        message: `Comma-joined multi-value header "${key}" is forbidden`,
        header: key,
      };
    }

    if (key === 'content-length' && !CONTENT_LENGTH_RE.test(trimmed)) {
      return {
        ok: false,
        status: 400,
        code: 'gatekeeper/invalid-headers',
        message: 'Invalid Content-Length header value',
        header: 'content-length',
      };
    }

    singleValues.set(key, trimmed);
  }

  // Reject simultaneous Content-Length and Transfer-Encoding (HTTP request smuggling).
  if (singleValues.has('content-length') && singleValues.has('transfer-encoding')) {
    return {
      ok: false,
      status: 400,
      code: 'gatekeeper/invalid-headers',
      message: 'Conflicting Content-Length and Transfer-Encoding headers are forbidden',
      header: 'transfer-encoding',
    };
  }

  return { ok: true };
}

/**
 * Rejects inbound HTTP requests carrying any `Content-Encoding` other than `identity`
 * with HTTP 415 Unsupported Media Type.
 */
export function validateInboundContentEncoding(
  headers: HeaderMap | undefined,
): HeaderValidationResult {
  if (!headers) return { ok: true };
  const values = getAllHeaderValues(headers, 'content-encoding');
  if (values.length === 0) return { ok: true };

  for (const raw of values) {
    const tokens = raw
      .split(',')
      .map((part) => part.trim().toLowerCase())
      .filter((part) => part.length > 0);
    for (const token of tokens) {
      if (token !== 'identity') {
        return {
          ok: false,
          status: 415,
          code: 'gatekeeper/unsupported-media-type',
          message: `Inbound Content-Encoding "${token}" is not supported; only "identity" is accepted`,
          header: 'content-encoding',
        };
      }
    }
  }
  return { ok: true };
}

/**
 * Removes sensitive and hop-by-hop headers (such as `set-cookie` and `transfer-encoding`)
 * from upstream HTTP responses before returning them to callers.
 */
export function scrubOutboundHeaders(
  headers: HeaderMap,
  extraStripHeaders?: Iterable<string>,
): Record<string, string | string[]> {
  const extra = extraStripHeaders
    ? new Set(Array.from(extraStripHeaders, (h) => h.toLowerCase()))
    : undefined;
  const out: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    const lower = k.toLowerCase();
    if (DEFAULT_STRIP_OUTBOUND_HEADERS.has(lower) || extra?.has(lower)) continue;
    out[lower] = v;
  }
  return out;
}

/**
 * Removes hop-by-hop, browser fetch-metadata, cookie/authorization, and PEP control
 * headers from inbound requests before forwarding to a local upstream service.
 * Forces `accept-encoding: identity` on every forwarded upstream request.
 */
export function scrubInboundHeaders(
  headers: HeaderMap,
  extraStripHeaders?: Iterable<string>,
): Record<string, string | string[]> {
  const extra = extraStripHeaders
    ? new Set(Array.from(extraStripHeaders, (h) => h.toLowerCase()))
    : undefined;
  const out: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    const lower = k.toLowerCase();
    if (DEFAULT_STRIP_INBOUND_HEADERS.has(lower) || extra?.has(lower)) continue;
    out[lower] = v;
  }
  // Always request uncompressed responses from upstream targets.
  out['accept-encoding'] = 'identity';
  return out;
}
