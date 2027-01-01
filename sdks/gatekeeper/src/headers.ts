/**
 * Inbound and outbound HTTP header scrubbing utilities for `@fusionsync/gatekeeper`.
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
  return out;
}
