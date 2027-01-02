/**
 * Strict HTTP/WS request URL normalization for `@fusionsync/gatekeeper`.
 *
 * Fail-closed rejection of:
 *   - non-leading-slash paths
 *   - protocol-relative URLs (`//host/...` or decoded `//`)
 *   - URL fragments (`#...` or percent-encoded `%23`)
 *   - malformed percent-encodings
 *   - NUL bytes, backslashes, and ASCII control characters
 *   - `.` and `..` dot segments (raw or percent-decoded)
 *
 * Interior duplicate slashes (e.g., `/api//v1///items`) and percent-encoded
 * unreserved characters (e.g., `/api/%61dmin`) are collapsed/decoded so the
 * returned `pathname` and `normalizedPath` match what upstream servers route.
 */

export type SafeRequestUrlResult =
  | {
      readonly ok: true;
      readonly pathname: string;
      readonly searchParams: URLSearchParams;
      readonly normalizedPath: string;
    }
  | {
      readonly ok: false;
      readonly status: 400;
      readonly reason: string;
    };

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

/**
 * Validates and canonicalizes an inbound HTTP/WS request path.
 * Always use `result.normalizedPath` (never raw `req.url`) when forwarding upstream.
 */
export function parseSafeRequestUrl(rawPath: string): SafeRequestUrlResult {
  if (typeof rawPath !== 'string' || !rawPath || !rawPath.startsWith('/')) {
    return { ok: false, status: 400, reason: 'Request path must start with "/"' };
  }
  if (rawPath.startsWith('//') || rawPath.startsWith('/\\')) {
    return { ok: false, status: 400, reason: 'Protocol-relative URL paths are forbidden' };
  }
  if (rawPath.includes('#')) {
    return { ok: false, status: 400, reason: 'URL fragments "#" are forbidden in request paths' };
  }
  if (CONTROL_CHAR_RE.test(rawPath)) {
    return { ok: false, status: 400, reason: 'Control characters are forbidden in URL path' };
  }

  const qIndex = rawPath.indexOf('?');
  const rawPathname = qIndex >= 0 ? rawPath.slice(0, qIndex) : rawPath;
  const rawSearch = qIndex >= 0 ? rawPath.slice(qIndex) : '';

  const rawSegments = rawPathname.split('/');
  if (rawSegments.some((seg) => seg === '.' || seg === '..')) {
    return { ok: false, status: 400, reason: 'Dot path segments "." and ".." are forbidden in URL path' };
  }

  let decodedPathname: string;
  try {
    decodedPathname = decodeURIComponent(rawPathname);
  } catch {
    return { ok: false, status: 400, reason: 'Malformed percent-encoding in URL path' };
  }

  if (
    decodedPathname.includes('%')
    || decodedPathname.includes('\0')
    || decodedPathname.includes('\\')
    || decodedPathname.includes('#')
    || CONTROL_CHAR_RE.test(decodedPathname)
  ) {
    return { ok: false, status: 400, reason: 'Illegal or double-encoded character in decoded URL path' };
  }
  if (decodedPathname.startsWith('//')) {
    return { ok: false, status: 400, reason: 'Protocol-relative URL paths are forbidden' };
  }

  const decodedSegments = decodedPathname.split('/');
  if (decodedSegments.some((seg) => seg === '.' || seg === '..')) {
    return { ok: false, status: 400, reason: 'Dot path segments "." and ".." are forbidden in decoded URL path' };
  }

  // Collapse interior duplicate slashes (e.g. /api//v1///items -> /api/v1/items).
  const collapsedPathname = decodedPathname.replace(/\/{2,}/g, '/');

  try {
    const parsed = new URL(`${collapsedPathname}${rawSearch}`, 'http://gatekeeper.local');
    if (parsed.origin !== 'http://gatekeeper.local' || parsed.hash) {
      return { ok: false, status: 400, reason: 'Normalized URL escaped local origin or contained fragment' };
    }
    const normalizedPathname = parsed.pathname.replace(/\/{2,}/g, '/');
    return {
      ok: true,
      pathname: normalizedPathname,
      searchParams: parsed.searchParams,
      normalizedPath: `${normalizedPathname}${parsed.search}`,
    };
  } catch {
    return { ok: false, status: 400, reason: 'Invalid URL' };
  }
}

/**
 * Resolves a validated request path against an upstream base URL, guaranteeing
 * that the forwarded request uses ONLY the canonical normalized path (never raw `req.url`)
 * and cannot escape the upstream base origin.
 */
export function buildNormalizedUpstreamUrl(
  upstreamBaseUrl: string,
  rawPath: string,
):
  | { readonly ok: true; readonly url: URL; readonly normalizedPath: string }
  | { readonly ok: false; readonly status: 400; readonly reason: string } {
  const parsed = parseSafeRequestUrl(rawPath);
  if (!parsed.ok) {
    return parsed;
  }

  let base: URL;
  try {
    base = new URL(upstreamBaseUrl);
  } catch {
    return { ok: false, status: 400, reason: 'Invalid upstream base URL' };
  }

  const basePath = base.pathname.replace(/\/+$/, '');
  const qIdx = parsed.normalizedPath.indexOf('?');
  const normPathname = qIdx >= 0 ? parsed.normalizedPath.slice(0, qIdx) : parsed.normalizedPath;
  const normSearch = qIdx >= 0 ? parsed.normalizedPath.slice(qIdx) : '';
  const combinedPathname = `${basePath}${normPathname}`.replace(/\/{2,}/g, '/');
  const target = new URL(`${combinedPathname}${normSearch}`, base.origin);
  if (target.origin !== base.origin || target.hash) {
    return { ok: false, status: 400, reason: 'Resolved upstream URL escaped upstream origin' };
  }

  return {
    ok: true,
    url: target,
    normalizedPath: parsed.normalizedPath,
  };
}
