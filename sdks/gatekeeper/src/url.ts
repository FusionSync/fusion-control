/**
 * Strict HTTP/WS request URL normalization for `@fusionsync/gatekeeper`.
 *
 * Fail-closed rejection of:
 *   - non-leading-slash paths
 *   - protocol-relative URLs (`//host/...` or decoded `//`)
 *   - URL fragments (`#...`)
 *   - malformed percent-encodings
 *   - NUL bytes, backslashes, and ASCII control characters
 *   - `.` and `..` dot segments (raw or percent-decoded)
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
      readonly reason: string;
    };

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

export function parseSafeRequestUrl(rawPath: string): SafeRequestUrlResult {
  if (typeof rawPath !== 'string' || !rawPath || !rawPath.startsWith('/')) {
    return { ok: false, reason: 'Request path must start with "/"' };
  }
  if (rawPath.startsWith('//') || rawPath.startsWith('/\\')) {
    return { ok: false, reason: 'Protocol-relative URL paths are forbidden' };
  }
  if (rawPath.includes('#')) {
    return { ok: false, reason: 'URL fragments "#" are forbidden in request paths' };
  }
  if (CONTROL_CHAR_RE.test(rawPath)) {
    return { ok: false, reason: 'Control characters are forbidden in URL path' };
  }

  const qIndex = rawPath.indexOf('?');
  const rawPathname = qIndex >= 0 ? rawPath.slice(0, qIndex) : rawPath;
  const rawSearch = qIndex >= 0 ? rawPath.slice(qIndex) : '';

  const rawSegments = rawPathname.split('/');
  if (rawSegments.some((seg) => seg === '.' || seg === '..')) {
    return { ok: false, reason: 'Dot path segments "." and ".." are forbidden in URL path' };
  }

  let decodedPathname: string;
  try {
    decodedPathname = decodeURIComponent(rawPathname);
  } catch {
    return { ok: false, reason: 'Malformed percent-encoding in URL path' };
  }

  if (
    decodedPathname.includes('\0')
    || decodedPathname.includes('\\')
    || decodedPathname.includes('#')
    || CONTROL_CHAR_RE.test(decodedPathname)
  ) {
    return { ok: false, reason: 'Illegal character in decoded URL path' };
  }
  if (decodedPathname.startsWith('//')) {
    return { ok: false, reason: 'Protocol-relative URL paths are forbidden' };
  }

  const decodedSegments = decodedPathname.split('/');
  if (decodedSegments.some((seg) => seg === '.' || seg === '..')) {
    return { ok: false, reason: 'Dot path segments "." and ".." are forbidden in decoded URL path' };
  }

  try {
    const parsed = new URL(`${rawPathname}${rawSearch}`, 'http://gatekeeper.local');
    if (parsed.origin !== 'http://gatekeeper.local' || parsed.hash) {
      return { ok: false, reason: 'Normalized URL escaped local origin or contained fragment' };
    }
    return {
      ok: true,
      pathname: parsed.pathname,
      searchParams: parsed.searchParams,
      normalizedPath: `${parsed.pathname}${parsed.search}`,
    };
  } catch {
    return { ok: false, reason: 'Invalid URL' };
  }
}
