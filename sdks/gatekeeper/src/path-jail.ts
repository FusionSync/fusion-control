/**
 * Canonical realpath-anchored path jail for `@fusionsync/gatekeeper`.
 *
 * Prevents directory traversal, symlink escapes (existing or dangling),
 * symlink loops (`ELOOP`), and TOCTOU symlink-swap escapes by freshly
 * re-resolving both allowed root anchors and target ancestry via `realpathSync`
 * on every single path check (never trusting stale cached root strings).
 */

import fs from 'node:fs';
import path from 'node:path';

const MAX_SYMLINK_DEPTH = 40;

/**
 * Resolves `targetPath` to a canonical absolute path by anchoring through `realpathSync`
 * of the deepest existing ancestor while following any intermediate or dangling symlinks.
 */
export function resolveCanonicalPath(targetPath: string, baseDir?: string, depth = 0): string {
  if (depth > MAX_SYMLINK_DEPTH) {
    throw Object.assign(new Error(`Too many symbolic links resolving "${targetPath}"`), { code: 'ELOOP' });
  }
  if (targetPath.includes('\0')) {
    throw Object.assign(new Error('Path contains NUL byte'), { code: 'EINVAL' });
  }
  const abs = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(baseDir ?? process.cwd(), targetPath);

  try {
    return fs.realpathSync(abs);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ELOOP') throw err;
  }

  try {
    const stat = fs.lstatSync(abs);
    if (stat.isSymbolicLink()) {
      const linkTarget = fs.readlinkSync(abs);
      const resolvedLink = path.isAbsolute(linkTarget)
        ? linkTarget
        : path.resolve(path.dirname(abs), linkTarget);
      return resolveCanonicalPath(resolvedLink, undefined, depth + 1);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ELOOP') throw err;
  }

  const tailSegments: string[] = [];
  let current = abs;
  while (true) {
    const parent = path.dirname(current);
    if (parent === current) {
      return path.resolve(current, ...tailSegments);
    }
    tailSegments.unshift(path.basename(current));
    current = parent;
    try {
      const realAncestor = fs.realpathSync(current);
      return path.resolve(realAncestor, ...tailSegments);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ELOOP') throw err;
      try {
        const stat = fs.lstatSync(current);
        if (stat.isSymbolicLink()) {
          const linkTarget = fs.readlinkSync(current);
          const resolvedLink = path.isAbsolute(linkTarget)
            ? linkTarget
            : path.resolve(path.dirname(current), linkTarget);
          const canonicalLink = resolveCanonicalPath(resolvedLink, undefined, depth + 1);
          return path.resolve(canonicalLink, ...tailSegments);
        }
      } catch (innerErr) {
        if ((innerErr as NodeJS.ErrnoException)?.code === 'ELOOP') throw innerErr;
      }
    }
  }
}

/**
 * Strictly canonicalizes an allowed root path. Returns `null` if the path is empty,
 * relative, contains a NUL byte, hits a symlink loop, or encounters a non-ENOENT filesystem error.
 */
export function resolveCanonicalRootStrict(rootPath: string, depth = 0): string | null {
  if (depth > MAX_SYMLINK_DEPTH) return null;
  const trimmed = rootPath.trim();
  if (!trimmed || trimmed.includes('\0') || !path.isAbsolute(trimmed)) {
    return null;
  }
  const abs = path.resolve(trimmed);
  try {
    return fs.realpathSync(abs);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code && code !== 'ENOENT' && code !== 'ENOTDIR') {
      return null;
    }
  }

  try {
    const stat = fs.lstatSync(abs);
    if (stat.isSymbolicLink()) {
      const linkTarget = fs.readlinkSync(abs);
      const resolvedLink = path.isAbsolute(linkTarget)
        ? linkTarget
        : path.resolve(path.dirname(abs), linkTarget);
      return resolveCanonicalRootStrict(resolvedLink, depth + 1);
    }
    return null;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code && code !== 'ENOENT' && code !== 'ENOTDIR') {
      return null;
    }
  }

  const tailSegments: string[] = [];
  let current = abs;
  while (true) {
    const parent = path.dirname(current);
    if (parent === current) {
      try {
        const realRoot = fs.realpathSync(current);
        return path.resolve(realRoot, ...tailSegments);
      } catch {
        return null;
      }
    }
    tailSegments.unshift(path.basename(current));
    current = parent;
    try {
      const realAncestor = fs.realpathSync(current);
      return path.resolve(realAncestor, ...tailSegments);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code && code !== 'ENOENT' && code !== 'ENOTDIR') {
        return null;
      }
      try {
        const stat = fs.lstatSync(current);
        if (stat.isSymbolicLink()) {
          const linkTarget = fs.readlinkSync(current);
          const resolvedLink = path.isAbsolute(linkTarget)
            ? linkTarget
            : path.resolve(path.dirname(current), linkTarget);
          const canonicalLink = resolveCanonicalRootStrict(resolvedLink, depth + 1);
          if (!canonicalLink) return null;
          return path.resolve(canonicalLink, ...tailSegments);
        }
        return null;
      } catch (innerErr) {
        const innerCode = (innerErr as NodeJS.ErrnoException)?.code;
        if (innerCode && innerCode !== 'ENOENT' && innerCode !== 'ENOTDIR') {
          return null;
        }
      }
    }
  }
}

export function isCanonicalPathWithinRoots(
  canonicalCandidate: string,
  canonicalRoots: readonly string[],
): boolean {
  if (canonicalRoots.length === 0) return false;
  return canonicalRoots.some((root) => {
    if (canonicalCandidate === root) return true;
    const prefix = root.endsWith(path.sep) ? root : `${root}${path.sep}`;
    return canonicalCandidate.startsWith(prefix);
  });
}

export function canonicalizeRootList(
  roots: readonly string[],
): { readonly ok: true; readonly canonical: string[] } | { readonly ok: false; readonly invalidRoot: string } {
  const canonical: string[] = [];
  for (const raw of roots) {
    const resolved = resolveCanonicalRootStrict(raw);
    if (!resolved) {
      return { ok: false, invalidRoot: raw };
    }
    canonical.push(resolved);
  }
  return { ok: true, canonical };
}

/**
 * Resolves `candidatePath` and verifies it resides inside at least one of `allowedRoots`,
 * re-evaluating `realpathSync` on both the allowed root anchors and target ancestry on
 * every invocation (with a second verification barrier to mitigate TOCTOU symlink swaps).
 *
 * Returns the verified canonical path, or `null` (fail-closed) on any violation or error.
 */
export function resolveVerifiedPathWithinRoots(
  candidatePath: string,
  allowedRoots: readonly string[],
  baseDir?: string,
): string | null {
  if (allowedRoots.length === 0) return null;
  try {
    // Pass 1: freshly re-realpath every allowed root anchor strictly.
    const resolvedRoots: string[] = [];
    for (const root of allowedRoots) {
      const strictRoot = resolveCanonicalRootStrict(root);
      if (!strictRoot) return null;
      resolvedRoots.push(strictRoot);
    }

    const effectiveBase = baseDir ? resolveCanonicalPath(baseDir) : resolvedRoots[0]!;
    const canonicalTarget = resolveCanonicalPath(candidatePath, effectiveBase);

    const matchedIndex = resolvedRoots.findIndex((root) =>
      isCanonicalPathWithinRoots(canonicalTarget, [root]),
    );
    if (matchedIndex < 0) {
      return null;
    }

    // Pass 2 (TOCTOU barrier): re-realpath the matched root anchor and target ancestry
    // to confirm neither symlink target shifted mid-resolution.
    const recheckedRoot = resolveCanonicalRootStrict(allowedRoots[matchedIndex]!);
    if (!recheckedRoot || recheckedRoot !== resolvedRoots[matchedIndex]) {
      return null;
    }
    const recheckedTarget = resolveCanonicalPath(candidatePath, effectiveBase);
    if (recheckedTarget !== canonicalTarget || !isCanonicalPathWithinRoots(recheckedTarget, [recheckedRoot])) {
      return null;
    }

    return recheckedTarget;
  } catch {
    return null;
  }
}

/**
 * Checks whether `candidatePath` resolves inside at least one of `allowedRoots`.
 * Always re-`realpath`s allowed roots and target ancestry on every call; fails closed (`false`)
 * if `allowedRoots` is empty or any path resolution fails.
 */
export function isPathWithinAllowedRoots(
  candidatePath: string,
  allowedRoots: readonly string[],
  baseDir?: string,
): boolean {
  return resolveVerifiedPathWithinRoots(candidatePath, allowedRoots, baseDir) !== null;
}

/**
 * TOCTOU-resistant PathJail storing raw root path specifications and freshly
 * re-resolving all root anchors and target ancestry via `realpathSync` on every call
 * (never caching stale canonical root strings).
 */
export class PathJail {
  private readonly rawRoots: readonly string[];

  constructor(allowedRoots: readonly string[]) {
    this.rawRoots = [...allowedRoots];
  }

  /** Returns the verified canonical path or `null` if outside the jail or invalid. */
  resolve(candidatePath: string, baseDir?: string): string | null {
    return resolveVerifiedPathWithinRoots(candidatePath, this.rawRoots, baseDir);
  }

  /** Returns true iff `candidatePath` resolves inside the freshly realpath-anchored roots. */
  isAllowed(candidatePath: string, baseDir?: string): boolean {
    return this.resolve(candidatePath, baseDir) !== null;
  }
}

export function createPathJail(allowedRoots: readonly string[]): PathJail {
  return new PathJail(allowedRoots);
}
