import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { describe, it } from 'node:test';
import zlib from 'node:zlib';

import {
  DEFAULT_MAX_DECOMPRESSED_BYTES,
  DecompressionLimitError,
  PathJail,
  PepPipeline,
  UnsupportedEncodingError,
  buildNormalizedUpstreamUrl,
  canonicalizeRootList,
  createBoundedDecompressStream,
  createPathJail,
  decompressBounded,
  decompressUpstreamStream,
  evaluateActionRules,
  evaluateTicketAction,
  isPathWithinAllowedRoots,
  matchesActionPattern,
  parseSafeRequestUrl,
  resolveCanonicalPath,
  resolveCanonicalRootStrict,
  scrubInboundHeaders,
  scrubOutboundHeaders,
  strictSingleHeader,
  validateInboundContentEncoding,
  validateSensitiveHeaders,
  verifyPolicyTicket,
} from '../dist/index.js';

const require = createRequire(import.meta.url);

function signEd25519Ticket(claims, privateKey, headerOverrides = {}) {
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', ...headerOverrides })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const sig = sign(null, Buffer.from(`${header}.${payload}`, 'ascii'), privateKey).toString('base64url');
  return `${header}.${payload}.${sig}`;
}

describe('@fusionsync/gatekeeper CJS + ESM parity', () => {
  it('exports all generic PEP primitives from both ESM and CJS builds', () => {
    const cjs = require('../dist/index.cjs');
    assert.equal(typeof cjs.verifyPolicyTicket, 'function');
    assert.equal(typeof cjs.evaluateTicketAction, 'function');
    assert.equal(typeof cjs.isPathWithinAllowedRoots, 'function');
    assert.equal(typeof cjs.parseSafeRequestUrl, 'function');
    assert.equal(typeof cjs.scrubOutboundHeaders, 'function');
    assert.equal(typeof cjs.decompressBounded, 'function');
    assert.equal(typeof cjs.PepPipeline, 'function');
  });
});

describe('@fusionsync/gatekeeper offline Ed25519 policy ticket verification', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const rawPubB64 = spkiDer.subarray(spkiDer.length - 32).toString('base64');
  const rawPubBytes = new Uint8Array(spkiDer.subarray(spkiDer.length - 32));
  const pemPub = publicKey.export({ type: 'spki', format: 'pem' });

  const validClaims = () => ({
    domain: 'files',
    node_id: 'node-alpha',
    owner_id: 'owner-1',
    is_owner: false,
    sub: 'guest-2',
    allow: ['files/read', 'api/session/*'],
    deny: ['terminal/*'],
    conditions: { paths: ['/workspace/docs'], readonly: true },
    iat: Math.floor(Date.now() / 1000) - 5,
    exp: Math.floor(Date.now() / 1000) + 300,
  });

  it('verifies valid Ed25519 ticket with raw base64, raw Uint8Array, PEM, and KeyObject public keys', () => {
    const ticket = signEd25519Ticket(validClaims(), privateKey);

    for (const key of [rawPubB64, rawPubBytes, pemPub, publicKey]) {
      const res = verifyPolicyTicket(ticket, key, {
        expectedDomain: 'files',
        expectedNodeId: 'node-alpha',
      });
      assert.equal(res.ok, true);
      if (res.ok) {
        assert.equal(res.claims.domain, 'files');
        assert.equal(res.claims.node_id, 'node-alpha');
      }
    }
  });

  it('requires explicit expectedDomain and fails closed on tampered, wrong alg, expired, nbf, wrong domain, or wrong node', () => {
    const claims = validClaims();
    const ticket = signEd25519Ticket(claims, privateKey);

    assert.equal(verifyPolicyTicket(ticket, rawPubB64, { expectedDomain: '' }).code, 'ticket/missing-expected-domain');

    const parts = ticket.split('.');
    const tampered = `${parts[0]}.${parts[1]}.${'A'.repeat(parts[2].length)}`;
    assert.equal(verifyPolicyTicket(tampered, rawPubB64, { expectedDomain: 'files' }).code, 'ticket/invalid-signature');

    const badAlg = signEd25519Ticket(claims, privateKey, { alg: 'HS256' });
    assert.equal(verifyPolicyTicket(badAlg, rawPubB64, { expectedDomain: 'files' }).code, 'ticket/unsupported-alg');

    const expired = signEd25519Ticket({ ...claims, exp: Math.floor(Date.now() / 1000) - 120 }, privateKey);
    assert.equal(verifyPolicyTicket(expired, rawPubB64, { expectedDomain: 'files' }).code, 'ticket/expired');

    const futureNbf = signEd25519Ticket({ ...claims, nbf: Math.floor(Date.now() / 1000) + 120 }, privateKey);
    assert.equal(verifyPolicyTicket(futureNbf, rawPubB64, { expectedDomain: 'files' }).code, 'ticket/not-yet-valid');

    const wrongDomain = signEd25519Ticket({ ...claims, domain: 'compute' }, privateKey);
    assert.equal(verifyPolicyTicket(wrongDomain, rawPubB64, { expectedDomain: 'files' }).code, 'ticket/wrong-domain');

    assert.equal(
      verifyPolicyTicket(ticket, rawPubB64, { expectedDomain: 'files', expectedNodeId: 'node-other' }).code,
      'ticket/wrong-node',
    );
  });
});

describe('@fusionsync/gatekeeper generic capability matching', () => {
  it('supports wildcards, deny-overrides, owner allow, and fail-closed default deny', () => {
    assert.equal(matchesActionPattern('*', 'anything/here'), true);
    assert.equal(matchesActionPattern('route:api/*', 'route:api/session/list'), true);
    assert.equal(matchesActionPattern('route:*', 'route:files'), true);
    assert.equal(matchesActionPattern('route:api/*', 'route:sidebar/files'), false);

    const claims = {
      domain: 'files',
      exp: Math.floor(Date.now() / 1000) + 60,
      is_owner: false,
      allow: ['files/read', 'api/session/*'],
      deny: ['api/session/delete'],
    };
    assert.equal(evaluateTicketAction(claims, 'files/read'), true);
    assert.equal(evaluateTicketAction(claims, 'api/session/list'), true);
    assert.equal(evaluateTicketAction(claims, 'api/session/delete'), false);
    assert.equal(evaluateTicketAction(claims, 'files/write'), false);

    // Deny overrides even for owner
    assert.equal(evaluateActionRules({ isOwner: true, deny: ['admin/*'] }, 'admin/nuke'), false);
    assert.equal(evaluateActionRules({ isOwner: true, deny: ['admin/*'] }, 'files/read'), true);
  });
});

describe('@fusionsync/gatekeeper path jail', () => {
  it('enforces canonical realpath anchoring, prevents symlink escapes, and fails closed on empty roots', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fusion-gk-jail-'));
    try {
      const allowed = path.join(tmp, 'allowed');
      const outside = path.join(tmp, 'outside');
      fs.mkdirSync(path.join(allowed, 'sub'), { recursive: true });
      fs.mkdirSync(outside, { recursive: true });
      fs.writeFileSync(path.join(outside, 'secret.txt'), 'secret');

      // Fail closed on empty allowedRoots
      assert.equal(isPathWithinAllowedRoots(path.join(allowed, 'file.txt'), []), false);

      // Inside allowed root (existing and non-existing)
      assert.equal(isPathWithinAllowedRoots(path.join(allowed, 'sub', 'new.txt'), [allowed]), true);

      // Relative traversal escape
      assert.equal(isPathWithinAllowedRoots(path.join(allowed, '..', 'outside', 'secret.txt'), [allowed]), false);

      // Symlink escape to outside directory
      const escapeLink = path.join(allowed, 'escape');
      fs.symlinkSync(outside, escapeLink);
      assert.equal(isPathWithinAllowedRoots(path.join(escapeLink, 'secret.txt'), [allowed]), false);

      // Dangling symlink escape
      const danglingEscape = path.join(allowed, 'dangling');
      fs.symlinkSync(path.join(outside, 'nonexistent.txt'), danglingEscape);
      assert.equal(isPathWithinAllowedRoots(danglingEscape, [allowed]), false);

      // Symlink loop -> ELOOP -> fail-closed
      const loopA = path.join(allowed, 'loop-a');
      const loopB = path.join(allowed, 'loop-b');
      fs.symlinkSync(loopB, loopA);
      fs.symlinkSync(loopA, loopB);
      assert.throws(() => resolveCanonicalPath(loopA), { code: 'ELOOP' });
      assert.equal(isPathWithinAllowedRoots(loopA, [allowed]), false);

      // Strict root canonicalization rejects relative and NUL paths
      assert.equal(resolveCanonicalRootStrict('relative/path'), null);
      assert.equal(resolveCanonicalRootStrict('/tmp/\0bad'), null);
      const canon = canonicalizeRootList([allowed]);
      assert.equal(canon.ok, true);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('@fusionsync/gatekeeper strict URL normalization', () => {
  it('accepts clean paths and rejects protocol-relative, fragments, dot segments, backslashes, and bad encodings', () => {
    const ok = parseSafeRequestUrl('/api/v1/items?limit=10&cursor=abc');
    assert.equal(ok.ok, true);
    if (ok.ok) {
      assert.equal(ok.pathname, '/api/v1/items');
      assert.equal(ok.searchParams.get('limit'), '10');
    }

    const rejected = [
      '',
      'api/no-slash',
      '//evil.example.com/api',
      '/\\evil.example.com/api',
      '/%2f/evil.example.com',
      '/api/items#fragment',
      '/api/items%23fragment',
      '/api/./items',
      '/api/../etc/passwd',
      '/api/%2e%2e/etc/passwd',
      '/api/%2e/items',
      '/api/%ZZinvalid',
      '/api/foo%00bar',
      '/api/foo\\bar',
      // C-P0-3: all 5 double-encoding bypass PoCs must fail closed with status 400
      '/%252f/evil.com',
      '/%255c..%255c',
      '/%2500',
      '/%2523',
      '/%252e%252e/admin',
    ];
    for (const candidate of rejected) {
      const res = parseSafeRequestUrl(candidate);
      assert.equal(res.ok, false, `Expected URL "${candidate}" to be rejected`);
      if (!res.ok) {
        assert.equal(res.status, 400);
      }
    }

    // PepPipeline returns HTTP 400 on double-encoded paths
    const pep = new PepPipeline({ httpRules: [() => ({ allowed: true })] });
    for (const poc of ['/%252f/evil.com', '/%255c..%255c', '/%2500', '/%2523', '/%252e%252e/admin']) {
      const verdict = pep.evaluateHttp({ caller: { id: 'u1' }, method: 'GET', rawPath: poc });
      assert.equal(verdict.allowed, false);
      if (!verdict.allowed) {
        assert.equal(verdict.status, 400);
        assert.equal(verdict.code, 'gatekeeper/invalid-path');
      }
    }

    // C-P0-3: buildNormalizedUpstreamUrl preserves https:// in query parameters untouched!
    const qPreserved = buildNormalizedUpstreamUrl(
      'http://127.0.0.1:9000/base/',
      '/api//callback?redirect=https://app.example.com/done&next=http://a.test//b',
    );
    assert.equal(qPreserved.ok, true);
    if (qPreserved.ok) {
      assert.equal(
        qPreserved.url.toString(),
        'http://127.0.0.1:9000/base/api/callback?redirect=https://app.example.com/done&next=http://a.test//b',
      );
      assert.equal(qPreserved.url.searchParams.get('redirect'), 'https://app.example.com/done');
      assert.equal(qPreserved.url.searchParams.get('next'), 'http://a.test//b');
    }
  });
});

describe('@fusionsync/gatekeeper header scrubbing', () => {
  it('strips set-cookie, hop-by-hop headers, and sensitive inbound headers', () => {
    const out = scrubOutboundHeaders({
      'Content-Type': 'application/json',
      'Set-Cookie': 'session=secret',
      'Set-Cookie2': 'legacy=secret',
      'Transfer-Encoding': 'chunked',
      Connection: 'keep-alive',
      'X-Custom-Ok': '1',
      'X-Internal-Secret': 'drop-me',
    }, ['x-internal-secret']);

    assert.equal(out['content-type'], 'application/json');
    assert.equal(out['x-custom-ok'], '1');
    assert.equal(out['set-cookie'], undefined);
    assert.equal(out['set-cookie2'], undefined);
    assert.equal(out['transfer-encoding'], undefined);
    assert.equal(out['connection'], undefined);
    assert.equal(out['x-internal-secret'], undefined);

    const inbound = scrubInboundHeaders({
      Host: 'evil.local',
      Authorization: 'Bearer secret',
      Cookie: 'a=b',
      'X-Fusion-Token': 'tok',
      'X-App-Trace': 'trace-1',
    });
    assert.equal(inbound.host, undefined);
    assert.equal(inbound.authorization, undefined);
    assert.equal(inbound.cookie, undefined);
    assert.equal(inbound['x-fusion-token'], undefined);
    assert.equal(inbound['x-app-trace'], 'trace-1');
  });
});

describe('@fusionsync/gatekeeper bounded decompression', () => {
  it('decompresses valid gzip/deflate/br/identity payloads within limit and rejects bombs', async () => {
    const payload = Buffer.from('hello fusion gatekeeper '.repeat(100), 'utf8');

    const gz = zlib.gzipSync(payload);
    assert.deepEqual(await decompressBounded(gz, 'gzip', { maxBytes: 4096 }), payload);

    const def = zlib.deflateSync(payload);
    assert.deepEqual(await decompressBounded(def, 'deflate', { maxBytes: 4096 }), payload);

    const br = zlib.brotliCompressSync(payload);
    assert.deepEqual(await decompressBounded(br, 'br', { maxBytes: 4096 }), payload);

    assert.deepEqual(await decompressBounded(payload, 'identity', { maxBytes: 4096 }), payload);

    // Highly compressible zip-bomb (1 MiB of zeroes compressed to ~1 KiB) rejected under 4 KiB cap
    const bomb = zlib.gzipSync(Buffer.alloc(1024 * 1024, 0x41));
    await assert.rejects(
      () => decompressBounded(bomb, 'gzip', { maxBytes: 4096 }),
      (err) => err instanceof DecompressionLimitError && err.code === 'gatekeeper/decompression-limit-exceeded',
    );

    await assert.rejects(
      () => decompressBounded(gz, 'gzip, br', { maxBytes: 4096 }),
      (err) => err instanceof UnsupportedEncodingError && err.code === 'gatekeeper/unsupported-encoding',
    );
  });
});

describe('@fusionsync/gatekeeper pluggable HTTP/WS PEP pipeline', () => {
  it('normalizes URLs first, runs custom rules, and fails closed by default', () => {
    const pep = new PepPipeline({
      httpRules: [
        (ctx) => {
          if (ctx.pathname === '/api/health' && ctx.method === 'GET') {
            return { allowed: true, metadata: { matched: 'health' } };
          }
          if (ctx.pathname === '/api/forbidden') {
            return { allowed: false, status: 403, code: 'app/blocked', message: 'explicitly blocked' };
          }
          return undefined;
        },
      ],
      wsRules: [
        (ctx) => (ctx.pathname === '/ws/events' ? { allowed: true } : undefined),
      ],
    });

    // Allowed route
    const ok = pep.evaluateHttp({ caller: { id: 'u1' }, method: 'get', rawPath: '/api/health' });
    assert.equal(ok.allowed, true);

    // Explicit deny
    const denied = pep.evaluateHttp({ caller: { id: 'u1' }, method: 'GET', rawPath: '/api/forbidden' });
    assert.equal(denied.allowed, false);
    if (!denied.allowed) assert.equal(denied.code, 'app/blocked');

    // Default deny
    const unknown = pep.evaluateHttp({ caller: { id: 'u1' }, method: 'GET', rawPath: '/api/unknown' });
    assert.equal(unknown.allowed, false);
    if (!unknown.allowed) assert.equal(unknown.code, 'gatekeeper/route-not-allowed');

    // Bad URL rejected before any rule
    const traversal = pep.evaluateHttp({ caller: { id: 'u1' }, method: 'GET', rawPath: '/api/../api/health' });
    assert.equal(traversal.allowed, false);
    if (!traversal.allowed) assert.equal(traversal.code, 'gatekeeper/invalid-path');

    // WS upgrade allow + default deny
    assert.equal(pep.evaluateWsUpgrade({ caller: { id: 'u1' }, rawPath: '/ws/events' }).allowed, true);
    const wsDenied = pep.evaluateWsUpgrade({ caller: { id: 'u1' }, rawPath: '/ws/admin' });
    assert.equal(wsDenied.allowed, false);
    if (!wsDenied.allowed) assert.equal(wsDenied.code, 'gatekeeper/ws-route-not-allowed');
  });
});

describe('@fusionsync/gatekeeper security hardening (all 5 blind-review vectors)', () => {
  it('1. Normalized path forwarding collapses duplicate slashes, decodes safe pct-encoding, and never forwards raw req.url', () => {
    const dup = parseSafeRequestUrl('/api//v1///items?a=1');
    assert.equal(dup.ok, true);
    if (dup.ok) {
      assert.equal(dup.pathname, '/api/v1/items');
      assert.equal(dup.normalizedPath, '/api/v1/items?a=1');
    }

    const encoded = parseSafeRequestUrl('/api/%68ealth?check=1');
    assert.equal(encoded.ok, true);
    if (encoded.ok) {
      assert.equal(encoded.pathname, '/api/health');
      assert.equal(encoded.normalizedPath, '/api/health?check=1');
    }

    const upstream = buildNormalizedUpstreamUrl('http://127.0.0.1:9000/base/', '/api//%761///items?x=2');
    assert.equal(upstream.ok, true);
    if (upstream.ok) {
      assert.equal(upstream.normalizedPath, '/api/v1/items?x=2');
      assert.equal(upstream.url.toString(), 'http://127.0.0.1:9000/base/api/v1/items?x=2');
    }

    // Fragment, dot segments, and protocol-relative paths remain strictly rejected.
    assert.equal(buildNormalizedUpstreamUrl('http://127.0.0.1:9000', '/api/items#frag').ok, false);
    assert.equal(buildNormalizedUpstreamUrl('http://127.0.0.1:9000', '/api/../secret').ok, false);
    assert.equal(buildNormalizedUpstreamUrl('http://127.0.0.1:9000', '//evil.example/api').ok, false);

    // PepPipeline.prepareUpstreamForward returns canonical normalizedPath (never rawPath).
    const pep = new PepPipeline({
      httpRules: [(ctx) => (ctx.pathname === '/api/health' ? { allowed: true } : undefined)],
    });
    const prep = pep.prepareUpstreamForward({
      caller: { id: 'u1' },
      method: 'get',
      rawPath: '/api//%68ealth?ok=1',
      headers: { 'Accept-Encoding': 'gzip, br', 'X-Trace': 't1' },
    });
    assert.equal(prep.allowed, true);
    if (prep.allowed) {
      assert.equal(prep.normalizedPath, '/api/health?ok=1');
      assert.equal(prep.headers['accept-encoding'], 'identity');
      assert.equal(prep.headers['x-trace'], 't1');
    }
  });

  it('2. Rejects inbound compressed payloads (Content-Encoding != identity) with HTTP 415', () => {
    const pep = new PepPipeline({
      httpRules: [() => ({ allowed: true })],
    });

    for (const enc of ['gzip', 'br', 'deflate', 'zstd', 'identity, gzip']) {
      const check = validateInboundContentEncoding({ 'Content-Encoding': enc });
      assert.equal(check.ok, false);
      if (!check.ok) {
        assert.equal(check.status, 415);
        assert.equal(check.code, 'gatekeeper/unsupported-media-type');
      }
    }

    const resGzip = pep.evaluateHttp({
      caller: { id: 'u1' },
      method: 'POST',
      rawPath: '/api/upload',
      headers: { 'Content-Encoding': 'gzip' },
    });
    assert.equal(resGzip.allowed, false);
    if (!resGzip.allowed) {
      assert.equal(resGzip.status, 415);
      assert.equal(resGzip.code, 'gatekeeper/unsupported-media-type');
    }

    // identity and absent Content-Encoding are permitted.
    assert.equal(validateInboundContentEncoding({}).ok, true);
    assert.equal(validateInboundContentEncoding({ 'Content-Encoding': 'identity' }).ok, true);
    assert.equal(
      pep.evaluateHttp({
        caller: { id: 'u1' },
        method: 'POST',
        rawPath: '/api/upload',
        headers: { 'Content-Encoding': 'identity' },
      }).allowed,
      true,
    );
  });

  it('3. Forces accept-encoding: identity upstream and aborts compressed upstream zip-bombs via bounded stream', async () => {
    const forwarded = scrubInboundHeaders({
      'Accept-Encoding': 'gzip, deflate, br',
      'X-Custom': 'ok',
    });
    assert.equal(forwarded['accept-encoding'], 'identity');
    assert.equal(forwarded['x-custom'], 'ok');
    assert.equal(DEFAULT_MAX_DECOMPRESSED_BYTES, 16 * 1024 * 1024);

    // Rejects maxBytes exceeding 16 MiB hard ceiling.
    assert.throws(() => createBoundedDecompressStream('gzip', { maxBytes: 32 * 1024 * 1024 }), RangeError);

    // Valid compressed upstream response stream decompresses cleanly.
    const goodBody = Buffer.from('upstream payload data '.repeat(200), 'utf8');
    const goodGz = zlib.gzipSync(goodBody);
    const out = await decompressUpstreamStream(Readable.from([goodGz]), 'gzip', { maxBytes: 64 * 1024 });
    assert.deepEqual(out, goodBody);

    // Zip-bomb upstream stream aborts immediately on overflow without OOM.
    const bomb = zlib.gzipSync(Buffer.alloc(2 * 1024 * 1024, 0x5a));
    const bombStream = Readable.from([bomb]);
    await assert.rejects(
      () => decompressUpstreamStream(bombStream, 'gzip', { maxBytes: 8192 }),
      (err) => err instanceof DecompressionLimitError && err.code === 'gatekeeper/decompression-limit-exceeded',
    );
    assert.equal(bombStream.destroyed, true);
  });

  it('4. Rejects duplicate, string[], comma-joined, and conflicting security-sensitive headers', () => {
    const pep = new PepPipeline({
      httpRules: [() => ({ allowed: true })],
      extraSensitiveHeaders: ['x-custom-ticket'],
    });

    const badHeaderSets = [
      { host: ['a.local', 'b.local'] },
      { Host: 'a.local', host: 'b.local' },
      { host: 'a.local, b.local' },
      { 'content-length': ['10', '20'] },
      { 'content-length': '10, 20' },
      { 'content-length': 'not-a-number' },
      { 'transfer-encoding': ['chunked', 'identity'] },
      { 'transfer-encoding': 'chunked, identity' },
      { 'content-length': '10', 'transfer-encoding': 'chunked' },
      { authorization: ['Bearer a', 'Bearer b'] },
      { authorization: 'Bearer a, Bearer b' },
      { 'x-fusion-policy-ticket': ['t1', 't2'] },
      { 'x-custom-ticket': 't1, t2' },
      { 'x-custom': 'val\r\nInjected: 1' },
    ];

    for (const headers of badHeaderSets) {
      const check = validateSensitiveHeaders(headers, ['x-custom-ticket']);
      assert.equal(check.ok, false, `Expected headers ${JSON.stringify(headers)} to be rejected`);
      const verdict = pep.evaluateHttp({
        caller: { id: 'u1' },
        method: 'GET',
        rawPath: '/api/ok',
        headers,
      });
      assert.equal(verdict.allowed, false);
      if (!verdict.allowed) {
        assert.equal(verdict.status, 400);
        assert.equal(verdict.code, 'gatekeeper/invalid-headers');
      }
    }

    assert.equal(strictSingleHeader({ Authorization: 'Bearer abc' }, 'authorization'), 'Bearer abc');
    assert.throws(() => strictSingleHeader({ authorization: ['Bearer a', 'Bearer b'] }, 'authorization'));
  });

  it('5. Path Jail TOCTOU defense re-realpaths root anchors and target ancestry on every resolution', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fusion-gk-toctou-'));
    try {
      const safeDir = path.join(tmp, 'safe-root');
      const outsideDir = path.join(tmp, 'outside-secret');
      const rootLink = path.join(tmp, 'active-root');
      fs.mkdirSync(path.join(safeDir, 'work'), { recursive: true });
      fs.mkdirSync(outsideDir, { recursive: true });
      fs.writeFileSync(path.join(safeDir, 'work', 'ok.txt'), 'safe');
      fs.writeFileSync(path.join(outsideDir, 'secret.txt'), 'top-secret');

      // Point root anchor symlink at safeDir initially.
      fs.symlinkSync(safeDir, rootLink);

      const jail = createPathJail([rootLink]);
      assert.ok(jail instanceof PathJail);
      const firstResolved = jail.resolve(path.join(safeDir, 'work', 'ok.txt'));
      assert.equal(firstResolved, fs.realpathSync(path.join(safeDir, 'work', 'ok.txt')));

      // Attack A: Swap a subdirectory inside the allowed root to a symlink pointing outside.
      const subDir = path.join(safeDir, 'work');
      fs.rmSync(subDir, { recursive: true, force: true });
      fs.symlinkSync(outsideDir, subDir);
      assert.equal(jail.isAllowed(path.join(rootLink, 'work', 'secret.txt')), false);
      assert.equal(isPathWithinAllowedRoots(path.join(rootLink, 'work', 'secret.txt'), [rootLink]), false);

      // Attack B: Swap the root anchor symlink itself to a different directory;
      // previously allowed path under safeDir MUST no longer pass (no stale cached root!).
      const altSafe = path.join(tmp, 'alt-safe');
      fs.mkdirSync(altSafe, { recursive: true });
      fs.unlinkSync(rootLink);
      fs.symlinkSync(altSafe, rootLink);
      assert.equal(jail.isAllowed(path.join(safeDir, 'other.txt')), false);
      assert.equal(jail.isAllowed(path.join(altSafe, 'new.txt')), true);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('verifies revocation_epoch on policy tickets when minRevocationEpoch is provided', () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
    const rawPubB64 = spkiDer.subarray(spkiDer.length - 32).toString('base64');

    const ticket = signEd25519Ticket(
      {
        domain: 'files',
        node_id: 'node-1',
        revocation_epoch: 2,
        exp: Math.floor(Date.now() / 1000) + 300,
      },
      privateKey,
    );

    assert.equal(
      verifyPolicyTicket(ticket, rawPubB64, { expectedDomain: 'files', minRevocationEpoch: 2 }).ok,
      true,
    );
    const revoked = verifyPolicyTicket(ticket, rawPubB64, { expectedDomain: 'files', minRevocationEpoch: 3 });
    assert.equal(revoked.ok, false);
    if (!revoked.ok) {
      assert.equal(revoked.code, 'ticket/revoked');
    }
  });
});
