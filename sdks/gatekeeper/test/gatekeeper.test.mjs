import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import zlib from 'node:zlib';

import {
  DecompressionLimitError,
  PepPipeline,
  UnsupportedEncodingError,
  canonicalizeRootList,
  decompressBounded,
  evaluateActionRules,
  evaluateTicketAction,
  isPathWithinAllowedRoots,
  matchesActionPattern,
  parseSafeRequestUrl,
  resolveCanonicalPath,
  resolveCanonicalRootStrict,
  scrubInboundHeaders,
  scrubOutboundHeaders,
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
    ];
    for (const candidate of rejected) {
      const res = parseSafeRequestUrl(candidate);
      assert.equal(res.ok, false, `Expected URL "${candidate}" to be rejected`);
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
