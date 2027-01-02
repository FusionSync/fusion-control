import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import { describe, it } from 'node:test';

import {
  ChannelTicketGuard,
  DEFAULT_BLOCKED_CIDRS,
  DEFAULT_LOOPBACK_CIDRS,
  TargetAddressJail,
  createChannelTicketGuard,
  createTargetAddressJail,
  isIpInCidrs,
  normalizeIpAddress,
  parseCidr,
} from '../dist/index.js';

const require = createRequire(import.meta.url);

function signEd25519Ticket(claims, privateKey) {
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const sig = sign(null, Buffer.from(`${header}.${payload}`, 'ascii'), privateKey).toString('base64url');
  return `${header}.${payload}.${sig}`;
}

describe('TargetAddressJail — SSRF & DNS Rebinding Defense', () => {
  it('exports TargetAddressJail and ChannelTicketGuard from both ESM and CJS', () => {
    const cjs = require('../dist/index.cjs');
    assert.equal(typeof cjs.TargetAddressJail, 'function');
    assert.equal(typeof cjs.createTargetAddressJail, 'function');
    assert.equal(typeof cjs.ChannelTicketGuard, 'function');
    assert.equal(typeof cjs.createChannelTicketGuard, 'function');
    assert.deepEqual(DEFAULT_LOOPBACK_CIDRS, ['127.0.0.1/32', '::1/128']);
    assert.ok(DEFAULT_BLOCKED_CIDRS.includes('169.254.0.0/16'));
  });

  it('defaults fail-closed to loopback only when allowedCidrs is omitted or empty', async () => {
    const jail = createTargetAddressJail();

    const okV4 = await jail.resolveAndValidate('127.0.0.1', 8080);
    assert.equal(okV4.ok, true);
    if (okV4.ok) {
      assert.equal(okV4.resolvedIp, '127.0.0.1');
      assert.equal(okV4.family, 4);
    }

    const okV6 = await jail.resolveAndValidate('[::1]', 8080);
    assert.equal(okV6.ok, true);
    if (okV6.ok) {
      assert.equal(okV6.resolvedIp, '::1');
      assert.equal(okV6.family, 6);
    }

    // IPv4-mapped loopback unmaps cleanly to 127.0.0.1
    const okMapped = await jail.resolveAndValidate('::ffff:127.0.0.1', 8080);
    assert.equal(okMapped.ok, true);
    if (okMapped.ok) {
      assert.equal(okMapped.resolvedIp, '127.0.0.1');
      assert.equal(okMapped.family, 4);
    }

    // LAN and public IPs are rejected under default loopback-only policy
    for (const deniedIp of ['10.0.0.1', '192.168.1.5', '172.16.0.1', '8.8.8.8', '127.0.0.2']) {
      const res = await jail.resolveAndValidate(deniedIp, 80);
      assert.equal(res.ok, false, `expected ${deniedIp} denied by default`);
      assert.equal(res.code, 'jail/ip-not-allowed');
    }
  });

  it('hard-blocks cloud metadata, link-local, unspecified, and multicast even with 0.0.0.0/0 and ::/0', async () => {
    const broadJail = new TargetAddressJail({
      allowedCidrs: ['0.0.0.0/0', '::/0'],
    });

    const blockedTargets = [
      '169.254.169.254',
      '169.254.0.1',
      '::ffff:169.254.169.254',
      '::ffff:a9fe:a9fe',
      '0:0:0:0:0:ffff:169.254.169.254',
      'fe80::1',
      'febf::dead:beef',
      '0.0.0.0',
      '0.1.2.3',
      '::',
      '224.0.0.1',
      '239.255.255.250',
      'ff02::1',
      '255.255.255.255',
    ];

    for (const ip of blockedTargets) {
      const res = await broadJail.resolveAndValidate(ip, 80);
      assert.equal(res.ok, false, `expected hard-blocked IP ${ip} to fail`);
      assert.equal(res.code, 'jail/ip-blocked', `wrong code for ${ip}: ${res.code}`);
    }

    // Opt-in override explicitly allows hard-blocked ranges if requested
    const overrideJail = new TargetAddressJail({
      allowedCidrs: ['169.254.169.254/32'],
      allowDangerousRanges: true,
    });
    const allowedOverride = await overrideJail.resolveAndValidate('169.254.169.254', 80);
    assert.equal(allowedOverride.ok, true);
  });

  it('enforces IPv4/IPv6 CIDR allowlists and port singletons & ranges accurately', async () => {
    const jail = new TargetAddressJail({
      allowedCidrs: ['10.20.0.0/16', 'fd00:abcd::/32'],
      allowedPorts: [22, '5900', '8000-8090'],
    });

    assert.equal((await jail.resolveAndValidate('10.20.5.9', 22)).ok, true);
    assert.equal((await jail.resolveAndValidate('10.20.5.9', 5900)).ok, true);
    assert.equal((await jail.resolveAndValidate('10.20.5.9', 8000)).ok, true);
    assert.equal((await jail.resolveAndValidate('10.20.5.9', 8090)).ok, true);
    assert.equal((await jail.resolveAndValidate('fd00:abcd::42', 8050)).ok, true);

    const badPortLow = await jail.resolveAndValidate('10.20.5.9', 7999);
    assert.equal(badPortLow.ok, false);
    assert.equal(badPortLow.code, 'jail/port-not-allowed');

    const badPortHigh = await jail.resolveAndValidate('10.20.5.9', 8091);
    assert.equal(badPortHigh.ok, false);
    assert.equal(badPortHigh.code, 'jail/port-not-allowed');

    const outOfCidr = await jail.resolveAndValidate('10.21.0.1', 22);
    assert.equal(outOfCidr.ok, false);
    assert.equal(outOfCidr.code, 'jail/ip-not-allowed');

    // Explicit empty allowedPorts fails closed
    const emptyPortJail = new TargetAddressJail({ allowedPorts: [] });
    const denied = await emptyPortJail.resolveAndValidate('127.0.0.1', 80);
    assert.equal(denied.ok, false);
    assert.equal(denied.code, 'jail/port-not-allowed');

    // Malformed CIDR / port config fails closed
    const brokenJail = new TargetAddressJail({ allowedCidrs: ['not-a-cidr'] });
    const brokenRes = await brokenJail.resolveAndValidate('127.0.0.1', 80);
    assert.equal(brokenRes.ok, false);
    assert.equal(brokenRes.code, 'jail/invalid-config');
  });

  it('defends against DNS rebinding by validating ALL resolved IPs and returning pinned IP', async () => {
    const resolverCalls = [];
    const jail = new TargetAddressJail({
      allowedCidrs: ['10.0.0.0/8', '127.0.0.1/32'],
      allowedPorts: ['80', '8080'],
      resolver: async (hostname) => {
        resolverCalls.push(hostname);
        if (hostname === 'safe.internal') {
          return [
            { address: '10.1.2.3', family: 4 },
            { address: '10.1.2.4', family: 4 },
          ];
        }
        if (hostname === 'rebind-metadata.evil') {
          // Classic dual-record DNS rebinding: first record allowed, second is AWS IMDS!
          return [
            { address: '127.0.0.1', family: 4 },
            { address: '169.254.169.254', family: 4 },
          ];
        }
        if (hostname === 'rebind-mapped.evil') {
          return [
            { address: '10.0.0.2', family: 4 },
            { address: '::ffff:169.254.169.254', family: 6 },
          ];
        }
        if (hostname === 'rebind-external.evil') {
          return [
            { address: '10.0.0.2', family: 4 },
            { address: '192.168.1.99', family: 4 },
          ];
        }
        throw new Error('ENOTFOUND');
      },
    });

    const safe = await jail.resolveAndValidate('safe.internal', 8080);
    assert.equal(safe.ok, true);
    if (safe.ok) {
      assert.equal(safe.resolvedIp, '10.1.2.3');
      assert.deepEqual(safe.resolvedIps, ['10.1.2.3', '10.1.2.4']);
    }

    const meta = await jail.resolveAndValidate('rebind-metadata.evil', 80);
    assert.equal(meta.ok, false);
    assert.equal(meta.code, 'jail/ip-blocked');

    const mapped = await jail.resolveAndValidate('rebind-mapped.evil', 80);
    assert.equal(mapped.ok, false);
    assert.equal(mapped.code, 'jail/ip-blocked');

    const ext = await jail.resolveAndValidate('rebind-external.evil', 80);
    assert.equal(ext.ok, false);
    assert.equal(ext.code, 'jail/ip-not-allowed');

    const nx = await jail.resolveAndValidate('nonexistent.invalid', 80);
    assert.equal(nx.ok, false);
    assert.equal(nx.code, 'jail/dns-failed');

    assert.equal(resolverCalls.length, 5);
  });

  it('normalizes IPv4-mapped IPv6 and matches CIDRs via standalone helpers', () => {
    assert.equal(normalizeIpAddress('::ffff:169.254.169.254')?.canonical, '169.254.169.254');
    assert.equal(normalizeIpAddress('::ffff:a9fe:a9fe')?.canonical, '169.254.169.254');
    assert.equal(isIpInCidrs('::ffff:10.5.6.7', ['10.0.0.0/8']), true);
    assert.equal(parseCidr('10.0.0.0/33'), null);
    assert.equal(parseCidr('fe80::/129'), null);
  });
});

describe('ChannelTicketGuard — Offline Admission, Concurrency & Live Revocation', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const rawPubB64 = spkiDer.subarray(spkiDer.length - 32).toString('base64');

  const makeTicket = (overrides = {}) =>
    signEd25519Ticket(
      {
        jti: 'tok-1',
        sub: 'user-bob',
        domain: 'tunnel',
        node_id: 'node-target-1',
        owner_id: 'user-alice',
        is_owner: false,
        revocation_epoch: 2,
        allow: ['tunnel:tcp'],
        conditions: {
          allowed_cidrs: ['127.0.0.1/32'],
          allowed_ports: ['8080'],
          max_connections: 2,
        },
        iat: Math.floor(Date.now() / 1000) - 5,
        exp: Math.floor(Date.now() / 1000) + 300,
        ...overrides,
      },
      privateKey,
    );

  it('verifies offline ticket, action, target node, and revocation epoch', () => {
    const guard = createChannelTicketGuard({
      publicKey: rawPubB64,
      expectedDomain: 'tunnel',
      expectedNodeId: 'node-target-1',
      initialEpoch: 2,
    });

    const ok = guard.admit({ ticket: makeTicket(), requiredAction: 'tunnel:tcp', peerId: 'peer-bob' });
    assert.equal(ok.ok, true);
    if (ok.ok) {
      assert.deepEqual(ok.conditions.allowed_cidrs, ['127.0.0.1/32']);
      assert.equal(ok.maxConnections, 2);
      assert.equal(ok.epoch, 2);
    }

    // Wrong action rejected (403)
    const wrongAct = guard.admit({ ticket: makeTicket(), requiredAction: 'tunnel:socks5' });
    assert.equal(wrongAct.ok, false);
    assert.equal(wrongAct.status, 403);
    assert.equal(wrongAct.code, 'channel/action-denied');

    // Wrong node rejected (403)
    const wrongNode = guard.admit({
      ticket: makeTicket({ node_id: 'node-other' }),
      requiredAction: 'tunnel:tcp',
    });
    assert.equal(wrongNode.ok, false);
    assert.equal(wrongNode.code, 'ticket/wrong-node');

    // Stale epoch rejected
    const staleEpoch = guard.admit({
      ticket: makeTicket({ revocation_epoch: 1 }),
      requiredAction: 'tunnel:tcp',
    });
    assert.equal(staleEpoch.ok, false);
    assert.equal(staleEpoch.code, 'ticket/revoked');
  });

  it('enforces max_connections concurrency limit and releases slots on unregister', () => {
    const guard = new ChannelTicketGuard({
      publicKey: rawPubB64,
      expectedDomain: 'tunnel',
      expectedNodeId: 'node-target-1',
    });

    const ticket = makeTicket();
    const admit1 = guard.admit({ ticket, requiredAction: 'tunnel:tcp', peerId: 'peer-bob' });
    assert.equal(admit1.ok, true);
    const unreg1 = guard.registerActiveChannel({
      channelId: 'ch-1',
      peerId: 'peer-bob',
      subjectId: 'user-bob',
      epoch: 2,
      maxConnections: 2,
      abort: () => {},
    });

    const admit2 = guard.admit({ ticket, requiredAction: 'tunnel:tcp', peerId: 'peer-bob' });
    assert.equal(admit2.ok, true);
    const unreg2 = guard.registerActiveChannel({
      channelId: 'ch-2',
      peerId: 'peer-bob',
      subjectId: 'user-bob',
      epoch: 2,
      maxConnections: 2,
      abort: () => {},
    });

    // 3rd concurrent connection exceeds max_connections=2
    const admit3 = guard.admit({ ticket, requiredAction: 'tunnel:tcp', peerId: 'peer-bob' });
    assert.equal(admit3.ok, false);
    assert.equal(admit3.status, 429);
    assert.equal(admit3.code, 'channel/max-connections-exceeded');

    // Free one slot -> admitted again
    unreg1();
    const admit4 = guard.admit({ ticket, requiredAction: 'tunnel:tcp', peerId: 'peer-bob' });
    assert.equal(admit4.ok, true);
    unreg2();
    assert.equal(guard.activeCount, 0);
  });

  it('immediately aborts active channels on revoke by newEpoch, peerId, or policyId', () => {
    const guard = new ChannelTicketGuard({
      publicKey: rawPubB64,
      expectedDomain: 'tunnel',
      expectedNodeId: 'node-target-1',
      initialEpoch: 1,
    });

    const aborted = [];
    guard.registerActiveChannel({
      channelId: 'ch-a',
      peerId: 'peer-1',
      subjectId: 'sub-1',
      policyId: 'pol-1',
      epoch: 2,
      abort: (reason) => aborted.push(['ch-a', reason]),
    });
    guard.registerActiveChannel({
      channelId: 'ch-b',
      peerId: 'peer-2',
      subjectId: 'sub-2',
      policyId: 'pol-2',
      epoch: 3,
      abort: (reason) => aborted.push(['ch-b', reason]),
    });
    guard.registerActiveChannel({
      channelId: 'ch-c',
      peerId: 'peer-3',
      subjectId: 'sub-3',
      policyId: 'pol-3',
      epoch: 5,
      abort: (reason) => aborted.push(['ch-c', reason]),
    });

    // 1. Revoke by peerId aborts only ch-a
    const r1 = guard.revoke({ peerId: 'peer-1', reason: 'peer_banned' });
    assert.equal(r1.revokedCount, 1);
    assert.deepEqual(r1.revokedChannelIds, ['ch-a']);
    assert.deepEqual(aborted, [['ch-a', 'peer_banned']]);
    assert.equal(guard.activeCount, 2);

    // 2. Revoke by newEpoch=4 aborts ch-b (epoch 3 < 4), keeps ch-c (epoch 5 >= 4)
    const r2 = guard.revoke({ newEpoch: 4, reason: 'epoch_bumped' });
    assert.equal(r2.revokedCount, 1);
    assert.deepEqual(r2.revokedChannelIds, ['ch-b']);
    assert.equal(guard.currentEpoch, 4);
    assert.equal(guard.activeCount, 1);

    // Old ticket with epoch 2 is now rejected at admit()
    const rejectedOld = guard.admit({ ticket: makeTicket({ revocation_epoch: 2 }), requiredAction: 'tunnel:tcp' });
    assert.equal(rejectedOld.ok, false);
    assert.equal(rejectedOld.code, 'ticket/revoked');

    // 3. Revoke by policyId aborts ch-c
    const r3 = guard.revoke({ policyId: 'pol-3', reason: 'policy_deleted' });
    assert.equal(r3.revokedCount, 1);
    assert.deepEqual(r3.revokedChannelIds, ['ch-c']);
    assert.equal(guard.activeCount, 0);
  });

  it('auto-aborts active channel with ticket_expired when expiresAtMs elapses and clears timer on unregister', async () => {
    const guard = new ChannelTicketGuard({
      publicKey: rawPubB64,
      expectedDomain: 'tunnel',
      expectedNodeId: 'node-target-1',
    });

    // Already-expired expiresAtMs is rejected immediately at registration
    const staleReg = guard.tryRegisterActiveChannel({
      channelId: 'ch-already-expired',
      epoch: 1,
      expiresAtMs: Date.now() - 10,
      abort: () => {},
    });
    assert.equal(staleReg.ok, false);
    if (!staleReg.ok) {
      assert.equal(staleReg.code, 'channel/revoked');
    }

    // Active channel auto-aborts on expiration
    let abortReason = null;
    const expReg = guard.tryRegisterActiveChannel({
      channelId: 'ch-short',
      epoch: 1,
      expiresAtMs: Date.now() + 60,
      abort: (reason) => {
        abortReason = reason;
      },
    });
    assert.equal(expReg.ok, true);
    assert.equal(guard.activeCount, 1);

    // Channel unregistered before expiry must NOT fire abort
    let unregAborted = false;
    const earlyReg = guard.tryRegisterActiveChannel({
      channelId: 'ch-unreg',
      epoch: 1,
      expiresAtMs: Date.now() + 50,
      abort: () => {
        unregAborted = true;
      },
    });
    assert.equal(earlyReg.ok, true);
    if (earlyReg.ok) earlyReg.unregister();

    await new Promise((r) => setTimeout(r, 120));
    assert.equal(abortReason, 'ticket_expired');
    assert.equal(unregAborted, false);
    assert.equal(guard.activeCount, 0);
  });

  it('TargetAddressJail blocks extended cloud IMDS, NAT64, and IPv4-compatible IPv6 ranges by default', async () => {
    const jail = new TargetAddressJail({
      allowedCidrs: ['0.0.0.0/0', '::/0'],
    });
    for (const blocked of [
      'fd00:ec2::254',
      '100.100.100.200',
      '64:ff9b::169.254.169.254',
      '64:ff9b::127.0.0.1',
      '::169.254.169.254',
    ]) {
      const verdict = await jail.resolveAndValidate(blocked, 80);
      assert.equal(verdict.ok, false, `Expected ${blocked} to be blocked`);
      if (!verdict.ok) {
        assert.equal(verdict.code, 'jail/ip-blocked');
      }
    }
  });
});
