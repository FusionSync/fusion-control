import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import net from 'node:net';
import path from 'node:path';
import { describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';

import { ChannelTicketGuard } from '@fusionsync/gatekeeper';
import {
  DEFAULT_TUNNEL_GROUP,
  MAX_CONTROL_FRAME_BYTES,
  PROTOCOL_SOCKS5,
  PROTOCOL_TCP_FORWARD,
  Socks5Atyp,
  Socks5ReplyCode,
  bindRevocationGuard,
  createSocks5ProxyListener,
  createTcpForwardListener,
  encodeControlFrame,
  registerTunnelHandlers,
  validateTargetWithCeilings,
} from '../dist/index.js';

const require = createRequire(import.meta.url);

const DEVICENET_DIR = process.env.DEVICENET_DIR || '/opt/workspace/devicenet';
const LIVE_DERP_URL = (process.env.FUSION_DERP_URL || '').trim();
const FUSION_CONTROL_BIN = process.env.FUSION_CONTROL_BIN || '';

async function loadDeviceNet() {
  const indexPath = path.join(DEVICENET_DIR, 'dist', 'index.js');
  const builtinsPath = path.join(DEVICENET_DIR, 'dist', 'builtins', 'index.js');
  if (!fs.existsSync(indexPath) || !fs.existsSync(builtinsPath)) {
    return null;
  }
  const core = await import(pathToFileURL(indexPath).href);
  const builtins = await import(pathToFileURL(builtinsPath).href);
  return { ...core, ...builtins };
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const addr = s.address();
      const port = addr.port;
      s.close(() => resolve(port));
    });
    s.on('error', reject);
  });
}

function startEchoServer() {
  return new Promise((resolve, reject) => {
    const sockets = new Set();
    const server = net.createServer({ allowHalfOpen: true }, (sock) => {
      sock.setNoDelay(true);
      sockets.add(sock);
      sock.once('close', () => sockets.delete(sock));
      sock.on('data', (chunk) => {
        if (!sock.destroyed && sock.writable) {
          sock.write(chunk);
        }
      });
      sock.on('end', () => {
        if (!sock.destroyed && sock.writable) {
          sock.end();
        }
      });
      sock.on('error', () => {
        sock.destroy();
      });
    });
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        port: addr.port,
        close: async () => {
          for (const s of [...sockets]) s.destroy();
          await new Promise((r) => server.close(() => r()));
        },
      });
    });
  });
}

function startTargetHttpServer(payloadBuf) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      if (req.url === '/blob') {
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(payloadBuf.byteLength),
          'X-Payload-Sha256': sha256Hex(payloadBuf),
        });
        res.end(payloadBuf);
        return;
      }
      const json = Buffer.from(JSON.stringify({ ok: true, path: req.url, host: req.headers.host }), 'utf8');
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Content-Length': String(json.byteLength),
      });
      res.end(json);
    });
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        port: addr.port,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

function createMemoryDeviceNetRuntime(dn, transportMode, derpUrl) {
  let savedKey;
  let savedDevices = [];
  const discovery = new dn.DNManualDiscoveryProvider({
    load: () => savedDevices,
    save: (records) => {
      savedDevices = [...records];
    },
  });
  const runtime = dn.createDeviceNetwork({
    identityStore: {
      load: async () => savedKey,
      save: async (bytes) => {
        savedKey = Uint8Array.from(bytes);
      },
    },
    manualDiscovery: discovery,
  });
  runtime.registerDiscovery(discovery);
  runtime.registerTrust({
    name: 'test-trust',
    authorize: () => ({ kind: 'allow' }),
  });

  let transport;
  if (transportMode === 'derp') {
    transport = new dn.DNDerpTransportProvider({ derpUrls: [derpUrl] });
  } else {
    transport = new dn.DNTcpTransportProvider({
      name: 'lan-tcp',
      type: 'lan-tcp',
      listen: { host: '127.0.0.1', port: 0 },
      advertiseHosts: ['127.0.0.1'],
      capabilities: { multiplex: true, dedicated: false },
      maxPending: 16,
      dialTimeoutMs: 5_000,
      closeTimeoutMs: 2_000,
      allowDial: () => true,
    });
  }
  runtime.registerTransport(transport);
  return { runtime, transport };
}

async function startDeviceNetPair(dn, transportMode, derpUrl) {
  const client = createMemoryDeviceNetRuntime(dn, transportMode, derpUrl);
  const server = createMemoryDeviceNetRuntime(dn, transportMode, derpUrl);
  await Promise.all([client.runtime.start(), server.runtime.start()]);
  if (transportMode === 'derp') {
    await Promise.all([client.transport.waitReady(10_000), server.transport.waitReady(10_000)]);
  }
  client.runtime.addDevice({
    id: server.runtime.localIdentity.id,
    publicKey: server.runtime.localIdentity.publicKey,
    endpoints: server.runtime.getLocalEndpoints(),
  });
  return {
    client: client.runtime,
    server: server.runtime,
    stop: async () => {
      await client.runtime.stop();
      await server.runtime.stop();
    },
  };
}

/**
 * Ticket issuer backed either by the REAL compiled `fusion-control` binary (when
 * `FUSION_CONTROL_BIN` is provided) or a spec-identical offline Ed25519 issuer.
 */
async function createTicketAuthority() {
  if (FUSION_CONTROL_BIN && fs.existsSync(FUSION_CONTROL_BIN)) {
    const port = await getFreePort();
    const baseUrl = `http://127.0.0.1:${port}`;
    const proc = spawn(FUSION_CONTROL_BIN, [], {
      env: {
        ...process.env,
        FUSION_CONTROL_LISTEN_ADDR: `127.0.0.1:${port}`,
        FUSION_CONTROL_PUBLIC_BASE_URL: baseUrl,
        FUSION_CONTROL_DB_DRIVER: 'sqlite',
        FUSION_CONTROL_DB_DSN: ':memory:',
        FUSION_CONTROL_JWT_SECRET: 'tunnel-e2e-test-secret-key-32-bytes!!',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) {
      try {
        const res = await fetch(`${baseUrl}/healthz`);
        if (res.ok) break;
      } catch {
        // retry
      }
      await new Promise((r) => setTimeout(r, 80));
    }

    const reqJson = async (method, p, token, body) => {
      const res = await fetch(`${baseUrl}${p}`, {
        method,
        headers: {
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...(body ? { 'Content-Type': 'application/json' } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
      });
      const data = await res.json();
      return { status: res.status, data };
    };

    // 1. Setup admin (owner) & create guest user
    const setup = await reqJson('POST', '/v1/auth/setup', null, {
      username: 'alice',
      password: 'Password123!',
      displayName: 'Alice Owner',
    });
    assert.equal(setup.status, 201, `fusion-control setup failed: ${JSON.stringify(setup)}`);
    const adminToken = setup.data.token;

    // Verify built-in `tunnel` capability domain is registered!
    const caps = await reqJson('GET', '/v1/policy/capabilities', adminToken);
    assert.equal(caps.status, 200);
    const tunnelDomain = caps.data.domains.find((d) => d.domain === 'tunnel');
    assert.ok(tunnelDomain, 'fusion-control must expose built-in tunnel capability domain');
    assert.ok(tunnelDomain.capabilities.some((c) => c.action === 'tunnel:tcp'));
    assert.ok(tunnelDomain.capabilities.some((c) => c.action === 'tunnel:socks5'));

    // Create guest user Bob
    const bobUser = await reqJson('POST', '/v1/users', adminToken, {
      username: 'bob',
      password: 'Password123!',
      displayName: 'Bob Guest',
      platformRole: 'member',
    });
    assert.equal(bobUser.status, 201);
    const bobId = bobUser.data.id;
    const bobLogin = await reqJson('POST', '/v1/auth/login', null, {
      username: 'bob',
      password: 'Password123!',
    });
    assert.equal(bobLogin.status, 200);
    const bobToken = bobLogin.data.token;

    // Register real DeviceNet node owned by Alice
    const { publicKey: nodePub, privateKey: nodePriv } = generateKeyPairSync('ed25519');
    const spki = nodePub.export({ type: 'spki', format: 'der' });
    const rawNodePub = spki.subarray(spki.length - 32);
    const dnId = `dn_${createHash('sha256').update(rawNodePub).digest('hex').slice(0, 32)}`;

    const ch = await reqJson('POST', '/v1/mesh/devicenet/challenge', adminToken, {});
    assert.equal(ch.status, 200);
    const sig = sign(null, Buffer.from(ch.data.nonce, 'base64'), nodePriv);
    const reg = await reqJson('POST', '/v1/mesh/devicenet/register', adminToken, {
      terminal_id: 'target-tunnel-node',
      device_net_id: dnId,
      public_key: rawNodePub.toString('base64'),
      nonce: ch.data.nonce,
      signature: sig.toString('base64'),
      boot_id: 'boot-1',
      allow_remote_access: true,
    });
    assert.equal(reg.status, 200);
    const nodeId = reg.data.node_id;

    // Issue one owner ticket to grab the live control-plane Ed25519 public key
    const ownerTkt = await reqJson('POST', '/v1/policy/ticket', adminToken, {
      nodeId,
      domain: 'tunnel',
      ttlSeconds: 300,
    });
    assert.equal(ownerTkt.status, 200);
    const publicKey = ownerTkt.data.publicKey;

    let activePolicyIds = [];
    const clearGuestPolicies = async () => {
      for (const pid of activePolicyIds) {
        await reqJson('DELETE', `/v1/policies/${pid}`, adminToken);
      }
      activePolicyIds = [];
    };

    const issueGuestTicket = async ({ actions, conditions }) => {
      await clearGuestPolicies();
      for (const action of actions) {
        const created = await reqJson('POST', '/v1/policies', adminToken, {
          source: 'admin',
          domain: 'tunnel',
          subjectType: 'user',
          subjectId: bobId,
          resourceType: 'node',
          resourceId: nodeId,
          action,
          effect: 'allow',
          conditions,
        });
        assert.equal(created.status, 200, `create policy failed: ${JSON.stringify(created)}`);
        activePolicyIds.push(created.data.id);
      }
      const tkt = await reqJson('POST', '/v1/policy/ticket', bobToken, {
        nodeId,
        domain: 'tunnel',
        ttlSeconds: 300,
      });
      assert.equal(tkt.status, 200, `issue ticket failed: ${JSON.stringify(tkt)}`);
      return tkt.data.ticket;
    };

    const issueOwnerTicket = async () => {
      const tkt = await reqJson('POST', '/v1/policy/ticket', adminToken, {
        nodeId,
        domain: 'tunnel',
        ttlSeconds: 300,
      });
      assert.equal(tkt.status, 200, `issue owner ticket failed: ${JSON.stringify(tkt)}`);
      return tkt.data.ticket;
    };

    return {
      mode: 'live-fusion-control',
      baseUrl,
      adminToken,
      nodeId,
      publicKey,
      issueGuestTicket,
      issueOwnerTicket,
      clearGuestPolicies,
      close: async () => {
        proc.kill('SIGTERM');
        await new Promise((r) => proc.once('exit', r));
      },
    };
  }

  // Fallback self-contained Ed25519 signer matching fusion-control JWT format
  const { publicKey: kpPub, privateKey: kpPriv } = generateKeyPairSync('ed25519');
  const spki = kpPub.export({ type: 'spki', format: 'der' });
  const publicKey = spki.subarray(spki.length - 32).toString('base64');
  const nodeId = '00000000-0000-7000-8000-000000000001';
  let epoch = 1;

  const signJwt = (claims) => {
    const h = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' })).toString('base64url');
    const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const s = sign(null, Buffer.from(`${h}.${p}`, 'ascii'), kpPriv).toString('base64url');
    return `${h}.${p}.${s}`;
  };

  return {
    mode: 'offline-ed25519',
    nodeId,
    publicKey,
    issueGuestTicket: async ({ actions, conditions }) => {
      const now = Math.floor(Date.now() / 1000);
      return signJwt({
        jti: `jti-${Date.now()}-${Math.random()}`,
        sub: 'user-bob',
        domain: 'tunnel',
        node_id: nodeId,
        owner_id: 'user-alice',
        is_owner: false,
        revocation_epoch: epoch,
        allow: actions,
        conditions: conditions ?? {},
        iat: now - 5,
        exp: now + 300,
      });
    },
    close: async () => {},
  };
}

/** Sends `payload` over TCP, half-closes write side, and reads until EOF. */
function tcpEchoExchange(host, port, payload) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host, port });
    const chunks = [];
    sock.once('error', reject);
    sock.on('data', (c) => chunks.push(c));
    sock.once('end', () => resolve(Buffer.concat(chunks)));
    sock.once('connect', () => {
      sock.end(payload);
    });
  });
}

/** Performs RFC 1928 SOCKS5 handshake (optional RFC 1929 user/pass) and returns { replyCode, socket }. */
async function socks5Connect({
  proxyHost,
  proxyPort,
  atyp,
  targetHost,
  targetPort,
  auth,
}) {
  const sock = net.createConnection({ host: proxyHost, port: proxyPort });
  await new Promise((resolve, reject) => {
    sock.once('connect', resolve);
    sock.once('error', reject);
  });

  let buf = Buffer.alloc(0);
  let closed = false;
  let sockErr = null;
  let wake = null;
  const onData = (c) => {
    buf = buf.byteLength === 0 ? c : Buffer.concat([buf, c]);
    sock.pause();
    if (wake) {
      const fn = wake;
      wake = null;
      fn();
    }
  };
  const onEnd = () => {
    closed = true;
    if (wake) {
      const fn = wake;
      wake = null;
      fn();
    }
  };
  const onErr = (e) => {
    sockErr = e;
    closed = true;
    if (wake) {
      const fn = wake;
      wake = null;
      fn();
    }
  };
  sock.on('data', onData);
  sock.on('end', onEnd);
  sock.on('close', onEnd);
  sock.on('error', onErr);

  const readExact = async (n) => {
    while (buf.byteLength < n) {
      if (sockErr) throw sockErr;
      if (closed) throw new Error(`SOCKS5 proxy closed before ${n} bytes`);
      sock.resume();
      await new Promise((r) => {
        wake = r;
      });
    }
    const out = Buffer.from(buf.subarray(0, n));
    buf = buf.subarray(n);
    return out;
  };

  try {
    // Greeting
    if (auth) {
      sock.write(Buffer.from([0x05, 0x01, 0x02]));
      const sel = await readExact(2);
      assert.equal(sel[0], 0x05);
      assert.equal(sel[1], 0x02);
      const uBuf = Buffer.from(auth.username, 'utf8');
      const pBuf = Buffer.from(auth.password, 'utf8');
      sock.write(Buffer.concat([Buffer.from([0x01, uBuf.byteLength]), uBuf, Buffer.from([pBuf.byteLength]), pBuf]));
      const authRes = await readExact(2);
      if (authRes[1] !== 0x00) {
        sock.destroy();
        return { replyCode: 0xff, authFailed: true, socket: null };
      }
    } else {
      sock.write(Buffer.from([0x05, 0x01, 0x00]));
      const sel = await readExact(2);
      assert.equal(sel[0], 0x05);
      assert.equal(sel[1], 0x00);
    }

    // CONNECT request
    let addrPart;
    if (atyp === Socks5Atyp.IPv4) {
      addrPart = Buffer.from(targetHost.split('.').map(Number));
    } else if (atyp === Socks5Atyp.Domain) {
      const d = Buffer.from(targetHost, 'utf8');
      addrPart = Buffer.concat([Buffer.from([d.byteLength]), d]);
    } else {
      throw new Error(`Unsupported test ATYP ${atyp}`);
    }
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);
    sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, atyp]), addrPart, portBuf]));

    // Reply header
    const repHdr = await readExact(4);
    assert.equal(repHdr[0], 0x05);
    const replyCode = repHdr[1];
    const repAtyp = repHdr[3];
    if (repAtyp === Socks5Atyp.IPv4) {
      await readExact(4);
    } else if (repAtyp === Socks5Atyp.IPv6) {
      await readExact(16);
    } else if (repAtyp === Socks5Atyp.Domain) {
      const l = (await readExact(1))[0];
      await readExact(l);
    }
    await readExact(2); // bound port

    // Detach helper listeners & push leftover back
    sock.off('data', onData);
    sock.off('end', onEnd);
    sock.off('close', onEnd);
    sock.off('error', onErr);
    if (buf.byteLength > 0) {
      sock.unshift(buf);
    }

    if (replyCode !== Socks5ReplyCode.Succeeded) {
      sock.destroy();
      return { replyCode, socket: null };
    }
    sock.resume();
    return { replyCode, socket: sock };
  } catch (err) {
    sock.destroy();
    throw err;
  }
}

function httpOverSocket(sock, reqPath, hostHeader) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    sock.once('error', reject);
    sock.on('data', (c) => chunks.push(c));
    sock.once('end', () => {
      const raw = Buffer.concat(chunks);
      const sep = raw.indexOf('\r\n\r\n');
      assert.ok(sep !== -1, 'expected HTTP response header separator');
      const head = raw.subarray(0, sep).toString('utf8');
      const body = raw.subarray(sep + 4);
      const statusLine = head.split('\r\n')[0];
      resolve({ statusLine, head, body });
    });
    sock.write(
      `GET ${reqPath} HTTP/1.1\r\nHost: ${hostHeader}\r\nConnection: close\r\n\r\n`,
    );
  });
}

describe('@fusionsync/tunnel exports & framing', () => {
  it('exports all tunnel primitives from ESM and CJS builds', () => {
    const cjs = require('../dist/index.cjs');
    assert.equal(cjs.PROTOCOL_TCP_FORWARD, '/fusion/tcp-forward/1.0.0');
    assert.equal(cjs.PROTOCOL_SOCKS5, '/fusion/socks5/1.0.0');
    assert.equal(cjs.DEFAULT_TUNNEL_GROUP, 'tunnel');
    assert.equal(typeof cjs.createTcpForwardListener, 'function');
    assert.equal(typeof cjs.createSocks5ProxyListener, 'function');
    assert.equal(typeof cjs.registerTunnelHandlers, 'function');
    assert.equal(typeof cjs.bindRevocationGuard, 'function');
    assert.equal(PROTOCOL_TCP_FORWARD, '/fusion/tcp-forward/1.0.0');
    assert.equal(PROTOCOL_SOCKS5, '/fusion/socks5/1.0.0');
    assert.equal(DEFAULT_TUNNEL_GROUP, 'tunnel');
  });

  it('rejects oversized control frames above 16 KiB', () => {
    assert.throws(
      () => encodeControlFrame({ huge: 'x'.repeat(MAX_CONTROL_FRAME_BYTES + 128) }),
      { code: 'tunnel/frame-too-large' },
    );
  });

  it('bindRevocationGuard wires policy.revoked & node.access_changed directly to guard.revoke', () => {
    const { publicKey } = generateKeyPairSync('ed25519');
    const guard = new ChannelTicketGuard({
      publicKey,
      expectedDomain: 'tunnel',
      expectedNodeId: 'node-1',
    });

    const listeners = { 'policy.revoked': new Set(), 'node.access_changed': new Set() };
    const fakeSignal = {
      on(event, fn) {
        listeners[event].add(fn);
        return () => listeners[event].delete(fn);
      },
      off(event, fn) {
        listeners[event].delete(fn);
      },
    };

    const aborted = [];
    guard.registerActiveChannel({
      channelId: 'ch-1',
      subjectId: 'user-a',
      domain: 'tunnel',
      epoch: 1,
      abort: (reason) => aborted.push(['ch-1', reason]),
    });
    guard.registerActiveChannel({
      channelId: 'ch-2',
      subjectId: 'user-b',
      domain: 'tunnel',
      epoch: 2,
      abort: (reason) => aborted.push(['ch-2', reason]),
    });

    const revocationEvents = [];
    const unbind = bindRevocationGuard(fakeSignal, guard, {
      nodeId: 'node-1',
      onRevoked: (event, result) => revocationEvents.push({ event, result }),
    });

    // Ignore events for other nodes
    for (const fn of listeners['policy.revoked']) {
      fn({ node_id: 'other-node', revocation_epoch: 5, reason: 'other' });
    }
    assert.equal(guard.activeCount, 2);

    // Policy revoked for user-a at epoch 2 aborts ch-1 only
    for (const fn of listeners['policy.revoked']) {
      fn({
        node_id: 'node-1',
        subject_type: 'user',
        subject_id: 'user-a',
        domain: 'tunnel',
        revocation_epoch: 2,
        reason: 'policy_deleted',
      });
    }
    assert.equal(guard.activeCount, 1);
    assert.deepEqual(aborted, [['ch-1', 'policy_deleted']]);

    // node.access_changed allow_remote_access=false aborts all remaining channels
    // AND reports exact revokedCount=1 (not overwritten to 0 by a second revoke call!)
    for (const fn of listeners['node.access_changed']) {
      fn({
        node_id: 'node-1',
        allow_remote_access: false,
        revocation_epoch: 3,
        reason: 'node_access_updated',
      });
    }
    assert.equal(guard.activeCount, 0);
    assert.equal(guard.currentEpoch, 3);
    assert.deepEqual(aborted, [
      ['ch-1', 'policy_deleted'],
      ['ch-2', 'node_access_updated'],
    ]);
    const accessRevoked = revocationEvents.find((e) => e.event === 'node.access_changed');
    assert.ok(accessRevoked, 'expected onRevoked callback for node.access_changed');
    assert.equal(accessRevoked.result.revokedCount, 1);
    assert.deepEqual(accessRevoked.result.revokedChannelIds, ['ch-2']);
    assert.equal(accessRevoked.result.currentEpoch, 3);

    unbind();
    assert.equal(listeners['policy.revoked'].size, 0);
    assert.equal(listeners['node.access_changed'].size, 0);
  });

  it('validateTargetWithCeilings allows ticket non-loopback CIDRs when only serverAllowedPorts is set', async () => {
    const allowed = await validateTargetWithCeilings(
      '10.20.30.40',
      8080,
      { allowed_cidrs: ['10.20.0.0/16'] },
      { serverAllowedPorts: ['8080', '8443'] },
    );
    assert.equal(allowed.ok, true, 'setting only serverAllowedPorts must not collapse CIDRs to loopback');

    const deniedPort = await validateTargetWithCeilings(
      '10.20.30.40',
      22,
      { allowed_cidrs: ['10.20.0.0/16'] },
      { serverAllowedPorts: ['8080', '8443'] },
    );
    assert.equal(deniedPort.ok, false);
    if (!deniedPort.ok) {
      assert.equal(deniedPort.code, 'jail/port-not-allowed');
    }

    const deniedBlocked = await validateTargetWithCeilings(
      '169.254.169.254',
      8080,
      { allowed_cidrs: ['0.0.0.0/0'] },
      { serverAllowedPorts: ['8080'] },
    );
    assert.equal(deniedBlocked.ok, false);
    if (!deniedBlocked.ok) {
      assert.equal(deniedBlocked.code, 'jail/ip-blocked');
    }
  });
});

describe('@fusionsync/tunnel real DeviceNet E2E (LIVE DERP + LAN TCP + Zero-Trust + SSRF + Live Revocation)', async () => {
  const dn = await loadDeviceNet();
  if (!dn) {
    it('skips DeviceNet E2E when DEVICENET_DIR is absent', () => {
      assert.ok(true);
    });
    return;
  }

  it('1. LIVE DERP: TCP Port Forward (>= 512 KiB SHA-256 + 3 concurrent streams) & SOCKS5 (IPv4 + remote hostname + HTTP 200)', { skip: !LIVE_DERP_URL }, async () => {
    const authority = await createTicketAuthority();
    const echoSrv = await startEchoServer();
    const blobPayload = randomBytes(640 * 1024); // 640 KiB (> 512 KiB)
    const httpSrv = await startTargetHttpServer(blobPayload);
    const pair = await startDeviceNetPair(dn, 'derp', LIVE_DERP_URL);

    try {
      const guard = new ChannelTicketGuard({
        publicKey: authority.publicKey,
        expectedDomain: 'tunnel',
        expectedNodeId: authority.nodeId,
      });

      const serverHandle = registerTunnelHandlers(pair.server, {
        guard,
        resolver: async (hostname) => {
          if (hostname === 'local-app.internal') {
            return [{ address: '127.0.0.1', family: 4 }];
          }
          throw new Error('ENOTFOUND');
        },
      });

      const fullTicket = await authority.issueGuestTicket({
        actions: ['tunnel:tcp', 'tunnel:socks5'],
        conditions: {
          allowed_cidrs: ['127.0.0.1/32'],
          allowed_ports: [`${echoSrv.port}`, `${httpSrv.port}`],
          max_connections: 10,
        },
      });

      // A. TCP Port Forward over LIVE DERP: 640 KiB SHA-256 verified payload + 3 concurrent streams
      const tcpListener = await createTcpForwardListener(pair.client, {
        peerId: pair.server.localIdentity.id,
        getTicket: () => fullTicket,
        targetHost: '127.0.0.1',
        targetPort: echoSrv.port,
        group: 'tunnel',
      });

      try {
        const bigPayload = randomBytes(640 * 1024);
        const echoed = await tcpEchoExchange(
          tcpListener.address.host,
          tcpListener.address.port,
          bigPayload,
        );
        assert.equal(echoed.byteLength, bigPayload.byteLength);
        assert.equal(sha256Hex(echoed), sha256Hex(bigPayload), '640 KiB DERP TCP forward SHA-256 mismatch');

        // Verify channel uses dedicated `tunnel` group
        const conns = pair.client.getConnections(pair.server.localIdentity.id);
        assert.ok(
          conns.some((c) => c.group === 'tunnel'),
          `expected dedicated 'tunnel' connection group, got ${JSON.stringify(conns.map((c) => c.group))}`,
        );

        // 3 concurrent TCP forward streams over live DERP
        const payloads = [randomBytes(128 * 1024), randomBytes(128 * 1024), randomBytes(128 * 1024)];
        const results = await Promise.all(
          payloads.map((p) => tcpEchoExchange(tcpListener.address.host, tcpListener.address.port, p)),
        );
        for (let i = 0; i < payloads.length; i += 1) {
          assert.equal(sha256Hex(results[i]), sha256Hex(payloads[i]), `concurrent DERP stream ${i} mismatch`);
        }
      } finally {
        await tcpListener.close();
      }

      // B. SOCKS5 Proxy over LIVE DERP: IPv4 ATYP + Domain ATYP (remote DNS) -> HTTP 200 + 640 KiB blob
      const socks5 = await createSocks5ProxyListener(pair.client, {
        peerId: pair.server.localIdentity.id,
        getTicket: () => fullTicket,
        group: 'tunnel',
      });

      try {
        // B1. SOCKS5 IPv4 CONNECT to remote HTTP target (/blob 640 KiB)
        const s1 = await socks5Connect({
          proxyHost: socks5.address.host,
          proxyPort: socks5.address.port,
          atyp: Socks5Atyp.IPv4,
          targetHost: '127.0.0.1',
          targetPort: httpSrv.port,
        });
        assert.equal(s1.replyCode, Socks5ReplyCode.Succeeded);
        const r1 = await httpOverSocket(s1.socket, '/blob', `127.0.0.1:${httpSrv.port}`);
        assert.ok(r1.statusLine.includes('200 OK'), `expected 200 OK, got ${r1.statusLine}`);
        assert.equal(sha256Hex(r1.body), sha256Hex(blobPayload));

        // B2. SOCKS5 Domain ATYP (resolved remotely by TargetAddressJail -> pinned 127.0.0.1)
        const s2 = await socks5Connect({
          proxyHost: socks5.address.host,
          proxyPort: socks5.address.port,
          atyp: Socks5Atyp.Domain,
          targetHost: 'local-app.internal',
          targetPort: httpSrv.port,
        });
        assert.equal(s2.replyCode, Socks5ReplyCode.Succeeded);
        const r2 = await httpOverSocket(s2.socket, '/hello?via=derp', 'local-app.internal');
        assert.ok(r2.statusLine.includes('200 OK'));
        const jsonBody = JSON.parse(r2.body.toString('utf8'));
        assert.equal(jsonBody.ok, true);
        assert.equal(jsonBody.path, '/hello?via=derp');
      } finally {
        await socks5.close();
      }

      await serverHandle.dispose();
    } finally {
      await pair.stop();
      await httpSrv.close();
      await echoSrv.close();
      await authority.close();
    }
  });

  it('2. LAN TCP: Zero-Trust admission, SSRF & DNS-rebinding defense, max_connections, RFC 1929 auth, and <1s live revocation', async () => {
    const authority = await createTicketAuthority();
    const echoSrv = await startEchoServer();
    const httpSrv = await startTargetHttpServer(Buffer.from('lan-http-ok'));
    const pair = await startDeviceNetPair(dn, 'lan-tcp');

    try {
      const deniedLog = [];
      const guard = new ChannelTicketGuard({
        publicKey: authority.publicKey,
        expectedDomain: 'tunnel',
        expectedNodeId: authority.nodeId,
      });

      const serverHandle = registerTunnelHandlers(pair.server, {
        guard,
        resolver: async (hostname) => {
          if (hostname === 'good.internal') {
            return [{ address: '127.0.0.1', family: 4 }];
          }
          if (hostname === 'rebind-imds.evil') {
            return [
              { address: '127.0.0.1', family: 4 },
              { address: '169.254.169.254', family: 4 },
            ];
          }
          if (hostname === 'rebind-mapped.evil') {
            return [
              { address: '127.0.0.1', family: 4 },
              { address: '::ffff:169.254.169.254', family: 6 },
            ];
          }
          if (hostname === 'rebind-lan.evil') {
            return [
              { address: '127.0.0.1', family: 4 },
              { address: '192.168.55.10', family: 4 },
            ];
          }
          throw new Error('ENOTFOUND');
        },
        onDenied: (info) => deniedLog.push(info),
      });

      let currentTicket = '';
      const socks5 = await createSocks5ProxyListener(pair.client, {
        peerId: pair.server.localIdentity.id,
        getTicket: () => currentTicket,
        auth: { username: 'local-user', password: 'local-password' },
      });

      try {
        // 2a. Local RFC 1929 SOCKS5 wrong credentials rejected before even hitting remote peer
        const badAuth = await socks5Connect({
          proxyHost: socks5.address.host,
          proxyPort: socks5.address.port,
          atyp: Socks5Atyp.IPv4,
          targetHost: '127.0.0.1',
          targetPort: httpSrv.port,
          auth: { username: 'local-user', password: 'wrong' },
        });
        assert.equal(badAuth.authFailed, true);

        const validAuth = { username: 'local-user', password: 'local-password' };

        // 2b-tcp. Direct TCP Port Forward rejection checks: ticketless, wrong-action, metadata IP, disallowed port
        const tcpErrors = [];
        let tcpTicket = '';
        let tcpTargetHost = '127.0.0.1';
        let tcpTargetPort = echoSrv.port;
        const probeTcpReject = async (ticket, host, port) => {
          tcpErrors.length = 0;
          tcpTicket = ticket;
          tcpTargetHost = host;
          tcpTargetPort = port;
          const fwd = await createTcpForwardListener(pair.client, {
            peerId: pair.server.localIdentity.id,
            getTicket: () => tcpTicket,
            targetHost: tcpTargetHost,
            targetPort: tcpTargetPort,
            onError: (err) => tcpErrors.push(err),
          });
          try {
            const s = net.createConnection({ host: fwd.address.host, port: fwd.address.port });
            await new Promise((resolve) => {
              s.on('error', () => {});
              s.once('close', resolve);
            });
          } finally {
            await fwd.close();
          }
          return tcpErrors[0];
        };

        const tcpNoTktErr = await probeTcpReject('', '127.0.0.1', echoSrv.port);
        assert.equal(tcpNoTktErr?.code, 'ticket/missing');

        const socksOnlyTicket = await authority.issueGuestTicket({
          actions: ['tunnel:socks5'],
          conditions: { allowed_cidrs: ['127.0.0.1/32'], allowed_ports: [`${echoSrv.port}`] },
        });
        const tcpWrongActErr = await probeTcpReject(socksOnlyTicket, '127.0.0.1', echoSrv.port);
        assert.equal(tcpWrongActErr?.code, 'channel/action-denied');

        const broadTcpTicket = await authority.issueGuestTicket({
          actions: ['tunnel:tcp'],
          conditions: { allowed_cidrs: ['0.0.0.0/0', '::/0'], allowed_ports: ['80', `${echoSrv.port}`] },
        });
        const tcpImdsErr = await probeTcpReject(broadTcpTicket, '169.254.169.254', 80);
        assert.equal(tcpImdsErr?.code, 'jail/ip-blocked');
        const tcpMappedImdsErr = await probeTcpReject(broadTcpTicket, '::ffff:169.254.169.254', 80);
        assert.equal(tcpMappedImdsErr?.code, 'jail/ip-blocked');
        const tcpBadPortErr = await probeTcpReject(broadTcpTicket, '127.0.0.1', httpSrv.port);
        assert.equal(tcpBadPortErr?.code, 'jail/port-not-allowed');

        // 2b. Ticketless / malformed ticket rejected with SOCKS5 0x02 (Connection Not Allowed)
        currentTicket = '';
        const noTkt = await socks5Connect({
          proxyHost: socks5.address.host,
          proxyPort: socks5.address.port,
          atyp: Socks5Atyp.IPv4,
          targetHost: '127.0.0.1',
          targetPort: httpSrv.port,
          auth: validAuth,
        });
        assert.equal(noTkt.replyCode, Socks5ReplyCode.ConnectionNotAllowed);

        // 2c. Wrong action: tunnel:tcp-only ticket rejected on SOCKS5 (0x02)
        const tcpOnlyTicket = await authority.issueGuestTicket({
          actions: ['tunnel:tcp'],
          conditions: {
            allowed_cidrs: ['127.0.0.1/32'],
            allowed_ports: [`${echoSrv.port}`],
            max_connections: 2,
          },
        });
        currentTicket = tcpOnlyTicket;
        const wrongAction = await socks5Connect({
          proxyHost: socks5.address.host,
          proxyPort: socks5.address.port,
          atyp: Socks5Atyp.IPv4,
          targetHost: '127.0.0.1',
          targetPort: echoSrv.port,
          auth: validAuth,
        });
        assert.equal(wrongAction.replyCode, Socks5ReplyCode.ConnectionNotAllowed);
        assert.ok(deniedLog.some((d) => d.code === 'channel/action-denied'));

        // 2d. Broad ticket (0.0.0.0/0 + ::/0) STILL hard-blocks cloud metadata & IPv4-mapped metadata & disallowed port & DNS rebinding!
        const broadSocksTicket = await authority.issueGuestTicket({
          actions: ['tunnel:socks5'],
          conditions: {
            allowed_cidrs: ['0.0.0.0/0', '::/0'],
            allowed_ports: [`${httpSrv.port}`, '80'],
          },
        });
        currentTicket = broadSocksTicket;

        // Disallowed port -> 0x02
        const badPort = await socks5Connect({
          proxyHost: socks5.address.host,
          proxyPort: socks5.address.port,
          atyp: Socks5Atyp.IPv4,
          targetHost: '127.0.0.1',
          targetPort: echoSrv.port,
          auth: validAuth,
        });
        assert.equal(badPort.replyCode, Socks5ReplyCode.ConnectionNotAllowed);
        assert.ok(deniedLog.some((d) => d.code === 'jail/port-not-allowed'));

        // Cloud metadata 169.254.169.254 -> 0x02 (jail/ip-blocked)
        const imdsV4 = await socks5Connect({
          proxyHost: socks5.address.host,
          proxyPort: socks5.address.port,
          atyp: Socks5Atyp.IPv4,
          targetHost: '169.254.169.254',
          targetPort: 80,
          auth: validAuth,
        });
        assert.equal(imdsV4.replyCode, Socks5ReplyCode.ConnectionNotAllowed);
        assert.ok(deniedLog.some((d) => d.code === 'jail/ip-blocked'));

        // IPv4-mapped IPv6 cloud metadata ::ffff:169.254.169.254 via Domain -> 0x02 (jail/ip-blocked)
        const imdsMapped = await socks5Connect({
          proxyHost: socks5.address.host,
          proxyPort: socks5.address.port,
          atyp: Socks5Atyp.Domain,
          targetHost: '::ffff:169.254.169.254',
          targetPort: 80,
          auth: validAuth,
        });
        assert.equal(imdsMapped.replyCode, Socks5ReplyCode.ConnectionNotAllowed);

        // DNS rebinding to IMDS & mapped IMDS -> 0x02 (jail/ip-blocked)
        for (const evilHost of ['rebind-imds.evil', 'rebind-mapped.evil']) {
          const rebindRes = await socks5Connect({
            proxyHost: socks5.address.host,
            proxyPort: socks5.address.port,
            atyp: Socks5Atyp.Domain,
            targetHost: evilHost,
            targetPort: 80,
            auth: validAuth,
          });
          assert.equal(rebindRes.replyCode, Socks5ReplyCode.ConnectionNotAllowed, `expected ${evilHost} blocked`);
        }

        // Loopback-scoped ticket blocks DNS rebind to LAN IP 192.168.55.10
        const scopedTicket = await authority.issueGuestTicket({
          actions: ['tunnel:tcp', 'tunnel:socks5'],
          conditions: {
            allowed_cidrs: ['127.0.0.1/32'],
            allowed_ports: [`${echoSrv.port}`, `${httpSrv.port}`],
            max_connections: 2,
          },
        });
        currentTicket = scopedTicket;

        const rebindLan = await socks5Connect({
          proxyHost: socks5.address.host,
          proxyPort: socks5.address.port,
          atyp: Socks5Atyp.Domain,
          targetHost: 'rebind-lan.evil',
          targetPort: httpSrv.port,
          auth: validAuth,
        });
        assert.equal(rebindLan.replyCode, Socks5ReplyCode.ConnectionNotAllowed);
        assert.ok(deniedLog.some((d) => d.code === 'jail/ip-not-allowed'));

        // Valid LAN TCP SOCKS5 request to good.internal -> 200 OK
        const okLan = await socks5Connect({
          proxyHost: socks5.address.host,
          proxyPort: socks5.address.port,
          atyp: Socks5Atyp.Domain,
          targetHost: 'good.internal',
          targetPort: httpSrv.port,
          auth: validAuth,
        });
        assert.equal(okLan.replyCode, Socks5ReplyCode.Succeeded);
        const httpResp = await httpOverSocket(okLan.socket, '/lan-check', 'good.internal');
        assert.ok(httpResp.statusLine.includes('200 OK'));

        // 2e. max_connections=2 enforcement + < 1s LIVE REVOCATION of both TCP forward & SOCKS5!
        const tcpFwd = await createTcpForwardListener(pair.client, {
          peerId: pair.server.localIdentity.id,
          getTicket: () => scopedTicket,
          targetHost: '127.0.0.1',
          targetPort: echoSrv.port,
        });

        try {
          // Open active stream #1: TCP forward
          const activeTcp = net.createConnection({
            host: tcpFwd.address.host,
            port: tcpFwd.address.port,
          });
          await new Promise((resolve, reject) => {
            activeTcp.once('connect', resolve);
            activeTcp.once('error', reject);
          });
          activeTcp.write('ping-tcp');
          const tcpEcho = await new Promise((resolve, reject) => {
            activeTcp.once('data', resolve);
            activeTcp.once('error', reject);
          });
          assert.equal(tcpEcho.toString('utf8'), 'ping-tcp');

          // Open active stream #2: SOCKS5
          const activeSocks = await socks5Connect({
            proxyHost: socks5.address.host,
            proxyPort: socks5.address.port,
            atyp: Socks5Atyp.IPv4,
            targetHost: '127.0.0.1',
            targetPort: echoSrv.port,
            auth: validAuth,
          });
          assert.equal(activeSocks.replyCode, Socks5ReplyCode.Succeeded);
          activeSocks.socket.write('ping-socks');
          const socksEcho = await new Promise((resolve, reject) => {
            activeSocks.socket.once('data', resolve);
            activeSocks.socket.once('error', reject);
          });
          assert.equal(socksEcho.toString('utf8'), 'ping-socks');

          assert.equal(guard.activeCount, 2, 'expected 2 active registered tunnel channels');

          // Stream #3 must be rejected due to max_connections=2!
          const overLimit = await socks5Connect({
            proxyHost: socks5.address.host,
            proxyPort: socks5.address.port,
            atyp: Socks5Atyp.IPv4,
            targetHost: '127.0.0.1',
            targetPort: echoSrv.port,
            auth: validAuth,
          });
          assert.equal(overLimit.replyCode, Socks5ReplyCode.ConnectionNotAllowed);
          assert.ok(deniedLog.some((d) => d.code === 'channel/max-connections-exceeded'));

          // LIVE REVOCATION: revoke by bumping epoch -> BOTH streaming sockets MUST close in < 1s!
          const tcpClosed = new Promise((resolve) => activeTcp.once('close', () => resolve(Date.now())));
          const socksClosed = new Promise((resolve) =>
            activeSocks.socket.once('close', () => resolve(Date.now())),
          );
          activeTcp.on('error', () => {});
          activeSocks.socket.on('error', () => {});

          const revokeStart = Date.now();
          const maxActiveEpoch = Math.max(
            guard.currentEpoch,
            ...guard.getActiveChannels().map((ch) => ch.epoch),
          );
          const revRes = guard.revoke({
            newEpoch: maxActiveEpoch + 1,
            reason: 'policy_revoked_live',
          });
          assert.equal(revRes.revokedCount, 2);
          assert.equal(guard.activeCount, 0);

          const [tcpCloseAt, socksCloseAt] = await Promise.all([tcpClosed, socksClosed]);
          const tcpElapsed = tcpCloseAt - revokeStart;
          const socksElapsed = socksCloseAt - revokeStart;
          assert.ok(tcpElapsed < 1000, `TCP forward revocation took ${tcpElapsed}ms (expected < 1000ms)`);
          assert.ok(socksElapsed < 1000, `SOCKS5 revocation took ${socksElapsed}ms (expected < 1000ms)`);

          // Re-attempting with the revoked ticket is immediately rejected (`ticket/revoked`)
          const afterRevoke = await socks5Connect({
            proxyHost: socks5.address.host,
            proxyPort: socks5.address.port,
            atyp: Socks5Atyp.IPv4,
            targetHost: '127.0.0.1',
            targetPort: echoSrv.port,
            auth: validAuth,
          });
          assert.equal(afterRevoke.replyCode, Socks5ReplyCode.ConnectionNotAllowed);
          assert.ok(deniedLog.some((d) => d.code === 'ticket/revoked'));
        } finally {
          await tcpFwd.close();
        }
      } finally {
        await socks5.close();
      }

      await serverHandle.dispose();
    } finally {
      await pair.stop();
      await httpSrv.close();
      await echoSrv.close();
      await authority.close();
    }
  });

  it('3. LIVE bindRevocationGuard + SignalClient end-to-end revocation & ownerDefaultCidrs opt-in', async () => {
    const authority = await createTicketAuthority();
    if (authority.mode !== 'live-fusion-control') {
      await authority.close();
      return;
    }

    const { FusionControlClient, SignalClient } = await import(
      pathToFileURL(path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../node/dist/index.js')).href
    );

    const echoSrv = await startEchoServer();
    const pair = await startDeviceNetPair(dn, 'lan-tcp');

    try {
      const control = new FusionControlClient({
        baseUrl: authority.baseUrl,
        token: authority.adminToken,
      });
      const { publicKey } = await control.policy.getPublicKey();
      assert.equal(publicKey, authority.publicKey);

      const guard = new ChannelTicketGuard({
        publicKey,
        expectedDomain: 'tunnel',
        expectedNodeId: authority.nodeId,
      });

      const serverHandle = registerTunnelHandlers(pair.server, {
        guard,
        ownerDefaultCidrs: ['127.0.0.1/32', '::1/128', '10.0.0.0/8'],
        resolver: async (hostname) => {
          if (hostname === 'lan-target.internal') {
            return [{ address: '10.1.2.3', family: 4 }];
          }
          return [{ address: '127.0.0.1', family: 4 }];
        },
      });

      // 1-line live revocation wiring via SignalClient -> bindRevocationGuard!
      const signalClient = new SignalClient({
        client: control,
        terminalId: 'target-tunnel-node',
        reconnect: false,
      });
      const revokedEvents = [];
      const unbind = bindRevocationGuard(signalClient, guard, {
        nodeId: authority.nodeId,
        onRevoked: (ev, res) => revokedEvents.push({ ev, res }),
      });
      await signalClient.connect();

      const guestTicket = await authority.issueGuestTicket({
        actions: ['tunnel:tcp'],
        conditions: {
          allowed_cidrs: ['127.0.0.1/32'],
          allowed_ports: [`${echoSrv.port}`],
          max_connections: 4,
        },
      });

      const tcpFwd = await createTcpForwardListener(pair.client, {
        peerId: pair.server.localIdentity.id,
        getTicket: () => guestTicket,
        targetHost: '127.0.0.1',
        targetPort: echoSrv.port,
      });

      try {
        const sock = net.createConnection({ host: tcpFwd.address.host, port: tcpFwd.address.port });
        sock.on('error', () => {});
        await new Promise((resolve, reject) => {
          sock.once('connect', resolve);
          sock.once('error', reject);
        });
        sock.write('live-revocation-check');
        const echoed = await new Promise((resolve, reject) => {
          sock.once('data', resolve);
          sock.once('error', reject);
        });
        assert.equal(echoed.toString('utf8'), 'live-revocation-check');
        assert.equal(guard.activeCount, 1);

        const closedPromise = new Promise((resolve) => sock.once('close', () => resolve(Date.now())));
        const startMs = Date.now();

        // Delete guest policy on live fusion-control -> WS pushes policy.revoked -> bindRevocationGuard aborts stream!
        await authority.clearGuestPolicies();

        const closedAt = await closedPromise;
        assert.ok(closedAt - startMs < 2000, `live WS revocation took ${closedAt - startMs}ms`);
        assert.equal(guard.activeCount, 0);
        assert.ok(revokedEvents.some((e) => e.ev === 'policy.revoked' && e.res.revokedCount >= 1));
      } finally {
        await tcpFwd.close();
        unbind();
        signalClient.close();
      }

      await serverHandle.dispose();
    } finally {
      await pair.stop();
      await echoSrv.close();
      await authority.close();
    }
  });
});
