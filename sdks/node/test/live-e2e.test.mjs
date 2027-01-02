import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { existsSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import test from 'node:test';

import {
  FusionControlClient,
  HMACWebhookVerifier,
  SignalClient,
  isFusionApiError,
} from '../dist/index.js';

function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
  });
}

async function waitForHealthz(baseUrl, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/healthz`);
      if (res.ok) return;
    } catch {
      // retry until ready
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for ${baseUrl}/healthz`);
}

async function startLiveControlServer(binaryPath) {
  const port = await findFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const proc = spawn(binaryPath, [], {
    env: {
      ...process.env,
      FUSION_CONTROL_LISTEN_ADDR: `127.0.0.1:${port}`,
      FUSION_CONTROL_PUBLIC_BASE_URL: baseUrl,
      FUSION_CONTROL_DB_DRIVER: 'sqlite',
      FUSION_CONTROL_DB_DSN: ':memory:',
      FUSION_CONTROL_JWT_SECRET: 'node-sdk-e2e-jwt-secret-32-bytes!!',
      FUSION_WEBHOOK_ALLOW_PRIVATE_CIDRS: '127.0.0.0/8,::1/128',
      FUSION_WEBHOOK_BASE_BACKOFF: '20ms',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stderrBuf = '';
  proc.stderr.on('data', (chunk) => {
    stderrBuf += chunk.toString();
  });

  try {
    await waitForHealthz(baseUrl);
  } catch (err) {
    proc.kill('SIGTERM');
    throw new Error(`${err.message}\nstderr:\n${stderrBuf}`);
  }

  return {
    baseUrl,
    stop: async () => {
      if (proc.exitCode === null) {
        proc.kill('SIGTERM');
        await new Promise((resolve) => {
          const timer = setTimeout(() => {
            proc.kill('SIGKILL');
            resolve();
          }, 5000);
          proc.once('exit', () => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
    },
  };
}

async function registerLiveNode(baseUrl, token, displayName) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const rawPub = spkiDer.subarray(spkiDer.length - 32);
  const deviceNetId = `dn_${createHash('sha256').update(rawPub).digest('hex').slice(0, 32)}`;
  const pubB64 = rawPub.toString('base64');

  const chRes = await fetch(`${baseUrl}/v1/mesh/devicenet/challenge`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ device_net_id: deviceNetId, public_key: pubB64 }),
  });
  assert.equal(chRes.status, 200);
  const { nonce } = await chRes.json();
  const signature = sign(null, Buffer.from(nonce, 'base64'), privateKey).toString('base64');

  const regRes = await fetch(`${baseUrl}/v1/mesh/devicenet/register`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({
      terminal_id: `term-${randomBytes(4).toString('hex')}`,
      device_net_id: deviceNetId,
      public_key: pubB64,
      nonce,
      signature,
      boot_id: `boot-${randomBytes(4).toString('hex')}`,
      display_name: displayName,
      capabilities: ['mesh-v1'],
      endpoints: ['/ip4/127.0.0.1/udp/4001/quic-v1'],
    }),
  });
  assert.equal(regRes.status, 200);
  const regBody = await regRes.json();
  return regBody.node_id;
}

const externalUrl = (process.env.FUSION_CONTROL_URL || '').trim().replace(/\/+$/, '');
const binaryPath = (process.env.FUSION_CONTROL_BIN || '').trim();
const hasLiveTarget = Boolean(externalUrl || (binaryPath && existsSync(binaryPath)));

test(
  'live E2E against real fusion-control covers all L1 domains and en-US/zh-CN i18n',
  { skip: !hasLiveTarget ? 'FUSION_CONTROL_BIN or FUSION_CONTROL_URL not configured' : false },
  async () => {
    const server = externalUrl ? null : await startLiveControlServer(binaryPath);
    const baseUrl = externalUrl || server.baseUrl;

    try {
      const client = new FusionControlClient({
        baseUrl,
        acceptLanguage: 'en-US',
      });

      assert.equal((await client.healthz()).status, 'ok');
      assert.equal((await client.readyz()).status, 'ready');

      // 1. Auth setup + en-US vs zh-CN duplicate setup localization
      assert.equal((await client.auth.setupStatus()).initialized, false);
      const setup = await client.auth.setup({
        username: 'admin',
        password: 'AdminPass123!',
        displayName: 'Seattle Admin',
      });
      assert.equal(setup.user.platformRole, 'admin');
      assert.equal((await client.auth.setupStatus()).initialized, true);

      let enErr;
      try {
        await client.auth.setup(
          { username: 'dup', password: 'AdminPass123!' },
          { acceptLanguage: 'en-US' },
        );
      } catch (err) {
        enErr = err;
      }
      let zhErr;
      try {
        await client.auth.setup(
          { username: 'dup', password: 'AdminPass123!' },
          { acceptLanguage: 'zh-CN' },
        );
      } catch (err) {
        zhErr = err;
      }

      assert.equal(isFusionApiError(enErr), true);
      assert.equal(isFusionApiError(zhErr), true);
      assert.equal(enErr.status, 409);
      assert.equal(enErr.code, 'already_initialized');
      assert.equal(zhErr.status, 409);
      assert.equal(zhErr.code, 'already_initialized');
      assert.notEqual(zhErr.message, enErr.message);
      assert.equal(/[^\x00-\x7f]/.test(zhErr.message), true);

      // Login + me + changePassword
      const login = await client.auth.login({ username: 'admin', password: 'AdminPass123!' });
      client.setToken(login.token);
      const me = await client.auth.me();
      assert.equal(me.id, setup.user.id);
      assert.equal(
        (await client.auth.changePassword({ oldPassword: 'AdminPass123!', newPassword: 'AdminPass456!' })).ok,
        true,
      );
      const relogin = await client.auth.login({ username: 'admin', password: 'AdminPass456!' });
      client.setToken(relogin.token);

      // 2. Users CRUD + external shadow sync
      const member = await client.users.create({
        username: 'alice',
        password: 'MemberPass123!',
        displayName: 'Alice Dev',
        platformRole: 'member',
      });
      assert.equal(member.platformRole, 'member');
      const userList = await client.users.list({ authProvider: 'local', q: 'alice' });
      assert.equal(userList.some((u) => u.id === member.id), true);
      assert.equal((await client.users.get(member.id)).username, 'alice');
      assert.equal((await client.users.update(member.id, { displayName: 'Alice Updated' })).displayName, 'Alice Updated');
      assert.equal((await client.users.resetPassword(member.id, 'MemberPass456!')).ok, true);
      const extUser = await client.users.upsertExternal({
        authProvider: 'oidc',
        authSubject: 'oidc-node-99',
        username: 'bob',
        displayName: 'Bob External',
      });
      assert.equal(extUser.authProvider, 'oidc');

      // 3. Nodes & Pairing + real Ed25519 node registration
      const pair = await client.nodes.startPairing({ ttlSeconds: 120 });
      assert.equal(pair.code.includes('-'), true);
      const exchanged = await client.nodes.exchangePairing({ code: pair.code, nodeId: 'node-ts-1' });
      assert.equal(exchanged.userId, me.id);

      const nodeId = await registerLiveNode(baseUrl, exchanged.token, 'TypeScript Live Node');
      const listedNodes = await client.nodes.list({ status: 'active', ids: [nodeId], ownerId: me.id });
      assert.equal(listedNodes.length, 1);
      assert.equal((await client.nodes.get(nodeId)).displayName, 'TypeScript Live Node');
      const updatedNode = await client.nodes.update(nodeId, {
        displayName: 'TypeScript Live Node v2',
        capabilities: ['mesh-v1', 'files'],
      });
      assert.equal(updatedNode.displayName, 'TypeScript Live Node v2');

      // 4. Relays CRUD (DERP primary + TURN)
      const derpRelay = await client.relays.create({
        name: 'ts-derp',
        kind: 'derp',
        endpoint: 'http://10.0.0.5/derp',
        region: 'dc-1',
        weight: 200,
        enabled: true,
      });
      assert.equal(derpRelay.kind, 'derp');
      assert.equal((await client.relays.list({ kind: 'derp', enabled: true })).some((r) => r.id === derpRelay.id), true);
      assert.equal((await client.relays.update(derpRelay.id, { enabled: false })).enabled, false);
      assert.equal((await client.relays.delete(derpRelay.id)).ok, true);

      // 5. Connections audit
      const conn = await client.connections.report({
        srcNodeId: nodeId,
        dstNodeId: nodeId,
        pathKind: 'derp',
        relayEndpoint: 'http://10.0.0.5/derp',
        status: 'active',
        capability: 'mesh-v1',
        rttMs: 9,
      });
      assert.equal(conn.rttMs, 9);
      const connPage = await client.connections.list({ nodeId, pathKind: 'derp', limit: 10 });
      assert.equal(connPage.total >= 1, true);
      assert.equal(connPage.connections.some((c) => c.id === conn.id), true);

      // 6. Policies (create, list, PATCH update, capabilities en-US vs zh-CN, registerCapability, issueTicket, delete)
      const enCaps = await client.policies.listCapabilities({ acceptLanguage: 'en-US' });
      const zhCaps = await client.policies.listCapabilities({ acceptLanguage: 'zh-CN' });
      const enConnect = enCaps.find((d) => d.domain === 'mesh')?.capabilities.find((c) => c.action === 'connect');
      const zhConnect = zhCaps.find((d) => d.domain === 'mesh')?.capabilities.find((c) => c.action === 'connect');
      assert.equal(enConnect?.label, 'Connect Peer');
      assert.notEqual(zhConnect?.label, enConnect?.label);
      assert.equal(/[^\x00-\x7f]/.test(zhConnect?.label || ''), true);

      const customDom = await client.policies.registerCapability({
        domain: 'node_plugin',
        description: 'Node plugin domain',
        capabilities: [{ action: 'task:exec', label: 'Execute Task', description: 'Run plugin task' }],
      });
      assert.equal(customDom.domain, 'node_plugin');

      const rule = await client.policies.create({
        domain: 'node_plugin',
        subjectType: 'user',
        subjectId: member.id,
        resourceType: 'node',
        resourceId: nodeId,
        action: 'task:exec',
        effect: 'allow',
        conditions: { readonly: true, paths: ['/workspace'] },
      });
      assert.equal(rule.effect, 'allow');
      assert.equal((await client.policies.list({ domain: 'node_plugin', resourceId: nodeId })).some((r) => r.id === rule.id), true);

      const patchedRule = await client.policies.update(rule.id, {
        effect: 'deny',
        conditions: null,
        extra: { reason: 'policy update check' },
      });
      assert.equal(patchedRule.effect, 'deny');
      assert.deepEqual(patchedRule.conditions, {});
      assert.equal(patchedRule.extra?.reason, 'policy update check');

      const ticket = await client.policies.issueTicket({ nodeId, domain: 'node_plugin', ttlSeconds: 180 });
      assert.equal(ticket.ticket.split('.').length, 3);
      assert.equal(ticket.claims.node_id, nodeId);
      assert.equal(ticket.claims.is_owner, true);

      // P0-2 / P0-6 / P1: getPublicKey, meshToken, SignalClient live revocation, getExternal, summary
      const pubKeyInfo = await client.policy.getPublicKey();
      assert.equal(pubKeyInfo.algorithm, 'Ed25519');
      assert.equal(pubKeyInfo.publicKey, ticket.publicKey);
      assert.ok(pubKeyInfo.keyId);

      const extFound = await client.users.getExternal('oidc', 'oidc-node-99');
      assert.equal(extFound.id, extUser.id);

      const connSum = await client.connections.summary();
      assert.equal(connSum.totalCount >= 1, true);
      assert.equal(connSum.relayCount >= 1, true);

      const meshTok = await client.nodes.meshToken(nodeId);
      assert.ok(meshTok.control_plane.token);
      assert.ok(meshTok.control_plane.websocket_url);

      // Live SignalClient test: connect over /v1/signal/ws and receive real policy.revoked event!
      const signalClient = new SignalClient({
        client,
        terminalId: nodeId,
        reconnect: false,
      });
      const revokedEvents = [];
      signalClient.on('policy.revoked', (ev) => revokedEvents.push(ev));
      await signalClient.connect();
      assert.equal(signalClient.connected, true);

      assert.equal((await client.policies.delete(rule.id)).ok, true);

      const sigDeadline = Date.now() + 4000;
      while (Date.now() < sigDeadline && revokedEvents.length === 0) {
        await new Promise((r) => setTimeout(r, 25));
      }
      assert.equal(revokedEvents.length >= 1, true, 'expected SignalClient to receive policy.revoked');
      assert.equal(revokedEvents[0].node_id, nodeId);
      signalClient.close();

      // 7. Console extension modules endpoint returns empty array on standalone binary
      const mods = await client.listConsoleModules();
      assert.deepEqual(mods, []);

      // 8. Auth suite: refresh rotation, device authorization, pre-auth keys, delegated pairing, remote access toggle
      assert.ok(relogin.refresh_token);
      const rotated = await client.auth.refresh(relogin.refresh_token);
      assert.ok(rotated.access_token);
      assert.ok(rotated.refresh_token && rotated.refresh_token !== relogin.refresh_token);
      assert.equal((await client.auth.logout({ refresh_token: rotated.refresh_token })).ok, true);

      const devAuth = await client.auth.startDeviceAuth({ client_name: 'node-sdk-e2e' });
      assert.equal(devAuth.user_code.includes('-'), true);
      const approved = await client.auth.approveDeviceAuth({ user_code: devAuth.user_code, approve: true });
      assert.equal(approved.status, 'approved');
      const devTokens = await client.auth.pollDeviceAuth(devAuth.device_code);
      assert.ok(devTokens.access_token && devTokens.refresh_token);

      const preKey = await client.auth.createPreAuthKey({ label: 'sdk-e2e', reusable: false });
      assert.ok(preKey.key);
      const listedKeys = await client.auth.listPreAuthKeys();
      assert.equal(listedKeys.some((k) => k.id === preKey.id), true);
      const preSession = await client.auth.exchangePreAuthKey({ preauth_key: preKey.key, device_name: 'ci-node' });
      assert.ok(preSession.access_token);
      assert.equal((await client.auth.revokePreAuthKey(preKey.id)).ok, true);

      const delegatedPair = await client.nodes.startPairing({ externalId: 'oidc-node-99' });
      const delegatedComplete = await client.nodes.completePairing({ code: delegatedPair.code });
      assert.equal(delegatedComplete.userId, extUser.id);

      const disabledNode = await client.nodes.setRemoteAccess(nodeId, false);
      assert.equal(disabledNode.allowRemoteAccess, false);
      const meshDevs = await client.nodes.listMeshDevices();
      assert.equal(meshDevs.find((d) => d.node_id === nodeId)?.allow_remote_access, false);
      await assert.rejects(
        () => client.policies.issueTicket({ nodeId, domain: 'node_plugin' }),
        (err) => isFusionApiError(err) && err.status === 403 && err.code === 'remote_access_disabled',
      );
      const reenabledNode = await client.nodes.setRemoteAccess(nodeId, true);
      assert.equal(reenabledNode.allowRemoteAccess, true);

      // 9. Signed Webhooks: create subscription, test delivery, verify live signed event via HMACWebhookVerifier
      const hookSecret = 'node-e2e-webhook-secret-999';
      const verifier = new HMACWebhookVerifier(hookSecret);
      const receivedEvents = [];
      const hookServer = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          const rawBody = Buffer.concat(chunks);
          const verified = verifier.verifyHeaders(req.headers, rawBody);
          receivedEvents.push(verified);
          res.writeHead(200);
          res.end('ok');
        });
      });
      await new Promise((resolve) => hookServer.listen(0, '127.0.0.1', resolve));
      const hookPort = hookServer.address().port;

      try {
        const sub = await client.webhooks.create({
          url: `http://127.0.0.1:${hookPort}/events`,
          secret: hookSecret,
          events: ['*'],
          description: 'node live e2e receiver',
        });
        assert.equal(sub.hasSecret, true);
        assert.equal(sub.secret, undefined);

        const testRes = await client.webhooks.test(sub.id);
        assert.equal(testRes.status, 'delivered');
        assert.equal(testRes.eventType, 'webhook.test');

        // Archive node (soft-retire) -> triggers real async node.archived signed delivery
        assert.equal((await client.nodes.archive(nodeId)).status, 'archived');

        const deadline = Date.now() + 5000;
        while (Date.now() < deadline && !receivedEvents.some((e) => e.type === 'node.archived')) {
          await new Promise((r) => setTimeout(r, 30));
        }
        assert.equal(receivedEvents.some((e) => e.type === 'webhook.test'), true);
        assert.equal(receivedEvents.some((e) => e.type === 'node.archived' && e.subject === nodeId), true);

        const deliveries = await client.webhooks.listDeliveries(sub.id, { limit: 20 });
        assert.equal(deliveries.length >= 2, true);
        assert.equal((await client.webhooks.delete(sub.id)).ok, true);
      } finally {
        await new Promise((resolve) => hookServer.close(resolve));
      }
    } finally {
      if (server) {
        await server.stop();
      }
    }
  },
);
