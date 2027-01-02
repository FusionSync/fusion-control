import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';

import {
  FusionApiError,
  FusionControlClient,
  HMACWebhookVerifier,
  WEBHOOK_EVENT_TYPES,
  WEBHOOK_HEADER_ID,
  WEBHOOK_HEADER_SIGNATURE,
  WEBHOOK_HEADER_TIMESTAMP,
  WebhookVerificationError,
  isFusionApiError,
} from '../dist/index.js';

const NOW_ISO = '2026-01-15T12:00:00Z';
const USER_ID = '01950000-0000-7000-8000-000000000001';
const NODE_ID = '01950000-0000-7000-8000-000000000002';
const RELAY_ID = '01950000-0000-7000-8000-000000000003';
const POLICY_ID = '01950000-0000-7000-8000-000000000005';
const CONN_ID = '01950000-0000-7000-8000-000000000006';

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function sampleUser(username = 'admin', platformRole = 'admin') {
  return {
    id: USER_ID,
    authProvider: 'local',
    authSubject: username,
    username,
    platformRole,
    displayName: 'Platform Admin',
    status: 'active',
    extra: {},
    createdAt: NOW_ISO,
    updatedAt: NOW_ISO,
  };
}

function sampleNode(status = 'active') {
  return {
    id: NODE_ID,
    deviceNetId: 'dn_0123456789abcdef0123456789abcdef',
    publicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    ownerId: USER_ID,
    displayName: 'Seattle Dev Box',
    capabilities: ['mesh-v1'],
    status,
    presence: 'online',
    bootId: 'boot-1',
    endpoints: ['/ip4/10.0.0.2/udp/4001/quic-v1'],
    lastSeenAt: NOW_ISO,
    extra: {},
    createdAt: NOW_ISO,
    updatedAt: NOW_ISO,
  };
}

function sampleRelay() {
  return {
    id: RELAY_ID,
    name: 'dc-1-derp',
    kind: 'derp',
    endpoint: 'http://10.0.0.5/derp',
    region: 'dc-1',
    hasAuthConfig: false,
    weight: 200,
    enabled: true,
    extra: {},
    createdAt: NOW_ISO,
    updatedAt: NOW_ISO,
  };
}

function sampleConnection() {
  return {
    id: CONN_ID,
    startedAt: NOW_ISO,
    connectionId: 'conn-001',
    srcNodeId: NODE_ID,
    srcOwnerId: USER_ID,
    dstNodeId: NODE_ID,
    dstOwnerId: USER_ID,
    capability: 'mesh-v1',
    pathKind: 'derp',
    relayEndpoint: 'http://10.0.0.5/derp',
    rttMs: 12,
    status: 'active',
    closeReason: '',
  };
}

function samplePolicy(effect = 'allow') {
  return {
    id: POLICY_ID,
    source: 'admin',
    domain: 'remote_files',
    subjectType: 'user',
    subjectId: USER_ID,
    resourceType: 'node',
    resourceId: NODE_ID,
    action: 'files:read',
    effect,
    conditions: { readonly: true },
    extra: {},
    createdAt: NOW_ISO,
    updatedAt: NOW_ISO,
  };
}

test('dual ESM and CJS exports load cleanly', () => {
  const require = createRequire(import.meta.url);
  const cjs = require('../dist/index.cjs');
  assert.equal(typeof cjs.FusionControlClient, 'function');
  assert.equal(typeof cjs.FusionApiError, 'function');
  assert.equal(typeof cjs.isFusionApiError, 'function');
});

test('covers all L1 API domains, query serialization, Accept-Language, and dynamic getToken', async () => {
  const requests = [];
  let dynamicToken = 'tok-initial';

  const mockFetch = async (input, init = {}) => {
    const url = new URL(String(input));
    const method = (init.method || 'GET').toUpperCase();
    const headers = init.headers || {};
    const body = typeof init.body === 'string' ? JSON.parse(init.body) : undefined;
    requests.push({ method, url, headers, body });

    const p = url.pathname;
    if (method === 'GET' && p === '/healthz') return jsonResponse({ status: 'ok' });
    if (method === 'GET' && p === '/readyz') return jsonResponse({ status: 'ready' });
    if (method === 'GET' && p === '/v1/auth/setup-status') return jsonResponse({ initialized: false });
    if (method === 'POST' && p === '/v1/auth/setup') {
      return jsonResponse({ token: 'tok-setup', expiresAt: NOW_ISO, user: sampleUser() }, 201);
    }
    if (method === 'POST' && p === '/v1/auth/login') {
      return jsonResponse({ token: 'tok-login', expiresAt: NOW_ISO, user: sampleUser() });
    }
    if (method === 'GET' && p === '/v1/auth/me') return jsonResponse(sampleUser());
    if (method === 'PUT' && p === '/v1/auth/password') return jsonResponse({ ok: true });

    if (method === 'GET' && p === '/v1/users') return jsonResponse({ users: [sampleUser()] });
    if (method === 'POST' && p === '/v1/users') return jsonResponse(sampleUser('alice', 'member'), 201);
    if (method === 'GET' && p === `/v1/users/${USER_ID}`) return jsonResponse(sampleUser());
    if (method === 'PATCH' && p === `/v1/users/${USER_ID}`) return jsonResponse(sampleUser());
    if (method === 'POST' && p === `/v1/users/${USER_ID}/reset-password`) return jsonResponse({ ok: true });
    if (method === 'PUT' && p === '/v1/users/external') return jsonResponse(sampleUser('oidc-user', 'member'));

    if (method === 'GET' && p === '/v1/nodes') return jsonResponse({ nodes: [sampleNode()] });
    if (method === 'GET' && p === `/v1/nodes/${NODE_ID}`) return jsonResponse(sampleNode());
    if (method === 'PATCH' && p === `/v1/nodes/${NODE_ID}`) return jsonResponse(sampleNode());
    if (method === 'POST' && p === `/v1/nodes/${NODE_ID}/archive`) return jsonResponse(sampleNode('archived'));
    if (method === 'POST' && p === '/v1/pair/start') return jsonResponse({ code: 'WXYZ-2345', expiresAt: NOW_ISO });
    if (method === 'POST' && p === '/v1/pair/exchange') {
      return jsonResponse({
        token: 'node-jwt',
        tenantId: 'default',
        userId: USER_ID,
        subject: 'node-1',
        expiresAt: NOW_ISO,
      });
    }

    if (method === 'GET' && p === '/v1/relays') return jsonResponse({ relays: [sampleRelay()] });
    if (method === 'POST' && p === '/v1/relays') return jsonResponse(sampleRelay(), 201);
    if (method === 'PATCH' && p === `/v1/relays/${RELAY_ID}`) return jsonResponse(sampleRelay());
    if (method === 'DELETE' && p === `/v1/relays/${RELAY_ID}`) return jsonResponse({ ok: true });

    if (method === 'GET' && p === '/v1/connections') {
      return jsonResponse({ connections: [sampleConnection()], total: 1 });
    }
    if (method === 'POST' && p === '/v1/connections/report') return jsonResponse(sampleConnection(), 201);

    if (method === 'GET' && p === '/v1/policies') return jsonResponse({ policies: [samplePolicy()] });
    if (method === 'POST' && p === '/v1/policies') return jsonResponse(samplePolicy());
    if (method === 'PATCH' && p === `/v1/policies/${POLICY_ID}`) return jsonResponse(samplePolicy('deny'));
    if (method === 'DELETE' && p === `/v1/policies/${POLICY_ID}`) return jsonResponse({ ok: true });
    if (method === 'GET' && p === '/v1/policy/capabilities') {
      return jsonResponse({
        domains: [{ domain: 'mesh', description: 'Mesh', capabilities: [{ action: 'connect', label: 'Connect Peer' }] }],
      });
    }
    if (method === 'POST' && p === '/v1/policy/capabilities') {
      return jsonResponse({
        domain: 'ci',
        description: 'CI',
        capabilities: [{ action: 'job:run', label: 'Run Job' }],
      });
    }
    if (method === 'POST' && p === '/v1/policy/ticket') {
      return jsonResponse({
        ticket: 'eyJ.ticket.sig',
        publicKey: 'cHVia2V5',
        claims: { domain: 'remote_files', node_id: NODE_ID, owner_id: USER_ID, is_owner: true, allow: ['*'] },
      });
    }
    if (method === 'GET' && p === '/v1/console/modules') {
      return jsonResponse({
        modules: [{ id: 'notes-home', module: 'notes', label: 'Notes', path: '/console/ext/notes/' }],
      });
    }

    return jsonResponse({ code: 'not_found', message: `unexpected ${method} ${p}` }, 404);
  };

  const client = new FusionControlClient({
    baseUrl: 'http://control.example.com/',
    getToken: async () => dynamicToken,
    acceptLanguage: 'en-US',
    fetch: mockFetch,
  });

  assert.equal((await client.healthz()).status, 'ok');
  assert.equal((await client.readyz()).status, 'ready');
  assert.equal((await client.auth.setupStatus()).initialized, false);
  assert.equal((await client.auth.setup({ username: 'admin', password: 'Secret123!' })).token, 'tok-setup');
  const login = await client.auth.login({ username: 'admin', password: 'Secret123!' });
  dynamicToken = login.token;

  assert.equal((await client.auth.me({ acceptLanguage: 'zh-CN' })).id, USER_ID);
  assert.equal((await client.auth.changePassword({ oldPassword: 'a', newPassword: 'b' })).ok, true);

  const meReq = requests.find((r) => r.url.pathname === '/v1/auth/me');
  assert.equal(meReq.headers.Authorization, 'Bearer tok-login');
  assert.equal(meReq.headers['Accept-Language'], 'zh-CN');

  // Users
  assert.equal((await client.users.list({ status: 'active', authProvider: 'local', q: 'adm' })).length, 1);
  assert.equal((await client.users.create({ username: 'alice', password: 'Secret123!' })).username, 'alice');
  assert.equal((await client.users.get(USER_ID)).id, USER_ID);
  assert.equal((await client.users.update(USER_ID, { displayName: 'Renamed' })).id, USER_ID);
  assert.equal((await client.users.resetPassword(USER_ID, 'NewPass123!')).ok, true);
  assert.equal((await client.users.upsertExternal({ authProvider: 'oidc', authSubject: 'sub-1' })).username, 'oidc-user');

  // Nodes & Pairing
  const nodes = await client.nodes.list({ status: 'active', ids: [NODE_ID], ownerId: USER_ID });
  assert.equal(nodes.length, 1);
  const nodesReq = requests.find((r) => r.url.pathname === '/v1/nodes');
  assert.equal(nodesReq.url.searchParams.get('ids'), NODE_ID);
  assert.equal(nodesReq.url.searchParams.get('owner_id'), USER_ID);
  assert.equal((await client.nodes.get(NODE_ID)).id, NODE_ID);
  assert.equal((await client.nodes.update(NODE_ID, { displayName: 'Box 2' })).id, NODE_ID);
  assert.equal((await client.nodes.archive(NODE_ID)).status, 'archived');
  assert.equal((await client.nodes.startPairing({ ttlSeconds: 60 })).code, 'WXYZ-2345');
  assert.equal((await client.nodes.exchangePairing({ code: 'WXYZ-2345', nodeId: 'node-1' })).token, 'node-jwt');
  const pairExchangeReq = requests.find((r) => r.url.pathname === '/v1/pair/exchange');
  assert.equal(pairExchangeReq.headers.Authorization, undefined);

  // Relays (DERP primary + STUN/TURN)
  assert.equal((await client.relays.list({ kind: 'derp', enabled: true })).length, 1);
  assert.equal((await client.relays.create({ name: 'r', kind: 'derp', endpoint: 'http://10.0.0.5/derp' })).id, RELAY_ID);
  assert.equal((await client.relays.update(RELAY_ID, { enabled: false })).id, RELAY_ID);
  assert.equal((await client.relays.delete(RELAY_ID)).ok, true);

  // Connections
  const connRes = await client.connections.list({
    status: 'active',
    pathKind: 'derp',
    nodeId: NODE_ID,
    from: new Date('2026-01-01T00:00:00Z'),
    limit: 10,
  });
  assert.equal(connRes.total, 1);
  assert.equal(
    (
      await client.connections.report({
        srcNodeId: NODE_ID,
        dstNodeId: NODE_ID,
        pathKind: 'derp',
        relayEndpoint: 'http://10.0.0.5/derp',
        status: 'active',
        rttMs: 12,
      })
    ).rttMs,
    12,
  );

  // Policies (including PATCH explicit null clearing vs omitted keys)
  assert.equal((await client.policies.list({ domain: 'remote_files', source: 'admin' })).length, 1);
  assert.equal(
    (
      await client.policies.create({
        domain: 'remote_files',
        subjectType: 'user',
        subjectId: USER_ID,
        resourceType: 'node',
        resourceId: NODE_ID,
        action: 'files:read',
        effect: 'allow',
      })
    ).id,
    POLICY_ID,
  );
  const patched = await client.policies.update(POLICY_ID, {
    effect: 'deny',
    conditions: null,
    expiresAt: null,
  });
  assert.equal(patched.effect, 'deny');
  const patchReq = requests.find(
    (r) => r.method === 'PATCH' && r.url.pathname === `/v1/policies/${POLICY_ID}`,
  );
  assert.deepEqual(patchReq.body, { effect: 'deny', conditions: null, expiresAt: null });

  assert.equal((await client.policies.delete(POLICY_ID)).ok, true);
  assert.equal((await client.policies.listCapabilities()).length, 1);
  assert.equal(
    (
      await client.policies.registerCapability({
        domain: 'ci',
        description: 'CI',
        capabilities: [{ action: 'job:run', label: 'Run Job' }],
      })
    ).domain,
    'ci',
  );
  assert.equal((await client.policies.issueTicket({ nodeId: NODE_ID, domain: 'remote_files' })).ticket, 'eyJ.ticket.sig');

  // Console extension modules
  const mods = await client.listConsoleModules();
  assert.equal(mods.length, 1);
  assert.equal(mods[0].module, 'notes');
});

test('maps non-2xx JSON and plain-text errors to FusionApiError', async () => {
  const client = new FusionControlClient({
    baseUrl: 'http://control.example.com',
    fetch: async (input) => {
      const url = new URL(String(input));
      if (url.pathname === '/v1/auth/me') {
        return jsonResponse({ code: 'unauthenticated', message: 'missing bearer token' }, 401);
      }
      return new Response('upstream unavailable', { status: 503 });
    },
  });

  await assert.rejects(
    () => client.auth.me(),
    (err) => {
      assert.equal(isFusionApiError(err), true);
      assert.equal(err instanceof FusionApiError, true);
      assert.equal(err.status, 401);
      assert.equal(err.code, 'unauthenticated');
      assert.equal(err.message, 'missing bearer token');
      assert.deepEqual(err.details, { code: 'unauthenticated', message: 'missing bearer token' });
      return true;
    },
  );

  await assert.rejects(
    () => client.readyz(),
    (err) => {
      assert.equal(isFusionApiError(err), true);
      assert.equal(err.status, 503);
      assert.equal(err.code, 'http_503');
      assert.equal(err.message, 'upstream unavailable');
      return true;
    },
  );
});

test('covers optional compute-module instances and hosts APIs', async () => {
  const INST_ID = '01950000-0000-7000-8000-000000000099';
  const sampleInst = (phase = 'suspended') => ({
    id: INST_ID,
    ownerId: USER_ID,
    provider: 'supervisor_slot',
    providerRef: 'host-1/slot_0',
    desiredState: 'running',
    phase,
    leaseEpoch: 2,
    spec: { profile: 'static-web', limits: { cpu_milli: 1000, memory_mib: 1024, pids: 256 }, mounts: [], idle_suspend_seconds: 1800 },
    tunnelBase: `http://control.example.com/v1/instances/${INST_ID}/proxy`,
    createdAt: NOW_ISO,
    updatedAt: NOW_ISO,
  });
  const sampleHost = () => ({
    hostId: 'host-1',
    baseUrl: 'http://10.0.0.9:8443',
    provider: 'supervisor_slot',
    draining: false,
    capacity: { slotsTotal: 8, slotsUsed: 1, slotsWarm: 7, activeTurns: 0, draining: false, isolationLevel: 'L1', memoryAvailableBytes: 1024 },
    lastHeartbeat: NOW_ISO,
  });

  const client = new FusionControlClient({
    baseUrl: 'http://control.example.com',
    token: 'tok-admin',
    fetch: async (input, init) => {
      const url = new URL(String(input));
      const m = (init?.method ?? 'GET').toUpperCase();
      if (m === 'GET' && url.pathname === '/v1/instances') return jsonResponse({ instances: [sampleInst()] });
      if (m === 'POST' && url.pathname === '/v1/instances') return jsonResponse(sampleInst(), 201);
      if (m === 'GET' && url.pathname === `/v1/instances/${INST_ID}`) return jsonResponse(sampleInst());
      if (m === 'POST' && url.pathname === `/v1/instances/${INST_ID}/start`) return jsonResponse(sampleInst('running'));
      if (m === 'POST' && url.pathname === `/v1/instances/${INST_ID}/suspend`) return jsonResponse(sampleInst('suspended'));
      if (m === 'POST' && url.pathname === `/v1/instances/${INST_ID}/stop`) return jsonResponse(sampleInst('stopped'));
      if (m === 'DELETE' && url.pathname === `/v1/instances/${INST_ID}`) return jsonResponse({ ok: true });
      if (m === 'GET' && url.pathname === '/v1/hosts') return jsonResponse({ hosts: [sampleHost()] });
      if (m === 'POST' && url.pathname === '/v1/hosts/register') return jsonResponse(sampleHost());
      return jsonResponse({ code: 'not_found', message: `${m} ${url.pathname}` }, 404);
    },
  });

  assert.equal((await client.instances.list()).length, 1);
  assert.equal((await client.instances.create({ provider: 'supervisor_slot', profile: 'static-web' })).spec.profile, 'static-web');
  assert.equal((await client.instances.get(INST_ID)).id, INST_ID);
  assert.equal((await client.instances.start(INST_ID)).phase, 'running');
  assert.equal((await client.instances.suspend(INST_ID)).phase, 'suspended');
  assert.equal((await client.instances.stop(INST_ID)).phase, 'stopped');
  assert.equal((await client.instances.delete(INST_ID)).ok, true);
  assert.equal((await client.instances.listHosts()).length, 1);
  assert.equal((await client.instances.registerHost({ hostId: 'host-1', baseUrl: 'http://10.0.0.9:8443' })).hostId, 'host-1');
});

test('covers webhook CRUD APIs and HMACWebhookVerifier across all core event types', async () => {
  const WH_ID = '01950000-0000-7000-8000-000000000077';
  const sampleSub = (enabled = true) => ({
    id: WH_ID,
    url: 'https://hooks.example.com/fusion',
    events: ['node.registered', 'policy.changed'],
    enabled,
    description: 'audit hook',
    hasSecret: true,
    createdAt: NOW_ISO,
    updatedAt: NOW_ISO,
  });
  const sampleDelivery = () => ({
    id: '01950000-0000-7000-8000-000000000078',
    subscriptionId: WH_ID,
    eventId: 'evt_01',
    eventType: 'webhook.test',
    status: 'delivered',
    attempt: 1,
    httpStatus: 200,
    deliveredAt: NOW_ISO,
    createdAt: NOW_ISO,
  });

  const client = new FusionControlClient({
    baseUrl: 'http://control.example.com',
    token: 'tok-admin',
    fetch: async (input, init) => {
      const url = new URL(String(input));
      const m = (init?.method ?? 'GET').toUpperCase();
      if (m === 'GET' && url.pathname === '/v1/webhooks') return jsonResponse({ webhooks: [sampleSub()] });
      if (m === 'POST' && url.pathname === '/v1/webhooks') return jsonResponse(sampleSub(), 201);
      if (m === 'PATCH' && url.pathname === `/v1/webhooks/${WH_ID}`) return jsonResponse(sampleSub(false));
      if (m === 'POST' && url.pathname === `/v1/webhooks/${WH_ID}/test`) return jsonResponse(sampleDelivery());
      if (m === 'GET' && url.pathname === `/v1/webhooks/${WH_ID}/deliveries`) return jsonResponse({ deliveries: [sampleDelivery()] });
      if (m === 'DELETE' && url.pathname === `/v1/webhooks/${WH_ID}`) return jsonResponse({ ok: true });
      return jsonResponse({ code: 'not_found', message: `${m} ${url.pathname}` }, 404);
    },
  });

  assert.equal((await client.webhooks.list()).length, 1);
  assert.equal((await client.webhooks.create({ url: 'https://hooks.example.com/fusion', events: ['node.registered'] })).id, WH_ID);
  assert.equal((await client.webhooks.update(WH_ID, { enabled: false })).enabled, false);
  assert.equal((await client.webhooks.test(WH_ID)).status, 'delivered');
  assert.equal((await client.webhooks.listDeliveries(WH_ID, { limit: 10 })).length, 1);
  assert.equal((await client.webhooks.delete(WH_ID)).ok, true);

  // Verify HMACWebhookVerifier across all 7 core event types + webhook.test
  const fixedNow = 1770000000;
  const verifier = new HMACWebhookVerifier('unit-secret-key', {
    maxSkewSeconds: 300,
    nowSeconds: () => fixedNow,
  });
  for (const evType of WEBHOOK_EVENT_TYPES) {
    const payload = JSON.stringify({
      id: `evt_${evType}`,
      type: evType,
      occurredAt: NOW_ISO,
      subject: 'subj-1',
      data: { ok: true },
    });
    const ts = String(fixedNow);
    const sig = verifier.sign(ts, payload);
    const decoded = verifier.verifyHeaders(
      {
        [WEBHOOK_HEADER_ID]: `evt_${evType}`,
        [WEBHOOK_HEADER_TIMESTAMP]: ts,
        [WEBHOOK_HEADER_SIGNATURE]: sig,
      },
      payload,
    );
    assert.equal(decoded.type, evType);
    assert.equal(decoded.subject, 'subj-1');
  }

  assert.throws(
    () => verifier.verify('evt_1', String(fixedNow), 'bad-sig', '{}'),
    (err) => err instanceof WebhookVerificationError && err.code === 'invalid_signature',
  );
  assert.throws(
    () => verifier.verify('evt_1', String(fixedNow - 600), 'bad-sig', '{}'),
    (err) => err instanceof WebhookVerificationError && err.code === 'timestamp_skew',
  );
});

test('SignalClient uses Sec-WebSocket-Protocol token.<jwt>, stops reconnect on 1008, and sends heartbeats', async () => {
  const { SignalClient } = await import('../dist/index.js');

  const sockets = [];
  class MockWebSocket {
    constructor(url, protocols) {
      this.url = url;
      this.protocols = protocols;
      this.readyState = 0;
      this.sent = [];
      this.listeners = new Map();
      sockets.push(this);
      queueMicrotask(() => {
        this.readyState = 1;
        this.dispatch('open', {});
      });
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type).add(fn);
    }
    removeEventListener(type, fn) {
      this.listeners.get(type)?.delete(fn);
    }
    dispatch(type, ev) {
      for (const fn of [...(this.listeners.get(type) ?? [])]) fn(ev);
    }
    send(data) {
      this.sent.push(data);
    }
    close(code = 1000, reason = '') {
      this.readyState = 3;
      this.dispatch('close', { code, reason });
    }
  }

  let fetchCalls = 0;
  const sig = new SignalClient({
    getChannelToken: async () => {
      fetchCalls += 1;
      return {
        websocket_url: 'ws://127.0.0.1:8080/v1/signal/ws',
        token: 'jwt-channel-secret',
        expires_at: new Date(Date.now() + 3600_000).toISOString(),
      };
    },
    webSocketConstructor: MockWebSocket,
    initialReconnectDelayMs: 20,
    maxReconnectDelayMs: 40,
    heartbeatIntervalMs: 30,
  });

  await sig.connect();
  assert.equal(sockets.length, 1);
  // Must NOT put token in URL query string by default; must pass Sec-WebSocket-Protocol token.<jwt>
  assert.equal(sockets[0].url, 'ws://127.0.0.1:8080/v1/signal/ws');
  assert.deepEqual(sockets[0].protocols, ['token.jwt-channel-secret']);

  // Wait briefly for at least 1 heartbeat ping frame
  await new Promise((r) => setTimeout(r, 75));
  assert.ok(sockets[0].sent.length >= 1, 'expected heartbeat frame to be sent');

  // Server closes with 1008 (Policy Violation) -> MUST NOT auto-reconnect!
  sockets[0].close(1008, 'node_archived');
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(sockets.length, 1, 'SignalClient must NOT auto-reconnect after close code 1008');
  assert.equal(fetchCalls, 1);
  sig.close();
});
