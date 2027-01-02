# @fusionsync/control-sdk (Node.js / TypeScript)

Strongly typed, zero-dependency TypeScript/Node.js SDK for the **`fusion-control`** connectivity control plane API.

Designed for Electron/Node desktop clients, higher-layer interconnect plugins, and TypeScript backend services. Ships dual **ESM + CJS** builds with full `.d.ts` declarations and uses native Node.js 20+ `fetch`.

## Features

- **Zero Runtime Dependencies**: Built on native `fetch`, `AbortController`, and `URLSearchParams` (Node.js 20+).
- **Complete L1 API Parity**: 1:1 coverage with `fusion-control` Gin routes and `api/openapi/control-v1.yaml` (`auth`, `users`, `nodes`, `relays`, `connections`, `policies`, and `listConsoleModules`).
- **Flexible Auth**: Static `token`, mutable `setToken()`, or async `getToken: () => Promise<string>` callback for seamless desktop/service token refresh.
- **First-Class Localization**: Configurable default `acceptLanguage` (`en-US` / `zh-CN`) with per-call `options.acceptLanguage` overrides.
- **Typed Error Handling**: `FusionApiError` exposing `status`, `code`, `message`, and parsed `details`.

## Installation

```bash
cd sdks/node
npm ci
npm run build
```

## Quick Start

```ts
import { FusionControlClient, isFusionApiError } from '@fusionsync/control-sdk';

const client = new FusionControlClient({
  baseUrl: 'http://127.0.0.1:8080',
  acceptLanguage: 'en-US',
  timeoutMs: 15_000,
});

const status = await client.auth.setupStatus();
const session = status.initialized
  ? await client.auth.login({ username: 'admin', password: 'ChangeMe123!' })
  : await client.auth.setup({
      username: 'admin',
      password: 'ChangeMe123!',
      displayName: 'Platform Admin',
    });

client.setToken(session.token);

// Register a primary DERP relay endpoint
const relay = await client.relays.create({
  name: 'dc-1-derp',
  kind: 'derp',
  endpoint: 'http://10.0.0.5/derp',
  region: 'dc-1',
  weight: 200,
});
console.log('Created relay:', relay.endpoint);

// Register a custom capability domain and manage policy rules
await client.policies.registerCapability({
  domain: 'remote_files',
  description: 'Remote file access capabilities',
  capabilities: [{ action: 'files:read', label: 'Read Files', conditions: ['paths', 'readonly'] }],
});

const rule = await client.policies.create({
  domain: 'remote_files',
  subjectType: 'user',
  subjectId: session.user.id,
  resourceType: 'node',
  resourceId: '*',
  action: 'files:read',
  effect: 'allow',
  conditions: { readonly: true },
});

const updated = await client.policies.update(rule.id, {
  effect: 'deny',
  conditions: null,
});
console.log('Updated policy effect:', updated.effect);

// Per-call Accept-Language override and typed error inspection
try {
  await client.nodes.get('00000000-0000-0000-0000-000000000000', {
    acceptLanguage: 'zh-CN',
  });
} catch (err) {
  if (isFusionApiError(err)) {
    console.error(`[${err.status} ${err.code}] ${err.message}`);
  }
}
```

## Resource Coverage

- `client.healthz()`, `client.readyz()`, `client.listConsoleModules()`
- `client.auth`: `setupStatus`, `setup`, `login`, `refresh`, `logout`, `me`, `changePassword`, `startDeviceAuth`, `pollDeviceAuth`, `approveDeviceAuth`, `createPreAuthKey`, `listPreAuthKeys`, `revokePreAuthKey`, `exchangePreAuthKey`, `exchangeExternalToken`
- `client.users`: `list`, `create`, `get`, `update`, `resetPassword`, `getExternal`, `upsertExternal`
- `client.nodes`: `list`, `get`, `update`, `setRemoteAccess`, `archive`, `startPairing`, `exchangePairing`, `meshChallenge`, `meshRegister`, `meshEndpoints`, `meshReady`, `meshToken`, `meshIceServers`, `meshDevices`, `meshSignal`, `meshClose`, `meshAuditReport`
- `client.relays`: `list`, `create`, `update`, `delete`, `probe`
- `client.connections`: `list`, `summary`, `report`
- `client.policies`: `list`, `create`, `update`, `delete`, `listCapabilities`, `registerCapability`, `getPublicKey`, `issueTicket`
- `client.webhooks`: `list`, `create`, `update`, `delete`, `test`, `listDeliveries`
- `client.instances` & `client.hosts`: optional compute module APIs (when `FUSION_MODULE_COMPUTE=true`)
- `SignalClient`: auto-reconnecting `/v1/signal/ws` client (`Sec-WebSocket-Protocol: token.<jwt>`, heartbeats, stops reconnect on close code `1008`, typed `policy.revoked` and `node.access_changed` events)
- `HMACWebhookVerifier`: constant-time HMAC-SHA256 webhook signature and timestamp skew verification

## Verification Commands

```bash
npm run typecheck
npm run build
npm test

# Include live E2E against a compiled fusion-control binary:
FUSION_CONTROL_BIN=/path/to/fusion-control npm test
```
