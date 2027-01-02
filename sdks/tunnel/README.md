# `@fusionsync/tunnel`

Standalone, zero-trust peer-to-peer **TCP Port Forwarding** (`/fusion/tcp-forward/1.0.0`) and **RFC 1928 SOCKS5 `CONNECT` Proxy** (`/fusion/socks5/1.0.0`) over `@fusionsync/devicenet` channels, governed offline by `@fusionsync/gatekeeper` (`ChannelTicketGuard` + `TargetAddressJail`).

## Features

- **Dedicated `tunnel` channel group**: Tunnel streams never compete with control or signaling channels.
- **Offline Zero-Trust Governance**: Every tunnel handshake verifies a `fusion-control` Ed25519 Policy Ticket (`domain: 'tunnel'`, actions `tunnel:tcp` / `tunnel:socks5`, `revocation_epoch`, and `max_connections`).
- **SSRF & DNS Rebinding Defense**: `TargetAddressJail` defaults fail-closed to loopback (`127.0.0.1/32`, `::1/128`), hard-blocks cloud metadata & link-local ranges (`169.254.0.0/16`, `fe80::/10`, `0.0.0.0/8`, multicast, and IPv4-mapped IPv6 forms), validates every resolved IP address remotely, and dials the exact pinned IP.
- **Instant Live Revocation**: Calling `guard.revoke({ newEpoch })` (or revoking by `peerId` / `policyId`) immediately aborts active long-lived TCP forward and SOCKS5 streams in under one second.

## Installation

```bash
npm install @fusionsync/tunnel @fusionsync/devicenet
```

## Quick Start

### 1. Remote Node (Server Side)

Register both `/fusion/tcp-forward/1.0.0` and `/fusion/socks5/1.0.0` handlers on your DeviceNet runtime:

```ts
import { ChannelTicketGuard } from '@fusionsync/gatekeeper';
import { registerTunnelHandlers } from '@fusionsync/tunnel';

const guard = new ChannelTicketGuard({
  publicKey: controlPlaneEd25519PublicKeyBase64,
  expectedDomain: 'tunnel',
  expectedNodeId: localNodeId,
});

const tunnelServer = registerTunnelHandlers(deviceNetwork, {
  guard,
  idleTimeoutMs: 5 * 60_000,
});

// Immediately terminate all active tunnels when a revocation push arrives:
// guard.revoke({ newEpoch: revocationPush.epoch, reason: 'policy_revoked' });
```

### 2. Local Client — TCP Port Forward (HTTP / SSH / VNC)

Expose a remote loopback service (for example, SSH on `:22`, VNC on `:5900`, or an internal HTTP service on `:8080`) on a local port:

```ts
import { createTcpForwardListener } from '@fusionsync/tunnel';

const listener = await createTcpForwardListener(deviceNetwork, {
  peerId: remotePeerId,
  getTicket: () => fetchTunnelPolicyTicket(remoteNodeId),
  listenHost: '127.0.0.1',
  listenPort: 18080,
  targetHost: '127.0.0.1',
  targetPort: 8080,
});

console.log(`Forwarding 127.0.0.1:${listener.address.port} -> remote 127.0.0.1:8080`);

// Later:
await listener.close();
```

### 3. Local Client — RFC 1928 SOCKS5 `CONNECT` Proxy

Start a local SOCKS5 proxy supporting IPv4, IPv6, and remote-resolved domain names (with optional RFC 1929 local username/password authentication):

```ts
import { createSocks5ProxyListener } from '@fusionsync/tunnel';

const socks5 = await createSocks5ProxyListener(deviceNetwork, {
  peerId: remotePeerId,
  getTicket: () => fetchTunnelPolicyTicket(remoteNodeId),
  listenHost: '127.0.0.1',
  listenPort: 1080,
});

// Example: curl --socks5-hostname 127.0.0.1:1080 http://127.0.0.1:8080/healthz
console.log(`SOCKS5 proxy listening on 127.0.0.1:${socks5.address.port}`);

// Later:
await socks5.close();
```

## Policy Rules (`fusion-control`)

Create a `tunnel` policy rule in `fusion-control` to grant least-privilege access:

```json
{
  "domain": "tunnel",
  "subjectType": "user",
  "subjectId": "<user-uuid>",
  "resourceType": "node",
  "resourceId": "<node-uuid>",
  "action": "tunnel:tcp",
  "effect": "allow",
  "conditions": {
    "allowed_cidrs": ["127.0.0.1/32"],
    "allowed_ports": ["22", "8000-8090"],
    "max_connections": 4
  }
}
```
