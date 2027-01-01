# @fusionsync/gatekeeper

Domain-agnostic Policy Enforcement Point (PEP) library for `fusion-control`. Runs identically on standard Node.js (OpenSSL) and Electron (BoringSSL) with zero runtime dependencies.

## Features

- **Offline Ed25519 Ticket Verification** (`verifyPolicyTicket`): Verifies compact EdDSA JWS tickets issued by `fusion-control` (`POST /v1/policy/ticket`) completely offline, requiring an explicit `expectedDomain` and failing closed on any algorithm, signature, expiration, `nbf`, domain, or target-node mismatch.
- **Generic Capability & Action Matching** (`matchesActionPattern`, `evaluateTicketAction`, `evaluateActionRules`): Wildcard matching (`*`, `prefix/*`, exact) with Deny-Overrides precedence and fail-closed default deny.
- **Canonical Realpath Path Jail** (`resolveCanonicalPath`, `resolveCanonicalRootStrict`, `isPathWithinAllowedRoots`, `canonicalizeRootList`): Anchors realpaths through existing ancestors, follows symlinks with loop detection (`ELOOP`), prevents symlink escapes, and fails closed on empty roots.
- **Strict URL Normalization** (`parseSafeRequestUrl`): Rejects protocol-relative paths (`//...`), fragments (`#...`), `.` and `..` traversal segments (raw or percent-encoded), malformed encodings, backslashes, NUL bytes, and control characters.
- **Header Scrubbing** (`scrubOutboundHeaders`, `scrubInboundHeaders`, `firstHeader`): Strips `Set-Cookie`, hop-by-hop headers, and sensitive authorization/proxy headers.
- **Bounded Decompression** (`decompressBounded`, `createBoundedDecompressStream`): Protects HTTP/WS proxies against decompression bombs (`gzip`, `deflate`, `br`, `identity`) by enforcing strict byte ceilings.
- **Pluggable HTTP/WS PEP Pipeline** (`PepPipeline`): Fail-closed pipeline that normalizes request URLs and evaluates application-supplied HTTP and WebSocket route rules.

## Usage

```ts
import {
  PepPipeline,
  verifyPolicyTicket,
  evaluateTicketAction,
  isPathWithinAllowedRoots,
  scrubOutboundHeaders,
} from '@fusionsync/gatekeeper';

const verified = verifyPolicyTicket(ticket, publicKeyBase64, {
  expectedDomain: 'my-app',
  expectedNodeId: 'node-1',
});
if (!verified.ok) {
  throw new Error(verified.reason);
}

const canRead = evaluateTicketAction(verified.claims, 'files/read');
const safePath = isPathWithinAllowedRoots('/workspace/project/README.md', ['/workspace']);
```
