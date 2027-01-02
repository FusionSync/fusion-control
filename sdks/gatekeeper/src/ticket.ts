/**
 * Offline Ed25519 policy ticket verification for `@fusionsync/gatekeeper`.
 *
 * Verifies compact EdDSA JWS tickets issued by `fusion-control` (`POST /v1/policy/ticket`)
 * completely offline using Node's built-in `node:crypto` Ed25519 verification (compatible
 * with both standard Node.js OpenSSL and Electron BoringSSL).
 *
 * Fail-closed on any missing/empty expectedDomain, unsupported algorithm, malformed JWS,
 * invalid key, signature failure, expiration, nbf, domain mismatch, or target-node mismatch.
 */

import { createPublicKey, verify, type KeyObject } from 'node:crypto';

/** Fixed ASN.1 DER SubjectPublicKeyInfo prefix for a 32-byte raw Ed25519 public key. */
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export interface PolicyTicketConditions {
  readonly paths?: readonly string[];
  readonly readonly?: boolean;
  readonly session_id?: string;
  readonly session_ids?: readonly string[];
  readonly allowed_cidrs?: readonly string[];
  readonly allowed_ports?: readonly string[];
  readonly max_connections?: number;
  readonly [key: string]: unknown;
}

export interface PolicyTicketActionRule {
  readonly action: string;
  readonly effect: 'allow' | 'deny' | string;
  readonly reason?: string;
  readonly conditions?: PolicyTicketConditions;
}

export interface PolicyTicketClaims {
  readonly jti?: string;
  readonly iss?: string;
  readonly sub?: string;
  readonly domain: string;
  readonly node_id?: string;
  readonly owner_id?: string;
  readonly is_owner?: boolean;
  readonly session_id?: string;
  readonly allow?: readonly string[];
  readonly deny?: readonly string[];
  readonly conditions?: PolicyTicketConditions;
  readonly rules?: readonly PolicyTicketActionRule[];
  readonly domain_claims?: Readonly<Record<string, unknown>>;
  readonly revocation_epoch?: number;
  readonly subject_device_net_ids?: readonly string[];
  readonly iat?: number;
  readonly nbf?: number;
  readonly exp: number;
  readonly [key: string]: unknown;
}

export interface VerifyPolicyTicketOptions {
  /**
   * Required capability domain expected by the enforcing application (for example, `'files'`).
   * Verification fails closed if omitted or empty.
   */
  readonly expectedDomain: string;
  /** Expected target node ID; if set, `claims.node_id` must match exactly. */
  readonly expectedNodeId?: string;
  /** Minimum acceptable node revocation epoch; tickets with lower epoch are rejected as revoked. */
  readonly minRevocationEpoch?: number;
  /** Current timestamp in milliseconds (defaults to `Date.now()`). */
  readonly nowMs?: number;
  /** Maximum tolerated clock skew in seconds (default: `30`). */
  readonly clockSkewSeconds?: number;
}

export type VerifyPolicyTicketResult =
  | { readonly ok: true; readonly claims: PolicyTicketClaims }
  | { readonly ok: false; readonly code: string; readonly reason: string };

export function parseEd25519PublicKey(publicKey: string | Uint8Array | KeyObject): KeyObject {
  if (typeof publicKey === 'object' && !(publicKey instanceof Uint8Array)) {
    return publicKey;
  }
  if (typeof publicKey === 'string') {
    const trimmed = publicKey.trim();
    if (!trimmed) {
      throw new Error('empty public key');
    }
    if (trimmed.includes('BEGIN PUBLIC KEY')) {
      return createPublicKey(trimmed);
    }
    const raw = Buffer.from(trimmed, 'base64');
    if (raw.byteLength !== 32) {
      throw new Error(`expected 32-byte raw Ed25519 public key, got ${raw.byteLength} bytes`);
    }
    return createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
      format: 'der',
      type: 'spki',
    });
  }
  if (publicKey.byteLength !== 32) {
    throw new Error(`expected 32-byte raw Ed25519 public key, got ${publicKey.byteLength} bytes`);
  }
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKey)]),
    format: 'der',
    type: 'spki',
  });
}

function decodeBase64UrlJson(segment: string): Record<string, unknown> {
  const buf = Buffer.from(segment, 'base64url');
  const parsed: unknown = JSON.parse(buf.toString('utf8'));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('segment is not a JSON object');
  }
  return parsed as Record<string, unknown>;
}

export function verifyPolicyTicket(
  ticket: string,
  publicKey: string | Uint8Array | KeyObject,
  options: VerifyPolicyTicketOptions,
): VerifyPolicyTicketResult {
  const expectedDomain = typeof options?.expectedDomain === 'string' ? options.expectedDomain.trim() : '';
  if (!expectedDomain) {
    return {
      ok: false,
      code: 'ticket/missing-expected-domain',
      reason: 'An explicit expectedDomain is required to verify a policy ticket',
    };
  }

  if (typeof ticket !== 'string' || !ticket.trim()) {
    return { ok: false, code: 'ticket/missing', reason: 'Policy ticket is missing' };
  }

  const parts = ticket.trim().split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return { ok: false, code: 'ticket/malformed', reason: 'Policy ticket must be a 3-part compact JWS' };
  }
  const [encodedHeader, encodedPayload, encodedSig] = parts;

  let header: Record<string, unknown>;
  let claimsObj: Record<string, unknown>;
  try {
    header = decodeBase64UrlJson(encodedHeader);
    claimsObj = decodeBase64UrlJson(encodedPayload);
  } catch (err) {
    return {
      ok: false,
      code: 'ticket/malformed',
      reason: `Failed to decode policy ticket: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (header.alg !== 'EdDSA') {
    return {
      ok: false,
      code: 'ticket/unsupported-alg',
      reason: `Unsupported policy ticket algorithm "${String(header.alg ?? '')}"; only EdDSA is accepted`,
    };
  }

  let keyObj: KeyObject;
  try {
    keyObj = parseEd25519PublicKey(publicKey);
  } catch (err) {
    return {
      ok: false,
      code: 'ticket/invalid-public-key',
      reason: `Invalid Ed25519 public key: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const signingInput = Buffer.from(`${encodedHeader}.${encodedPayload}`, 'ascii');
  const signature = Buffer.from(encodedSig, 'base64url');
  if (signature.byteLength !== 64) {
    return { ok: false, code: 'ticket/invalid-signature', reason: 'Invalid Ed25519 signature length' };
  }

  let valid = false;
  try {
    valid = verify(null, signingInput, keyObj, signature);
  } catch {
    valid = false;
  }
  if (!valid) {
    return {
      ok: false,
      code: 'ticket/invalid-signature',
      reason: 'Policy ticket Ed25519 signature verification failed',
    };
  }

  const claims = claimsObj as unknown as PolicyTicketClaims;
  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const skew = options.clockSkewSeconds ?? 30;

  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) {
    return { ok: false, code: 'ticket/missing-exp', reason: 'Policy ticket is missing numeric exp claim' };
  }
  if (nowSec - skew >= claims.exp) {
    return { ok: false, code: 'ticket/expired', reason: 'Policy ticket has expired' };
  }

  const nbf = typeof claimsObj.nbf === 'number' ? claimsObj.nbf : undefined;
  if (nbf !== undefined && nowSec + skew < nbf) {
    return { ok: false, code: 'ticket/not-yet-valid', reason: 'Policy ticket is not yet valid' };
  }

  if (claims.domain !== expectedDomain) {
    return {
      ok: false,
      code: 'ticket/wrong-domain',
      reason: `Policy ticket domain "${String(claims.domain ?? '')}" does not match expected "${expectedDomain}"`,
    };
  }

  if (options.expectedNodeId && claims.node_id !== options.expectedNodeId) {
    return {
      ok: false,
      code: 'ticket/wrong-node',
      reason: `Policy ticket node_id "${String(claims.node_id ?? '')}" does not match target node "${options.expectedNodeId}"`,
    };
  }

  if (options.minRevocationEpoch !== undefined) {
    const ticketEpoch = typeof claims.revocation_epoch === 'number' ? claims.revocation_epoch : 0;
    if (ticketEpoch < options.minRevocationEpoch) {
      return {
        ok: false,
        code: 'ticket/revoked',
        reason: `Policy ticket revocation_epoch ${ticketEpoch} is older than required epoch ${options.minRevocationEpoch}`,
      };
    }
  }

  return { ok: true, claims };
}
