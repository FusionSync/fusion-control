/**
 * Transport-agnostic non-HTTP channel admission guard & live revocation registry
 * for `@fusionsync/gatekeeper`.
 *
 * Designed for long-lived binary channels (TCP port forwarding, SOCKS5 proxies, and
 * other non-HTTP DeviceNet protocols):
 *   - Verifies handshake tickets offline via `verifyPolicyTicket` + `evaluateTicketAction`
 *     (Ed25519 signature, expiration, `expectedDomain`, `expectedNodeId`, `revocation_epoch`).
 *   - Extracts effective action conditions (including `allowed_cidrs`, `allowed_ports`,
 *     `max_connections`).
 *   - Tracks active long-lived channels by `channelId`, `peerId`, `subjectId`, `policyId`,
 *     and `epoch`.
 *   - Enforces `max_connections` concurrency limits cleanly.
 *   - Immediately aborts/closes matching active channels upon `revoke(...)` so revocation
 *     enforces in milliseconds (`< 1s`) even on persistent streaming connections.
 */

import type { KeyObject } from 'node:crypto';

import { evaluateTicketAction, matchesActionPattern } from './capabilities.js';
import {
  verifyPolicyTicket,
  type PolicyTicketClaims,
  type PolicyTicketConditions,
} from './ticket.js';

export type PublicKeySource =
  | string
  | Uint8Array
  | KeyObject
  | (() => string | Uint8Array | KeyObject);

export interface ChannelTicketGuardOptions {
  /** Control plane Ed25519 public key (raw base64, raw bytes, PEM, KeyObject, or getter). */
  readonly publicKey: PublicKeySource;
  /** Required capability domain (e.g. `'tunnel'`). Verification fails closed if empty. */
  readonly expectedDomain: string;
  /** Optional target node ID; if set, `claims.node_id` must match exactly. */
  readonly expectedNodeId?: string;
  /** Initial local revocation epoch floor (default: `1`). */
  readonly initialEpoch?: number;
  /** Maximum tolerated clock skew in seconds (default: `30`). */
  readonly clockSkewSeconds?: number;
  /** Injectable clock in ms for deterministic testing (default: `Date.now`). */
  readonly nowMs?: () => number;
}

export interface ChannelAdmitInput {
  readonly ticket: string;
  readonly requiredAction: string;
  readonly peerId?: string;
  readonly channelId?: string;
  readonly nowMs?: number;
}

export type ChannelAdmitResult =
  | {
      readonly ok: true;
      readonly claims: PolicyTicketClaims;
      readonly conditions: PolicyTicketConditions;
      readonly epoch: number;
      readonly subjectKey: string;
      readonly maxConnections?: number;
    }
  | {
      readonly ok: false;
      readonly status: 401 | 403 | 429;
      readonly code: string;
      readonly reason: string;
    };

export interface ActiveChannelHandle {
  readonly channelId: string;
  readonly peerId?: string;
  readonly subjectId?: string;
  readonly policyId?: string;
  readonly domain?: string;
  readonly action?: string;
  readonly epoch: number;
  readonly maxConnections?: number;
  /** Optional ticket expiration timestamp in epoch milliseconds; auto-aborts on expiry. */
  readonly expiresAtMs?: number;
  /** Immediately aborts/destroys the underlying long-lived stream/socket. */
  readonly abort: (reason?: string) => void;
}

export interface ChannelRevokeCriteria {
  /** Advances the local revocation epoch floor and aborts channels with `epoch < newEpoch`. */
  readonly newEpoch?: number;
  readonly peerId?: string;
  readonly subjectId?: string;
  readonly policyId?: string;
  readonly channelId?: string;
  readonly domain?: string;
  readonly reason?: string;
}

export interface ChannelRevokeResult {
  readonly revokedCount: number;
  readonly revokedChannelIds: readonly string[];
  readonly currentEpoch: number;
}

export interface RegisterChannelResult {
  readonly ok: true;
  readonly unregister: () => void;
}

export interface RegisterChannelDenied {
  readonly ok: false;
  readonly code: 'channel/revoked' | 'channel/max-connections-exceeded' | 'channel/duplicate-id';
  readonly reason: string;
}

/**
 * Extracts effective conditions for a specific required action from verified ticket claims.
 * Prefers a matching allow entry in `claims.rules` (falling back to top-level `claims.conditions`).
 */
export function resolveEffectiveTicketConditions(
  claims: PolicyTicketClaims,
  requiredAction: string,
): PolicyTicketConditions {
  const top: PolicyTicketConditions = claims.conditions ?? {};
  if (!Array.isArray(claims.rules) || claims.rules.length === 0) {
    return top;
  }

  // Exact action match first, then wildcard match
  const matchedRule =
    claims.rules.find((r) => r.effect === 'allow' && r.action === requiredAction) ??
    claims.rules.find((r) => r.effect === 'allow' && matchesActionPattern(r.action, requiredAction));

  if (!matchedRule?.conditions || Object.keys(matchedRule.conditions).length === 0) {
    return top;
  }

  const ruleCond = matchedRule.conditions;
  const merged: Record<string, unknown> = { ...top, ...ruleCond };

  // Narrow max_connections if both top-level and per-action specify one
  if (
    typeof top.max_connections === 'number' &&
    typeof ruleCond.max_connections === 'number'
  ) {
    merged.max_connections = Math.min(top.max_connections, ruleCond.max_connections);
  }

  return merged as PolicyTicketConditions;
}

function normalizePositiveInt(val: unknown): number | undefined {
  if (typeof val === 'number' && Number.isInteger(val) && val > 0) {
    return val;
  }
  return undefined;
}

export class ChannelTicketGuard {
  private readonly publicKeySource: PublicKeySource;
  private readonly expectedDomain: string;
  private readonly expectedNodeId?: string;
  private readonly clockSkewSeconds: number;
  private readonly nowMs: () => number;
  private localEpoch: number;
  private readonly activeChannels = new Map<string, ActiveChannelHandle>();
  private readonly expiryTimers = new Map<string, ReturnType<typeof setTimeout>>();

  constructor(options: ChannelTicketGuardOptions) {
    this.publicKeySource = options.publicKey;
    this.expectedDomain = options.expectedDomain;
    this.expectedNodeId = options.expectedNodeId;
    this.clockSkewSeconds = options.clockSkewSeconds ?? 30;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.localEpoch =
      typeof options.initialEpoch === 'number' && options.initialEpoch > 0
        ? options.initialEpoch
        : 1;
  }

  get currentEpoch(): number {
    return this.localEpoch;
  }

  get activeCount(): number {
    return this.activeChannels.size;
  }

  getActiveChannels(): readonly ActiveChannelHandle[] {
    return [...this.activeChannels.values()];
  }

  /**
   * Counts currently active registered channels belonging to `subjectKey` (matching
   * `subjectId` or `peerId`).
   */
  countActiveForSubject(subjectKey: string): number {
    let count = 0;
    for (const ch of this.activeChannels.values()) {
      const key = ch.subjectId ?? ch.peerId ?? '';
      if (key === subjectKey) {
        count += 1;
      }
    }
    return count;
  }

  /**
   * Offline admission verification for a non-HTTP channel handshake:
   * checks Ed25519 signature, expiration, `expectedDomain`, `expectedNodeId`,
   * `revocation_epoch >= localEpoch`, required action authorization, and `max_connections`.
   */
  admit(input: ChannelAdmitInput): ChannelAdmitResult {
    const pubKey =
      typeof this.publicKeySource === 'function'
        ? this.publicKeySource()
        : this.publicKeySource;

    const verified = verifyPolicyTicket(input.ticket, pubKey, {
      expectedDomain: this.expectedDomain,
      expectedNodeId: this.expectedNodeId,
      minRevocationEpoch: this.localEpoch,
      clockSkewSeconds: this.clockSkewSeconds,
      nowMs: input.nowMs ?? this.nowMs(),
    });

    if (!verified.ok) {
      const status: 401 | 403 =
        verified.code === 'ticket/missing' ||
        verified.code === 'ticket/expired' ||
        verified.code === 'ticket/not-yet-valid' ||
        verified.code === 'ticket/invalid-signature'
          ? 401
          : 403;
      return {
        ok: false,
        status,
        code: verified.code,
        reason: verified.reason,
      };
    }

    const { claims } = verified;
    if (!evaluateTicketAction(claims, input.requiredAction)) {
      return {
        ok: false,
        status: 403,
        code: 'channel/action-denied',
        reason: `Policy ticket does not allow action "${input.requiredAction}" in domain "${claims.domain}"`,
      };
    }

    const conditions = resolveEffectiveTicketConditions(claims, input.requiredAction);
    const maxConnections = normalizePositiveInt(conditions.max_connections);
    const subjectKey =
      (typeof claims.sub === 'string' && claims.sub.trim()) ||
      (typeof input.peerId === 'string' && input.peerId.trim()) ||
      'anonymous';

    if (maxConnections !== undefined) {
      const current = this.countActiveForSubject(subjectKey);
      if (current >= maxConnections) {
        return {
          ok: false,
          status: 429,
          code: 'channel/max-connections-exceeded',
          reason: `Active tunnel limit (${maxConnections}) reached for subject "${subjectKey}"`,
        };
      }
    }

    const epoch =
      typeof claims.revocation_epoch === 'number' && claims.revocation_epoch > 0
        ? claims.revocation_epoch
        : 1;

    return {
      ok: true,
      claims,
      conditions,
      epoch,
      subjectKey,
      maxConnections,
    };
  }

  /**
   * Registers an active long-lived channel in the revocation registry.
   *
   * Returns an idempotent `unregister()` cleanup function. If the channel's epoch is
   * already stale (`epoch < currentEpoch`) or exceeds `handle.maxConnections`, the channel
   * is immediately aborted and NOT retained in the registry.
   */
  registerActiveChannel(handle: ActiveChannelHandle): () => void {
    const res = this.tryRegisterActiveChannel(handle);
    if (!res.ok) {
      try {
        handle.abort(res.reason);
      } catch {
        // Never allow faulty abort callbacks to leak exceptions
      }
      return () => {};
    }
    return res.unregister;
  }

  /**
   * Atomically validates epoch & `max_connections` and registers an active channel,
   * returning a structured result so callers can inspect rejection reasons cleanly.
   */
  tryRegisterActiveChannel(
    handle: ActiveChannelHandle,
  ): RegisterChannelResult | RegisterChannelDenied {
    if (handle.epoch < this.localEpoch) {
      return {
        ok: false,
        code: 'channel/revoked',
        reason: `Channel epoch ${handle.epoch} is older than current revocation epoch ${this.localEpoch}`,
      };
    }
    if (this.activeChannels.has(handle.channelId)) {
      return {
        ok: false,
        code: 'channel/duplicate-id',
        reason: `Channel "${handle.channelId}" is already registered`,
      };
    }
    const maxConn = normalizePositiveInt(handle.maxConnections);
    if (maxConn !== undefined) {
      const subjectKey = handle.subjectId ?? handle.peerId ?? 'anonymous';
      if (this.countActiveForSubject(subjectKey) >= maxConn) {
        return {
          ok: false,
          code: 'channel/max-connections-exceeded',
          reason: `Active tunnel limit (${maxConn}) reached for subject "${subjectKey}"`,
        };
      }
    }

    let expiryTimer: ReturnType<typeof setTimeout> | undefined;
    if (typeof handle.expiresAtMs === 'number' && Number.isFinite(handle.expiresAtMs)) {
      const remainingMs = handle.expiresAtMs - this.nowMs();
      if (remainingMs <= 0) {
        return {
          ok: false,
          code: 'channel/revoked',
          reason: 'Channel ticket has already expired',
        };
      }
      // Cap single setTimeout delay to signed 32-bit int max (~24.8 days)
      const delayMs = Math.min(remainingMs, 2_147_483_647);
      expiryTimer = setTimeout(() => {
        this.expiryTimers.delete(handle.channelId);
        if (this.activeChannels.get(handle.channelId) === handle) {
          this.activeChannels.delete(handle.channelId);
          try {
            handle.abort('ticket_expired');
          } catch {
            // Isolate abort failures
          }
        }
      }, delayMs);
      expiryTimer.unref?.();
    }

    this.activeChannels.set(handle.channelId, handle);
    if (expiryTimer) {
      this.expiryTimers.set(handle.channelId, expiryTimer);
    }

    let removed = false;
    return {
      ok: true,
      unregister: () => {
        if (removed) return;
        removed = true;
        const t = this.expiryTimers.get(handle.channelId);
        if (t && t === expiryTimer) {
          clearTimeout(t);
          this.expiryTimers.delete(handle.channelId);
        }
        if (this.activeChannels.get(handle.channelId) === handle) {
          this.activeChannels.delete(handle.channelId);
        }
      },
    };
  }

  unregisterChannel(channelId: string): boolean {
    const t = this.expiryTimers.get(channelId);
    if (t) {
      clearTimeout(t);
      this.expiryTimers.delete(channelId);
    }
    return this.activeChannels.delete(channelId);
  }

  /**
   * Immediately revokes and aborts all active long-lived channels matching `criteria`.
   *
   * - If `newEpoch` is provided and greater than `currentEpoch`, updates the local epoch floor
   *   so subsequent `admit()` calls reject stale tickets immediately.
   * - If no filter criteria are specified (`{}` or omitted), aborts ALL active channels.
   * - When multiple filter fields are specified, channels matching ALL provided filters are aborted.
   */
  revoke(criteria: ChannelRevokeCriteria = {}): ChannelRevokeResult {
    if (
      typeof criteria.newEpoch === 'number' &&
      Number.isFinite(criteria.newEpoch) &&
      criteria.newEpoch > this.localEpoch
    ) {
      this.localEpoch = criteria.newEpoch;
    }

    const hasFilter =
      criteria.newEpoch !== undefined ||
      criteria.peerId !== undefined ||
      criteria.subjectId !== undefined ||
      criteria.policyId !== undefined ||
      criteria.channelId !== undefined ||
      criteria.domain !== undefined;

    const toAbort: ActiveChannelHandle[] = [];
    for (const ch of this.activeChannels.values()) {
      if (!hasFilter) {
        toAbort.push(ch);
        continue;
      }
      if (criteria.newEpoch !== undefined && ch.epoch >= this.localEpoch) continue;
      if (criteria.peerId !== undefined && ch.peerId !== criteria.peerId) continue;
      if (criteria.subjectId !== undefined && ch.subjectId !== criteria.subjectId) continue;
      if (criteria.policyId !== undefined && ch.policyId !== criteria.policyId) continue;
      if (criteria.channelId !== undefined && ch.channelId !== criteria.channelId) continue;
      if (criteria.domain !== undefined && ch.domain !== criteria.domain) continue;
      toAbort.push(ch);
    }

    const reason = criteria.reason ?? 'policy_revoked';
    const revokedIds: string[] = [];
    for (const ch of toAbort) {
      const t = this.expiryTimers.get(ch.channelId);
      if (t) {
        clearTimeout(t);
        this.expiryTimers.delete(ch.channelId);
      }
      this.activeChannels.delete(ch.channelId);
      revokedIds.push(ch.channelId);
      try {
        ch.abort(reason);
      } catch {
        // Isolate abort failures so every matching channel is torn down immediately
      }
    }

    return {
      revokedCount: revokedIds.length,
      revokedChannelIds: revokedIds,
      currentEpoch: this.localEpoch,
    };
  }
}

export function createChannelTicketGuard(options: ChannelTicketGuardOptions): ChannelTicketGuard {
  return new ChannelTicketGuard(options);
}
