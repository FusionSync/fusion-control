/**
 * One-line real-time revocation wiring between `@fusionsync/control-sdk` `SignalClient`
 * and `@fusionsync/gatekeeper` `ChannelTicketGuard`.
 */

import type { ChannelRevokeResult, ChannelTicketGuard } from '@fusionsync/gatekeeper';

export interface PolicyRevokedSignalPayload {
  readonly reason?: string;
  readonly policy_id?: string;
  readonly domain?: string;
  readonly subject_type?: string;
  readonly subject_id?: string;
  readonly node_id?: string;
  readonly revocation_epoch?: number;
}

export interface NodeAccessChangedSignalPayload {
  readonly reason?: string;
  readonly node_id?: string;
  readonly status?: string;
  readonly allow_remote_access?: boolean;
  readonly revocation_epoch?: number;
}

/** Structural interface satisfied by `@fusionsync/control-sdk` `SignalClient`. */
export interface RevocationSignalClient {
  on(
    event: 'policy.revoked',
    listener: (payload: PolicyRevokedSignalPayload) => void,
  ): (() => void) | void;
  on(
    event: 'node.access_changed',
    listener: (payload: NodeAccessChangedSignalPayload) => void,
  ): (() => void) | void;
  off?(
    event: 'policy.revoked',
    listener: (payload: PolicyRevokedSignalPayload) => void,
  ): void;
  off?(
    event: 'node.access_changed',
    listener: (payload: NodeAccessChangedSignalPayload) => void,
  ): void;
}

export interface BindRevocationGuardOptions {
  /** Optional local node UUID filter; ignores events explicitly targeting another node. */
  readonly nodeId?: string;
  /** Optional observer invoked whenever a signal triggers `guard.revoke(...)`. */
  readonly onRevoked?: (
    event: 'policy.revoked' | 'node.access_changed',
    result: ChannelRevokeResult,
  ) => void;
}

/**
 * Connects a signaling client's `policy.revoked` and `node.access_changed` events directly
 * to `guard.revoke(...)` so policy changes, access toggles, and node archives immediately
 * sever matching active TCP forward and SOCKS5 streams.
 *
 * Returns an idempotent `unbind()` function that removes both event listeners.
 */
export function bindRevocationGuard(
  signalClient: RevocationSignalClient,
  guard: ChannelTicketGuard,
  options?: BindRevocationGuardOptions,
): () => void {
  const expectedNodeId = options?.nodeId?.trim();

  const onPolicyRevoked = (ev: PolicyRevokedSignalPayload) => {
    if (expectedNodeId && ev.node_id && ev.node_id !== expectedNodeId) {
      return;
    }
    const newEpoch =
      typeof ev.revocation_epoch === 'number' && Number.isFinite(ev.revocation_epoch)
        ? ev.revocation_epoch
        : undefined;
    const subjectId =
      ev.subject_type === 'user' && typeof ev.subject_id === 'string' && ev.subject_id.trim()
        ? ev.subject_id.trim()
        : undefined;
    const domain =
      typeof ev.domain === 'string' && ev.domain.trim() && ev.domain.trim() !== '*'
        ? ev.domain.trim()
        : undefined;
    const reason = ev.reason ?? 'policy_revoked';

    const result = guard.revoke({
      newEpoch,
      subjectId,
      domain,
      reason,
    });
    options?.onRevoked?.('policy.revoked', result);
  };

  const onNodeAccessChanged = (ev: NodeAccessChangedSignalPayload) => {
    if (expectedNodeId && ev.node_id && ev.node_id !== expectedNodeId) {
      return;
    }
    if (ev.allow_remote_access === false || ev.status === 'archived') {
      const newEpoch =
        typeof ev.revocation_epoch === 'number' && Number.isFinite(ev.revocation_epoch)
          ? ev.revocation_epoch
          : undefined;
      const reason =
        ev.reason ?? (ev.status === 'archived' ? 'node_archived' : 'node_access_disabled');

      // Advance epoch floor when present, then ensure all active channels are severed immediately
      // without overwriting the combined revoked count/IDs reported to options.onRevoked.
      const revokedIds: string[] = [];
      if (newEpoch !== undefined && newEpoch > guard.currentEpoch) {
        const first = guard.revoke({ newEpoch, reason });
        revokedIds.push(...first.revokedChannelIds);
      }
      const second = guard.revoke({ reason });
      revokedIds.push(...second.revokedChannelIds);
      const result: ChannelRevokeResult = {
        revokedCount: revokedIds.length,
        revokedChannelIds: revokedIds,
        currentEpoch: guard.currentEpoch,
      };
      options?.onRevoked?.('node.access_changed', result);
    }
  };

  const unsubPolicy = signalClient.on('policy.revoked', onPolicyRevoked);
  const unsubAccess = signalClient.on('node.access_changed', onNodeAccessChanged);

  let disposed = false;
  return () => {
    if (disposed) return;
    disposed = true;
    if (typeof unsubPolicy === 'function') {
      unsubPolicy();
    } else {
      signalClient.off?.('policy.revoked', onPolicyRevoked);
    }
    if (typeof unsubAccess === 'function') {
      unsubAccess();
    } else {
      signalClient.off?.('node.access_changed', onNodeAccessChanged);
    }
  };
}
