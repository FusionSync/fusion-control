/**
 * Unified server-side tunnel protocol registration for `@fusionsync/tunnel`.
 *
 * Registers `/fusion/tcp-forward/1.0.0` and `/fusion/socks5/1.0.0` handlers on
 * any `@fusionsync/devicenet` `DNDeviceNetwork` with shared `ChannelTicketGuard`
 * enforcement and SSRF-resistant `TargetAddressJail` validation.
 */

import {
  ChannelTicketGuard,
  type ChannelTicketGuardOptions,
  type DnsResolver,
} from '@fusionsync/gatekeeper';

import type { PipeStats } from './pipe.js';
import { handleSocks5Channel } from './socks5.js';
import { handleTcpForwardChannel } from './tcp-forward.js';
import {
  PROTOCOL_SOCKS5,
  PROTOCOL_TCP_FORWARD,
  type DisposeFn,
  type TunnelDeviceNetwork,
} from './types.js';

export interface RegisterTunnelHandlersOptions {
  /** Pre-configured `ChannelTicketGuard` (mutually exclusive with `guardOptions`). */
  readonly guard?: ChannelTicketGuard;
  /** Convenience options to construct a `ChannelTicketGuard` (defaults `expectedDomain` to `'tunnel'`). */
  readonly guardOptions?: Omit<ChannelTicketGuardOptions, 'expectedDomain'> & {
    readonly expectedDomain?: string;
  };
  /** Register `/fusion/tcp-forward/1.0.0` handler (default: `true`). */
  readonly enableTcpForward?: boolean;
  /** Register `/fusion/socks5/1.0.0` handler (default: `true`). */
  readonly enableSocks5?: boolean;
  /** Optional custom DNS resolver (for deterministic DNS rebinding tests). */
  readonly resolver?: DnsResolver;
  /** Opt-in override allowing hard-blocked metadata/link-local ranges (default: `false`). */
  readonly allowDangerousRanges?: boolean;
  /**
   * Optional opt-in default CIDRs for node owner tickets when no explicit `allowed_cidrs`
   * condition is present. Strictly defaults to loopback (`127.0.0.1/32, ::1/128`) unless set.
   * Never applies to non-owner tickets.
   */
  readonly ownerDefaultCidrs?: readonly string[];
  /** Optional server-level CIDR ceiling applied on top of ticket conditions. */
  readonly serverAllowedCidrs?: readonly string[];
  /** Optional server-level port ceiling applied on top of ticket conditions. */
  readonly serverAllowedPorts?: readonly (string | number)[];
  readonly handshakeTimeoutMs?: number;
  readonly connectTimeoutMs?: number;
  readonly idleTimeoutMs?: number;
  readonly onConnection?: (info: {
    readonly protocol: typeof PROTOCOL_TCP_FORWARD | typeof PROTOCOL_SOCKS5;
    readonly channelId: string;
    readonly peerId: string;
    readonly targetHost: string;
    readonly targetPort: number;
    readonly resolvedIp: string;
  }) => void;
  readonly onDenied?: (info: {
    readonly protocol: typeof PROTOCOL_TCP_FORWARD | typeof PROTOCOL_SOCKS5;
    readonly channelId: string;
    readonly peerId: string;
    readonly code: string;
    readonly reason: string;
  }) => void;
  readonly onClosed?: (info: {
    readonly protocol: typeof PROTOCOL_TCP_FORWARD | typeof PROTOCOL_SOCKS5;
    readonly channelId: string;
    readonly stats: PipeStats;
  }) => void;
  readonly onError?: (error: Error) => void;
}

export interface TunnelServerHandle {
  readonly guard: ChannelTicketGuard;
  dispose(): Promise<void>;
}

export function registerTunnelHandlers(
  network: TunnelDeviceNetwork,
  options: RegisterTunnelHandlersOptions,
): TunnelServerHandle {
  const guard =
    options.guard ??
    (options.guardOptions
      ? new ChannelTicketGuard({
          ...options.guardOptions,
          expectedDomain: options.guardOptions.expectedDomain ?? 'tunnel',
        })
      : undefined);

  if (!guard) {
    throw new Error('registerTunnelHandlers requires either `guard` or `guardOptions`');
  }

  const disposers: DisposeFn[] = [];

  if (options.enableTcpForward !== false) {
    disposers.push(
      network.handle(PROTOCOL_TCP_FORWARD, (channel, context) =>
        handleTcpForwardChannel(channel, context, {
          guard,
          resolver: options.resolver,
          allowDangerousRanges: options.allowDangerousRanges,
          ownerDefaultCidrs: options.ownerDefaultCidrs,
          serverAllowedCidrs: options.serverAllowedCidrs,
          serverAllowedPorts: options.serverAllowedPorts,
          handshakeTimeoutMs: options.handshakeTimeoutMs,
          connectTimeoutMs: options.connectTimeoutMs,
          idleTimeoutMs: options.idleTimeoutMs,
          onConnection: options.onConnection
            ? (info) => options.onConnection!({ protocol: PROTOCOL_TCP_FORWARD, ...info })
            : undefined,
          onDenied: options.onDenied
            ? (info) => options.onDenied!({ protocol: PROTOCOL_TCP_FORWARD, ...info })
            : undefined,
          onClosed: options.onClosed
            ? (info) => options.onClosed!({ protocol: PROTOCOL_TCP_FORWARD, ...info })
            : undefined,
          onError: options.onError,
        }),
      ),
    );
  }

  if (options.enableSocks5 !== false) {
    disposers.push(
      network.handle(PROTOCOL_SOCKS5, (channel, context) =>
        handleSocks5Channel(channel, context, {
          guard,
          resolver: options.resolver,
          allowDangerousRanges: options.allowDangerousRanges,
          ownerDefaultCidrs: options.ownerDefaultCidrs,
          serverAllowedCidrs: options.serverAllowedCidrs,
          serverAllowedPorts: options.serverAllowedPorts,
          handshakeTimeoutMs: options.handshakeTimeoutMs,
          connectTimeoutMs: options.connectTimeoutMs,
          idleTimeoutMs: options.idleTimeoutMs,
          onConnection: options.onConnection
            ? (info) => options.onConnection!({ protocol: PROTOCOL_SOCKS5, ...info })
            : undefined,
          onDenied: options.onDenied
            ? (info) => options.onDenied!({ protocol: PROTOCOL_SOCKS5, ...info })
            : undefined,
          onClosed: options.onClosed
            ? (info) => options.onClosed!({ protocol: PROTOCOL_SOCKS5, ...info })
            : undefined,
          onError: options.onError,
        }),
      ),
    );
  }

  let disposed = false;
  return {
    guard,
    dispose: async () => {
      if (disposed) return;
      disposed = true;
      guard.revoke({ reason: 'tunnel_server_disposed' });
      for (const dispose of disposers) {
        await dispose();
      }
    },
  };
}
