/**
 * Point-to-point TCP port forwarding over DeviceNet (`/fusion/tcp-forward/1.0.0`).
 *
 * Client side: `createTcpForwardListener(network, options)` binds a local TCP server
 * and tunnels each accepted socket over a dedicated `group: 'tunnel'` channel.
 *
 * Server side: `handleTcpForwardChannel(channel, context, options)` verifies the
 * Ed25519 policy ticket (`tunnel:tcp`), validates & pins the destination IP via
 * `TargetAddressJail`, dials the pinned IP:port, registers the live channel in
 * `ChannelTicketGuard` for instant revocation, and pipes full-duplex TCP streams.
 */

import net from 'node:net';

import {
  TargetAddressJail,
  type ChannelTicketGuard,
  type DnsResolver,
  type TargetAddressVerdict,
} from '@fusionsync/gatekeeper';

import {
  BufferedChannelReader,
  ControlFrameError,
  encodeControlFrame,
} from './framing.js';
import { pipeSocketAndChannel, type PipeStats } from './pipe.js';
import {
  DEFAULT_CONNECT_TIMEOUT_MS,
  DEFAULT_HANDSHAKE_TIMEOUT_MS,
  DEFAULT_TUNNEL_GROUP,
  MAX_CONTROL_FRAME_BYTES,
  PROTOCOL_TCP_FORWARD,
  type TcpForwardHandshakeRequest,
  type TcpForwardHandshakeResponse,
  type TicketProvider,
  type TunnelChannel,
  type TunnelChannelContext,
  type TunnelDeviceNetwork,
} from './types.js';

export interface TcpForwardListenerOptions {
  /** Target remote DeviceNet peer ID. */
  readonly peerId: string;
  /** Supplies a fresh Ed25519 policy ticket for the `tunnel` domain. */
  readonly getTicket: TicketProvider;
  /** Local bind host (default: `'127.0.0.1'`). */
  readonly listenHost?: string;
  /** Local bind port (default: `0` for OS-assigned ephemeral port). */
  readonly listenPort?: number;
  /** Remote destination host to dial from the target peer (e.g. `'127.0.0.1'`). */
  readonly targetHost: string;
  /** Remote destination TCP port to dial from the target peer (e.g. `22`, `5900`, `8080`). */
  readonly targetPort: number;
  /** DeviceNet connection group (default: `'tunnel'`). */
  readonly group?: string;
  /** Channel open & handshake timeout in ms (default: `10000`). */
  readonly connectTimeoutMs?: number;
  /** Optional idle timeout in ms for each tunneled stream. */
  readonly idleTimeoutMs?: number;
  /** Optional error observer for per-connection handshake/forwarding errors. */
  readonly onError?: (error: Error) => void;
}

export interface TcpForwardListener {
  readonly server: net.Server;
  readonly address: { readonly host: string; readonly port: number };
  activeConnections(): number;
  close(): Promise<void>;
}

export interface TcpForwardServerOptions {
  readonly guard: ChannelTicketGuard;
  /** Optional custom DNS resolver (for deterministic DNS rebinding tests). */
  readonly resolver?: DnsResolver;
  /** Opt-in override allowing hard-blocked metadata/link-local ranges (default: `false`). */
  readonly allowDangerousRanges?: boolean;
  /**
   * Optional opt-in default CIDRs for node owner tickets when no explicit `allowed_cidrs`
   * condition is attached. Strictly defaults to loopback (`127.0.0.1/32, ::1/128`) when unset.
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
    readonly channelId: string;
    readonly peerId: string;
    readonly targetHost: string;
    readonly targetPort: number;
    readonly resolvedIp: string;
  }) => void;
  readonly onDenied?: (info: {
    readonly channelId: string;
    readonly peerId: string;
    readonly code: string;
    readonly reason: string;
  }) => void;
  readonly onClosed?: (info: { readonly channelId: string; readonly stats: PipeStats }) => void;
  readonly onError?: (error: Error) => void;
}

export function dialPinnedTcp(
  resolvedIp: string,
  port: number,
  family: 4 | 6,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<net.Socket> {
  return new Promise<net.Socket>((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error('dial aborted'));
      return;
    }

    const socket = net.createConnection({
      host: resolvedIp,
      port,
      family,
      allowHalfOpen: true,
    });
    socket.setNoDelay(true);

    let settled = false;
    const timer =
      timeoutMs > 0
        ? setTimeout(() => {
            if (settled) return;
            settled = true;
            const err = Object.assign(new Error(`TCP connect to ${resolvedIp}:${port} timed out`), {
              code: 'ETIMEDOUT',
            });
            socket.destroy(err);
            reject(err);
          }, timeoutMs)
        : undefined;
    timer?.unref?.();

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      socket.off('connect', onConnect);
      socket.off('error', onError);
      signal?.removeEventListener('abort', onAbort);
    };

    const onConnect = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(socket);
    };

    const onError = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      socket.destroy();
      reject(err);
    };

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      socket.destroy();
      reject(new Error('dial aborted'));
    };

    socket.once('connect', onConnect);
    socket.once('error', onError);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function sendTcpReplyAndClose(
  channel: TunnelChannel,
  resp: TcpForwardHandshakeResponse,
): Promise<void> {
  try {
    await channel.write(encodeControlFrame(resp));
    await channel.closeWrite();
    // Wait briefly for peer to consume the rejection frame and close its write side
    // so calling channel.close() does not race with unread buffered control bytes.
    await Promise.race([
      (async () => {
        try {
          while ((await channel.read()) !== null) {
            // drain
          }
        } catch {
          // ignore
        }
      })(),
      new Promise<void>((resolve) => {
        const t = setTimeout(resolve, 250);
        t.unref?.();
      }),
    ]);
    await channel.close();
  } catch {
    try {
      channel.abort();
    } catch {
      // ignore
    }
  }
}

export async function validateTargetWithCeilings(
  targetHost: string,
  targetPort: number,
  ticketConditions: { readonly allowed_cidrs?: readonly string[]; readonly allowed_ports?: readonly string[] },
  options: {
    readonly resolver?: DnsResolver;
    readonly allowDangerousRanges?: boolean;
    readonly serverAllowedCidrs?: readonly string[];
    readonly serverAllowedPorts?: readonly (string | number)[];
  },
): Promise<TargetAddressVerdict> {
  const ticketJail = TargetAddressJail.fromConditions(ticketConditions, {
    resolver: options.resolver,
    allowDangerousRanges: options.allowDangerousRanges,
  });

  const verdict = await ticketJail.resolveAndValidate(targetHost, targetPort);
  if (!verdict.ok) {
    return verdict;
  }

  if (options.serverAllowedCidrs !== undefined || options.serverAllowedPorts !== undefined) {
    const serverJail = new TargetAddressJail({
      allowedCidrs:
        options.serverAllowedCidrs !== undefined
          ? options.serverAllowedCidrs
          : ['0.0.0.0/0', '::/0'],
      allowedPorts: options.serverAllowedPorts,
      allowDangerousRanges: options.allowDangerousRanges,
    });
    for (const ip of verdict.resolvedIps) {
      const check = serverJail.validateIp(ip, verdict.port);
      if (!check.ok) {
        return check;
      }
    }
  }

  return verdict;
}

/**
 * Server-side DeviceNet channel handler for `/fusion/tcp-forward/1.0.0`.
 */
export async function handleTcpForwardChannel(
  channel: TunnelChannel,
  context: TunnelChannelContext,
  options: TcpForwardServerOptions,
): Promise<void> {
  const reader = new BufferedChannelReader(channel);
  const handshakeTimeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
  const connectTimeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;

  let req: TcpForwardHandshakeRequest;
  try {
    const raw = await reader.readJsonFrame<Record<string, unknown>>({
      maxBytes: MAX_CONTROL_FRAME_BYTES,
      timeoutMs: handshakeTimeoutMs,
    });
    if (
      raw.v !== 1 ||
      typeof raw.ticket !== 'string' ||
      typeof raw.targetHost !== 'string' ||
      typeof raw.targetPort !== 'number' ||
      !Number.isInteger(raw.targetPort)
    ) {
      await sendTcpReplyAndClose(channel, {
        ok: false,
        code: 'tunnel/invalid-handshake',
        message: 'Malformed tcp-forward v1 handshake request',
      });
      return;
    }
    req = {
      v: 1,
      ticket: raw.ticket,
      targetHost: raw.targetHost,
      targetPort: raw.targetPort,
    };
  } catch (err) {
    const code = err instanceof ControlFrameError ? err.code : 'tunnel/invalid-handshake';
    const message = err instanceof Error ? err.message : String(err);
    await sendTcpReplyAndClose(channel, { ok: false, code, message });
    return;
  }

  // 1. Offline ticket admission & concurrency check
  const admit = options.guard.admit({
    ticket: req.ticket,
    requiredAction: 'tunnel:tcp',
    peerId: context.peer.id,
    channelId: channel.id,
  });
  if (!admit.ok) {
    options.onDenied?.({
      channelId: channel.id,
      peerId: context.peer.id,
      code: admit.code,
      reason: admit.reason,
    });
    await sendTcpReplyAndClose(channel, {
      ok: false,
      code: admit.code,
      message: admit.reason,
    });
    return;
  }

  // 2. Target address SSRF & DNS-rebinding jail validation (returns pinned IP)
  const effectiveConditions =
    admit.claims.is_owner === true &&
    (!admit.conditions.allowed_cidrs || admit.conditions.allowed_cidrs.length === 0) &&
    options.ownerDefaultCidrs &&
    options.ownerDefaultCidrs.length > 0
      ? { ...admit.conditions, allowed_cidrs: [...options.ownerDefaultCidrs] }
      : admit.conditions;

  const verdict = await validateTargetWithCeilings(
    req.targetHost,
    req.targetPort,
    effectiveConditions,
    options,
  );
  if (!verdict.ok) {
    options.onDenied?.({
      channelId: channel.id,
      peerId: context.peer.id,
      code: verdict.code,
      reason: verdict.reason,
    });
    await sendTcpReplyAndClose(channel, {
      ok: false,
      code: verdict.code,
      message: verdict.reason,
    });
    return;
  }

  // 3. Register live channel BEFORE dialing so revocation / max_connections races fail closed
  const abortCtrl = new AbortController();
  const onCtxAbort = () => abortCtrl.abort('peer_context_aborted');
  if (context.signal.aborted) {
    await sendTcpReplyAndClose(channel, {
      ok: false,
      code: 'tunnel/aborted',
      message: 'Channel signal already aborted',
    });
    return;
  }
  context.signal.addEventListener('abort', onCtxAbort, { once: true });

  const reg = options.guard.tryRegisterActiveChannel({
    channelId: channel.id,
    peerId: context.peer.id,
    subjectId: admit.subjectKey,
    policyId: typeof admit.claims.jti === 'string' ? admit.claims.jti : undefined,
    domain: admit.claims.domain,
    action: 'tunnel:tcp',
    epoch: admit.epoch,
    maxConnections: admit.maxConnections,
    expiresAtMs:
      typeof admit.claims.exp === 'number' && Number.isFinite(admit.claims.exp)
        ? admit.claims.exp * 1000
        : undefined,
    abort: (reason) => {
      abortCtrl.abort(reason ?? 'policy_revoked');
      try {
        channel.abort(new Error(reason ?? 'policy_revoked'));
      } catch {
        // ignore
      }
    },
  });
  if (!reg.ok) {
    context.signal.removeEventListener('abort', onCtxAbort);
    options.onDenied?.({
      channelId: channel.id,
      peerId: context.peer.id,
      code: reg.code,
      reason: reg.reason,
    });
    await sendTcpReplyAndClose(channel, {
      ok: false,
      code: reg.code,
      message: reg.reason,
    });
    return;
  }

  let targetSocket: net.Socket | undefined;
  try {
    // 4. Dial the exact pinned IP returned by TargetAddressJail (never re-resolving hostname)
    targetSocket = await dialPinnedTcp(
      verdict.resolvedIp,
      verdict.port,
      verdict.family,
      connectTimeoutMs,
      abortCtrl.signal,
    );

    if (abortCtrl.signal.aborted) {
      targetSocket.destroy();
      return;
    }

    await channel.write(
      encodeControlFrame({
        ok: true,
        resolvedIp: verdict.resolvedIp,
        resolvedPort: verdict.port,
      } satisfies TcpForwardHandshakeResponse),
    );

    options.onConnection?.({
      channelId: channel.id,
      peerId: context.peer.id,
      targetHost: req.targetHost,
      targetPort: verdict.port,
      resolvedIp: verdict.resolvedIp,
    });

    const stats = await pipeSocketAndChannel(targetSocket, channel, {
      channelReader: reader,
      idleTimeoutMs: options.idleTimeoutMs,
      signal: abortCtrl.signal,
    });
    options.onClosed?.({ channelId: channel.id, stats });
  } catch (err) {
    const error = err instanceof Error ? err : new Error(String(err));
    if (!targetSocket) {
      await sendTcpReplyAndClose(channel, {
        ok: false,
        code: 'tunnel/connect-failed',
        message: error.message,
      });
    } else {
      targetSocket.destroy();
      options.onError?.(error);
    }
  } finally {
    reg.unregister();
    context.signal.removeEventListener('abort', onCtxAbort);
    if (targetSocket && !targetSocket.destroyed) {
      targetSocket.destroy();
    }
  }
}

/**
 * Starts a local TCP listener that forwards every accepted connection to `(targetHost, targetPort)`
 * on remote peer `peerId` over `/fusion/tcp-forward/1.0.0` (using `group: 'tunnel'`).
 */
export async function createTcpForwardListener(
  network: TunnelDeviceNetwork,
  options: TcpForwardListenerOptions,
): Promise<TcpForwardListener> {
  const listenHost = options.listenHost ?? '127.0.0.1';
  const listenPort = options.listenPort ?? 0;
  const group = options.group ?? DEFAULT_TUNNEL_GROUP;
  const connectTimeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;

  const activeSockets = new Set<net.Socket>();
  const activeChannels = new Set<TunnelChannel>();
  const listenerAbort = new AbortController();

  const server = net.createServer({ allowHalfOpen: true }, (localSocket) => {
    localSocket.setNoDelay(true);
    localSocket.pause();
    localSocket.on('error', () => {});
    activeSockets.add(localSocket);

    const cleanupLocal = () => {
      activeSockets.delete(localSocket);
    };
    localSocket.once('close', cleanupLocal);

    void (async () => {
      let channel: TunnelChannel | undefined;
      try {
        const ticket = await options.getTicket();
        if (listenerAbort.signal.aborted || localSocket.destroyed) {
          localSocket.destroy();
          return;
        }

        channel = await network.openChannel(options.peerId, PROTOCOL_TCP_FORWARD, {
          group,
          timeoutMs: connectTimeoutMs,
          signal: listenerAbort.signal,
        });
        activeChannels.add(channel);

        const req: TcpForwardHandshakeRequest = {
          v: 1,
          ticket,
          targetHost: options.targetHost,
          targetPort: options.targetPort,
        };
        await channel.write(encodeControlFrame(req));

        const reader = new BufferedChannelReader(channel);
        const resp = await reader.readJsonFrame<TcpForwardHandshakeResponse>({
          maxBytes: MAX_CONTROL_FRAME_BYTES,
          timeoutMs: connectTimeoutMs,
        });

        if (!resp.ok) {
          const err = Object.assign(
            new Error(`TCP forward rejected (${resp.code}): ${resp.message}`),
            { code: resp.code },
          );
          options.onError?.(err);
          localSocket.destroy();
          try {
            await channel.closeWrite();
            await channel.close();
          } catch {
            // ignore
          }
          return;
        }

        await pipeSocketAndChannel(localSocket, channel, {
          channelReader: reader,
          idleTimeoutMs: options.idleTimeoutMs,
          signal: listenerAbort.signal,
        });
      } catch (err) {
        const error = err instanceof Error ? err : new Error(String(err));
        options.onError?.(error);
        if (!localSocket.destroyed) {
          localSocket.destroy();
        }
        if (channel) {
          try {
            channel.abort(error);
          } catch {
            // ignore
          }
        }
      } finally {
        if (channel) {
          activeChannels.delete(channel);
        }
        activeSockets.delete(localSocket);
      }
    })();
  });

  await new Promise<void>((resolve, reject) => {
    const onErr = (err: Error) => {
      server.off('listening', onListening);
      reject(err);
    };
    const onListening = () => {
      server.off('error', onErr);
      resolve();
    };
    server.once('error', onErr);
    server.once('listening', onListening);
    server.listen(listenPort, listenHost);
  });

  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    server.close();
    throw new Error('TCP forward listener failed to bind to an IP/port address');
  }

  let closed = false;
  return {
    server,
    address: { host: addr.address, port: addr.port },
    activeConnections: () => activeSockets.size,
    close: async () => {
      if (closed) return;
      closed = true;
      listenerAbort.abort('listener_closed');
      for (const ch of [...activeChannels]) {
        try {
          ch.abort(new Error('listener_closed'));
        } catch {
          // ignore
        }
      }
      activeChannels.clear();
      for (const sock of [...activeSockets]) {
        try {
          sock.destroy();
        } catch {
          // ignore
        }
      }
      activeSockets.clear();
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    },
  };
}
