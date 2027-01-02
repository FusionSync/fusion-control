/**
 * RFC 1928 SOCKS5 `CONNECT` proxy over DeviceNet (`/fusion/socks5/1.0.0`).
 *
 * Client side: `createSocks5ProxyListener(network, options)` implements RFC 1928
 * SOCKS5 (no-auth `0x00` or optional RFC 1929 username/password `0x02`, `CONNECT`
 * `0x01`, ATYP IPv4 `0x01` / Domain `0x03` / IPv6 `0x04`) and forwards each `CONNECT`
 * request over `/fusion/socks5/1.0.0` (`group: 'tunnel'`).
 *
 * Server side: `handleSocks5Channel(channel, context, options)` verifies the
 * Ed25519 policy ticket (`tunnel:socks5`), resolves domains remotely and validates
 * every resolved IP through `TargetAddressJail`, dials the pinned IP:port, returns
 * standard RFC 1928 reply status codes (`0x00`, `0x02`, `0x04`, `0x05`, ...), and
 * supports instant active-stream abort upon `ChannelTicketGuard.revoke(...)`.
 */

import { createHash, timingSafeEqual } from 'node:crypto';
import net from 'node:net';

import {
  normalizeIpAddress,
  type ChannelTicketGuard,
  type DnsResolver,
} from '@fusionsync/gatekeeper';

import {
  BufferedChannelReader,
  BufferedSocketReader,
  ControlFrameError,
  encodeControlFrame,
} from './framing.js';
import { pipeSocketAndChannel, type PipeStats } from './pipe.js';
import { dialPinnedTcp, validateTargetWithCeilings } from './tcp-forward.js';
import {
  DEFAULT_CONNECT_TIMEOUT_MS,
  DEFAULT_HANDSHAKE_TIMEOUT_MS,
  DEFAULT_TUNNEL_GROUP,
  MAX_CONTROL_FRAME_BYTES,
  PROTOCOL_SOCKS5,
  Socks5Atyp,
  Socks5ReplyCode,
  type Socks5AtypValue,
  type Socks5HandshakeRequest,
  type Socks5HandshakeResponse,
  type Socks5ReplyCodeValue,
  type TicketProvider,
  type TunnelChannel,
  type TunnelChannelContext,
  type TunnelDeviceNetwork,
} from './types.js';

const SOCKS5_VERSION = 0x05;
const SOCKS5_AUTH_NONE = 0x00;
const SOCKS5_AUTH_USERPASS = 0x02;
const SOCKS5_AUTH_NO_ACCEPTABLE = 0xff;
const SOCKS5_CMD_CONNECT = 0x01;

export type Socks5LocalAuth =
  | { readonly username: string; readonly password: string }
  | ((username: string, password: string) => boolean | Promise<boolean>);

export interface Socks5ProxyListenerOptions {
  /** Target remote DeviceNet peer ID. */
  readonly peerId: string;
  /** Supplies a fresh Ed25519 policy ticket for the `tunnel` domain (`tunnel:socks5`). */
  readonly getTicket: TicketProvider;
  /** Local bind host (default: `'127.0.0.1'`). */
  readonly listenHost?: string;
  /** Local bind port (default: `0` for OS-assigned ephemeral port). */
  readonly listenPort?: number;
  /** DeviceNet connection group (default: `'tunnel'`). */
  readonly group?: string;
  /** Optional local RFC 1929 username/password authentication for local SOCKS5 clients. */
  readonly auth?: Socks5LocalAuth;
  /** Handshake & channel open timeout in ms (default: `10000`). */
  readonly connectTimeoutMs?: number;
  /** Optional idle timeout in ms for each tunneled stream. */
  readonly idleTimeoutMs?: number;
  readonly onError?: (error: Error) => void;
}

export interface Socks5ProxyListener {
  readonly server: net.Server;
  readonly address: { readonly host: string; readonly port: number };
  activeConnections(): number;
  close(): Promise<void>;
}

export interface Socks5ServerOptions {
  readonly guard: ChannelTicketGuard;
  readonly resolver?: DnsResolver;
  readonly allowDangerousRanges?: boolean;
  readonly ownerDefaultCidrs?: readonly string[];
  readonly serverAllowedCidrs?: readonly string[];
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

function formatIpv4Bytes(buf: Buffer): string {
  return `${buf[0]!}.${buf[1]!}.${buf[2]!}.${buf[3]!}`;
}

function formatIpv6Bytes(buf: Buffer): string {
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(buf.readUInt16BE(i).toString(16));
  }
  const canonical = normalizeIpAddress(groups.join(':'));
  if (canonical) return canonical.canonical;
  return groups.join(':');
}

function buildSocks5Reply(
  replyCode: Socks5ReplyCodeValue,
  boundIp = '0.0.0.0',
  boundPort = 0,
): Buffer {
  const parsed = normalizeIpAddress(boundIp);
  const safePort = Number.isInteger(boundPort) && boundPort >= 0 && boundPort <= 65535 ? boundPort : 0;

  if (parsed && parsed.family === 6) {
    const out = Buffer.alloc(22);
    out[0] = SOCKS5_VERSION;
    out[1] = replyCode;
    out[2] = 0x00;
    out[3] = Socks5Atyp.IPv6;
    let v = parsed.value;
    for (let i = 15; i >= 0; i -= 1) {
      out[4 + i] = Number(v & 0xffn);
      v >>= 8n;
    }
    out.writeUInt16BE(safePort, 20);
    return out;
  }

  const out = Buffer.alloc(10);
  out[0] = SOCKS5_VERSION;
  out[1] = replyCode;
  out[2] = 0x00;
  out[3] = Socks5Atyp.IPv4;
  if (parsed && parsed.family === 4) {
    out[4] = Number((parsed.value >> 24n) & 0xffn);
    out[5] = Number((parsed.value >> 16n) & 0xffn);
    out[6] = Number((parsed.value >> 8n) & 0xffn);
    out[7] = Number(parsed.value & 0xffn);
  }
  out.writeUInt16BE(safePort, 8);
  return out;
}

function mapErrnoToSocks5Reply(err: unknown): Socks5ReplyCodeValue {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  switch (code) {
    case 'ECONNREFUSED':
      return Socks5ReplyCode.ConnectionRefused;
    case 'ENETUNREACH':
      return Socks5ReplyCode.NetworkUnreachable;
    case 'EHOSTUNREACH':
    case 'ENOTFOUND':
    case 'EAI_AGAIN':
      return Socks5ReplyCode.HostUnreachable;
    case 'ETIMEDOUT':
      return Socks5ReplyCode.TTLExpired;
    default:
      return Socks5ReplyCode.GeneralFailure;
  }
}

function mapJailCodeToSocks5Reply(code: string): Socks5ReplyCodeValue {
  if (code === 'jail/dns-failed') {
    return Socks5ReplyCode.HostUnreachable;
  }
  return Socks5ReplyCode.ConnectionNotAllowed;
}

async function sendSocks5ReplyAndClose(
  channel: TunnelChannel,
  resp: Socks5HandshakeResponse,
): Promise<void> {
  try {
    await channel.write(encodeControlFrame(resp));
    await channel.closeWrite();
    // Wait briefly for peer to read the rejection frame and close its write side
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

/**
 * Server-side DeviceNet channel handler for `/fusion/socks5/1.0.0`.
 */
export async function handleSocks5Channel(
  channel: TunnelChannel,
  context: TunnelChannelContext,
  options: Socks5ServerOptions,
): Promise<void> {
  const reader = new BufferedChannelReader(channel);
  const handshakeTimeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
  const connectTimeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;

  let req: Socks5HandshakeRequest;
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
      !Number.isInteger(raw.targetPort) ||
      (raw.atyp !== Socks5Atyp.IPv4 &&
        raw.atyp !== Socks5Atyp.Domain &&
        raw.atyp !== Socks5Atyp.IPv6)
    ) {
      await sendSocks5ReplyAndClose(channel, {
        ok: false,
        replyCode: Socks5ReplyCode.GeneralFailure,
        code: 'tunnel/invalid-handshake',
        message: 'Malformed socks5 v1 handshake request',
      });
      return;
    }
    req = {
      v: 1,
      ticket: raw.ticket,
      atyp: raw.atyp as Socks5AtypValue,
      targetHost: raw.targetHost,
      targetPort: raw.targetPort,
    };
  } catch (err) {
    const code = err instanceof ControlFrameError ? err.code : 'tunnel/invalid-handshake';
    const message = err instanceof Error ? err.message : String(err);
    await sendSocks5ReplyAndClose(channel, {
      ok: false,
      replyCode: Socks5ReplyCode.GeneralFailure,
      code,
      message,
    });
    return;
  }

  // 1. Offline ticket admission (`tunnel:socks5`)
  const admit = options.guard.admit({
    ticket: req.ticket,
    requiredAction: 'tunnel:socks5',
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
    await sendSocks5ReplyAndClose(channel, {
      ok: false,
      replyCode: Socks5ReplyCode.ConnectionNotAllowed,
      code: admit.code,
      message: admit.reason,
    });
    return;
  }

  // 2. Resolve remotely (if Domain) and validate ALL resolved IPs via TargetAddressJail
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
    await sendSocks5ReplyAndClose(channel, {
      ok: false,
      replyCode: mapJailCodeToSocks5Reply(verdict.code),
      code: verdict.code,
      message: verdict.reason,
    });
    return;
  }

  // 3. Register live channel before dialing so revocation & max_connections are enforced atomically
  const abortCtrl = new AbortController();
  const onCtxAbort = () => abortCtrl.abort('peer_context_aborted');
  if (context.signal.aborted) {
    await sendSocks5ReplyAndClose(channel, {
      ok: false,
      replyCode: Socks5ReplyCode.GeneralFailure,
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
    action: 'tunnel:socks5',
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
    await sendSocks5ReplyAndClose(channel, {
      ok: false,
      replyCode: Socks5ReplyCode.ConnectionNotAllowed,
      code: reg.code,
      message: reg.reason,
    });
    return;
  }

  let targetSocket: net.Socket | undefined;
  try {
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

    const boundIp = targetSocket.localAddress ?? verdict.resolvedIp;
    const boundPort = targetSocket.localPort ?? 0;

    await channel.write(
      encodeControlFrame({
        ok: true,
        replyCode: Socks5ReplyCode.Succeeded,
        boundIp,
        boundPort,
      } satisfies Socks5HandshakeResponse),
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
      await sendSocks5ReplyAndClose(channel, {
        ok: false,
        replyCode: mapErrnoToSocks5Reply(error),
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

function constantTimeStringEqual(a: string, b: string): boolean {
  const hashA = createHash('sha256').update(a, 'utf8').digest();
  const hashB = createHash('sha256').update(b, 'utf8').digest();
  return timingSafeEqual(hashA, hashB);
}

async function verifyLocalSocks5Auth(
  auth: Socks5LocalAuth,
  username: string,
  password: string,
): Promise<boolean> {
  if (typeof auth === 'function') {
    return Boolean(await auth(username, password));
  }
  const userOk = constantTimeStringEqual(username, auth.username);
  const passOk = constantTimeStringEqual(password, auth.password);
  return userOk && passOk;
}

/**
 * Starts a local RFC 1928 SOCKS5 `CONNECT` proxy server that tunnels each request
 * to remote peer `peerId` over `/fusion/socks5/1.0.0` (`group: 'tunnel'`).
 */
export async function createSocks5ProxyListener(
  network: TunnelDeviceNetwork,
  options: Socks5ProxyListenerOptions,
): Promise<Socks5ProxyListener> {
  const listenHost = options.listenHost ?? '127.0.0.1';
  const listenPort = options.listenPort ?? 0;
  const group = options.group ?? DEFAULT_TUNNEL_GROUP;
  const connectTimeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;

  const activeSockets = new Set<net.Socket>();
  const activeChannels = new Set<TunnelChannel>();
  const listenerAbort = new AbortController();

  const server = net.createServer({ allowHalfOpen: true }, (localSocket) => {
    localSocket.setNoDelay(true);
    localSocket.on('error', () => {});
    activeSockets.add(localSocket);
    localSocket.once('close', () => {
      activeSockets.delete(localSocket);
    });

    void (async () => {
      const sockReader = new BufferedSocketReader(localSocket);
      let channel: TunnelChannel | undefined;
      let detached = false;
      const detachReader = (): Buffer | null => {
        if (detached) return null;
        detached = true;
        return sockReader.detach();
      };

      try {
        // 1. RFC 1928 Greeting: [VER, NMETHODS, ...METHODS]
        const greeting = await sockReader.readExact(2, connectTimeoutMs);
        if (greeting[0] !== SOCKS5_VERSION) {
          detachReader();
          localSocket.destroy();
          return;
        }
        const nMethods = greeting[1]!;
        const methods = await sockReader.readExact(nMethods, connectTimeoutMs);

        if (options.auth) {
          if (!methods.includes(SOCKS5_AUTH_USERPASS)) {
            localSocket.end(Buffer.from([SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE]));
            detachReader();
            return;
          }
          localSocket.write(Buffer.from([SOCKS5_VERSION, SOCKS5_AUTH_USERPASS]));

          // RFC 1929 Username/Password subnegotiation: [0x01, ULEN, UNAME, PLEN, PASSWD]
          const authHdr = await sockReader.readExact(2, connectTimeoutMs);
          if (authHdr[0] !== 0x01) {
            localSocket.end(Buffer.from([0x01, 0x01]));
            detachReader();
            return;
          }
          const uLen = authHdr[1]!;
          const unameBuf = await sockReader.readExact(uLen, connectTimeoutMs);
          const pLenBuf = await sockReader.readExact(1, connectTimeoutMs);
          const pLen = pLenBuf[0]!;
          const passBuf = await sockReader.readExact(pLen, connectTimeoutMs);

          const authed = await verifyLocalSocks5Auth(
            options.auth,
            unameBuf.toString('utf8'),
            passBuf.toString('utf8'),
          );
          if (!authed) {
            localSocket.end(Buffer.from([0x01, 0x01]));
            detachReader();
            return;
          }
          localSocket.write(Buffer.from([0x01, 0x00]));
        } else {
          if (!methods.includes(SOCKS5_AUTH_NONE)) {
            localSocket.end(Buffer.from([SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE]));
            detachReader();
            return;
          }
          localSocket.write(Buffer.from([SOCKS5_VERSION, SOCKS5_AUTH_NONE]));
        }

        // 2. RFC 1928 Request: [VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT]
        const reqHdr = await sockReader.readExact(4, connectTimeoutMs);
        if (reqHdr[0] !== SOCKS5_VERSION) {
          detachReader();
          localSocket.destroy();
          return;
        }
        const cmd = reqHdr[1]!;
        const atyp = reqHdr[3]!;

        if (cmd !== SOCKS5_CMD_CONNECT) {
          localSocket.end(buildSocks5Reply(Socks5ReplyCode.CommandNotSupported));
          detachReader();
          return;
        }

        let targetHost: string;
        if (atyp === Socks5Atyp.IPv4) {
          const addrBytes = await sockReader.readExact(4, connectTimeoutMs);
          targetHost = formatIpv4Bytes(addrBytes);
        } else if (atyp === Socks5Atyp.Domain) {
          const lenByte = await sockReader.readExact(1, connectTimeoutMs);
          const domainLen = lenByte[0]!;
          if (domainLen === 0) {
            localSocket.end(buildSocks5Reply(Socks5ReplyCode.GeneralFailure));
            detachReader();
            return;
          }
          const domainBytes = await sockReader.readExact(domainLen, connectTimeoutMs);
          targetHost = domainBytes.toString('utf8');
        } else if (atyp === Socks5Atyp.IPv6) {
          const addrBytes = await sockReader.readExact(16, connectTimeoutMs);
          targetHost = formatIpv6Bytes(addrBytes);
        } else {
          localSocket.end(buildSocks5Reply(Socks5ReplyCode.AddressTypeNotSupported));
          detachReader();
          return;
        }

        const portBytes = await sockReader.readExact(2, connectTimeoutMs);
        const targetPort = portBytes.readUInt16BE(0);
        const initialSocketBytes = detachReader();

        if (listenerAbort.signal.aborted || localSocket.destroyed) {
          localSocket.destroy();
          return;
        }

        // 3. Open remote /fusion/socks5/1.0.0 channel and send handshake
        const ticket = await options.getTicket();
        channel = await network.openChannel(options.peerId, PROTOCOL_SOCKS5, {
          group,
          timeoutMs: connectTimeoutMs,
          signal: listenerAbort.signal,
        });
        activeChannels.add(channel);

        const reqFrame: Socks5HandshakeRequest = {
          v: 1,
          ticket,
          atyp: atyp as Socks5AtypValue,
          targetHost,
          targetPort,
        };
        await channel.write(encodeControlFrame(reqFrame));

        const chanReader = new BufferedChannelReader(channel);
        const resp = await chanReader.readJsonFrame<Socks5HandshakeResponse>({
          maxBytes: MAX_CONTROL_FRAME_BYTES,
          timeoutMs: connectTimeoutMs,
        });

        if (!resp.ok) {
          localSocket.end(buildSocks5Reply(resp.replyCode));
          try {
            await channel.closeWrite();
            await channel.close();
          } catch {
            // ignore
          }
          return;
        }

        // 4. Write RFC 1928 success reply and start full-duplex tunnel pipe
        localSocket.write(buildSocks5Reply(Socks5ReplyCode.Succeeded, resp.boundIp, resp.boundPort));

        await pipeSocketAndChannel(localSocket, channel, {
          channelReader: chanReader,
          initialSocketBytes,
          idleTimeoutMs: options.idleTimeoutMs,
          signal: listenerAbort.signal,
        });
      } catch (err) {
        detachReader();
        const error = err instanceof Error ? err : new Error(String(err));
        options.onError?.(error);
        if (!localSocket.destroyed) {
          try {
            localSocket.end(buildSocks5Reply(Socks5ReplyCode.GeneralFailure));
          } catch {
            localSocket.destroy();
          }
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
    throw new Error('SOCKS5 proxy listener failed to bind to an IP/port address');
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
