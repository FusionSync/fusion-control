/**
 * Structural DeviceNet contracts and wire-protocol definitions for `@fusionsync/tunnel`.
 *
 * Compatible with `@fusionsync/devicenet` `DNChannel` / `DNDeviceNetwork` without
 * coupling to any transport implementation or application layer.
 */

export const PROTOCOL_TCP_FORWARD = '/fusion/tcp-forward/1.0.0' as const;
export const PROTOCOL_SOCKS5 = '/fusion/socks5/1.0.0' as const;

/** Dedicated DeviceNet connection group so tunnel traffic never competes with control channels. */
export const DEFAULT_TUNNEL_GROUP = 'tunnel' as const;

/** Maximum wire size (in bytes) of a single length-prefixed JSON handshake control frame. */
export const MAX_CONTROL_FRAME_BYTES = 16 * 1024;

export const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;
export const DEFAULT_CONNECT_TIMEOUT_MS = 10_000;

/** Structural match for `@fusionsync/devicenet` `DNChannelOptions`. */
export interface TunnelChannelOptions {
  readonly group?: string;
  readonly transport?: string;
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
}

/** Structural match for `@fusionsync/devicenet` `DNChannel`. */
export interface TunnelChannel {
  readonly id: string;
  readonly deviceId: string;
  readonly protocol: string;
  readonly group: string;
  readonly connectionId?: string;
  readonly state: string;
  readonly closed?: Promise<unknown>;
  read(): Promise<Uint8Array | null>;
  write(data: Uint8Array): Promise<void>;
  closeWrite(): Promise<void>;
  close(): Promise<void>;
  abort(error?: Error): void;
}

export interface TunnelPeerIdentity {
  readonly id: string;
  readonly publicKey?: Uint8Array;
}

/** Structural match for `@fusionsync/devicenet` `DNChannelContext`. */
export interface TunnelChannelContext {
  readonly peer: TunnelPeerIdentity;
  readonly signal: AbortSignal;
}

export type TunnelChannelHandler = (
  channel: TunnelChannel,
  context: TunnelChannelContext,
) => void | Promise<void>;

export type DisposeFn = () => void | Promise<void>;

/** Structural match for `@fusionsync/devicenet` `DNDeviceNetwork` / `DNRuntime`. */
export interface TunnelDeviceNetwork {
  openChannel(
    deviceId: string,
    protocol: string,
    options?: TunnelChannelOptions,
  ): Promise<TunnelChannel>;
  handle(protocol: string, handler: TunnelChannelHandler): DisposeFn;
}

export type TicketProvider = () => string | Promise<string>;

// ---------------------------------------------------------------------------
// Wire Protocol Handshake Frames
// ---------------------------------------------------------------------------

export interface TcpForwardHandshakeRequest {
  readonly v: 1;
  readonly ticket: string;
  readonly targetHost: string;
  readonly targetPort: number;
}

export type TcpForwardHandshakeResponse =
  | {
      readonly ok: true;
      readonly resolvedIp?: string;
      readonly resolvedPort?: number;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
    };

/** RFC 1928 SOCKS5 Address Types. */
export const Socks5Atyp = {
  IPv4: 0x01,
  Domain: 0x03,
  IPv6: 0x04,
} as const;

export type Socks5AtypValue = (typeof Socks5Atyp)[keyof typeof Socks5Atyp];

/** RFC 1928 SOCKS5 Reply Codes. */
export const Socks5ReplyCode = {
  Succeeded: 0x00,
  GeneralFailure: 0x01,
  ConnectionNotAllowed: 0x02,
  NetworkUnreachable: 0x03,
  HostUnreachable: 0x04,
  ConnectionRefused: 0x05,
  TTLExpired: 0x06,
  CommandNotSupported: 0x07,
  AddressTypeNotSupported: 0x08,
} as const;

export type Socks5ReplyCodeValue = (typeof Socks5ReplyCode)[keyof typeof Socks5ReplyCode];

export interface Socks5HandshakeRequest {
  readonly v: 1;
  readonly ticket: string;
  readonly atyp: Socks5AtypValue;
  readonly targetHost: string;
  readonly targetPort: number;
}

export type Socks5HandshakeResponse =
  | {
      readonly ok: true;
      readonly replyCode: typeof Socks5ReplyCode.Succeeded;
      readonly boundIp: string;
      readonly boundPort: number;
    }
  | {
      readonly ok: false;
      readonly replyCode: Socks5ReplyCodeValue;
      readonly code: string;
      readonly message: string;
    };
