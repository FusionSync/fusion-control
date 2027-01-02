export {
  DEFAULT_CONNECT_TIMEOUT_MS,
  DEFAULT_HANDSHAKE_TIMEOUT_MS,
  DEFAULT_TUNNEL_GROUP,
  MAX_CONTROL_FRAME_BYTES,
  PROTOCOL_SOCKS5,
  PROTOCOL_TCP_FORWARD,
  Socks5Atyp,
  Socks5ReplyCode,
  type DisposeFn,
  type Socks5AtypValue,
  type Socks5HandshakeRequest,
  type Socks5HandshakeResponse,
  type Socks5ReplyCodeValue,
  type TcpForwardHandshakeRequest,
  type TcpForwardHandshakeResponse,
  type TicketProvider,
  type TunnelChannel,
  type TunnelChannelContext,
  type TunnelChannelHandler,
  type TunnelChannelOptions,
  type TunnelDeviceNetwork,
  type TunnelPeerIdentity,
} from './types.js';

export {
  BufferedChannelReader,
  BufferedSocketReader,
  ControlFrameError,
  encodeControlFrame,
} from './framing.js';

export {
  pipeSocketAndChannel,
  type PipeOptions,
  type PipeStats,
} from './pipe.js';

export {
  createTcpForwardListener,
  dialPinnedTcp,
  handleTcpForwardChannel,
  validateTargetWithCeilings,
  type TcpForwardListener,
  type TcpForwardListenerOptions,
  type TcpForwardServerOptions,
} from './tcp-forward.js';

export {
  createSocks5ProxyListener,
  handleSocks5Channel,
  type Socks5LocalAuth,
  type Socks5ProxyListener,
  type Socks5ProxyListenerOptions,
  type Socks5ServerOptions,
} from './socks5.js';

export {
  registerTunnelHandlers,
  type RegisterTunnelHandlersOptions,
  type TunnelServerHandle,
} from './server.js';

export {
  bindRevocationGuard,
  type BindRevocationGuardOptions,
  type NodeAccessChangedSignalPayload,
  type PolicyRevokedSignalPayload,
  type RevocationSignalClient,
} from './revocation.js';
