/**
 * Auto-reconnecting WebSocket signaling & revocation client for `@fusionsync/control-sdk`.
 *
 * Connects to `/v1/signal/ws`, automatically fetches & refreshes short-lived signaling
 * channel tokens via `client.nodes.meshToken(terminalId)`, and emits strongly typed
 * `'policy.revoked'`, `'node.access_changed'`, and `'signal'` events.
 *
 * Zero runtime dependencies: uses native Node.js 22+ / browser `globalThis.WebSocket`
 * (or an optional caller-supplied `webSocketConstructor`).
 */

import type { MeshControlPlane, MeshTokenResponse } from './types.js';

export interface SignalEnvelope<TPayload = unknown> {
  readonly from: string;
  readonly to: string;
  readonly targetBootId?: string;
  readonly kind: string;
  readonly payload: TPayload;
  readonly createdAt: string;
}

export interface PolicyRevokedEvent {
  readonly event?: 'policy.revoked';
  readonly reason?: string;
  readonly policy_id?: string;
  readonly domain?: string;
  readonly subject_type?: string;
  readonly subject_id?: string;
  readonly resource_type?: string;
  readonly resource_id?: string;
  readonly action?: string;
  readonly node_id?: string;
  readonly device_net_id?: string;
  readonly revocation_epoch?: number;
}

export interface NodeAccessChangedEvent {
  readonly event?: 'node.access_changed';
  readonly reason?: string;
  readonly node_id?: string;
  readonly device_net_id?: string;
  readonly status?: string;
  readonly allow_remote_access?: boolean;
  readonly revocation_epoch?: number;
}

export interface SignalClientEventMap {
  open: [];
  close: [{ readonly code: number; readonly reason: string }];
  error: [Error];
  signal: [SignalEnvelope];
  'policy.revoked': [PolicyRevokedEvent, SignalEnvelope<PolicyRevokedEvent>];
  'node.access_changed': [NodeAccessChangedEvent, SignalEnvelope<NodeAccessChangedEvent>];
}

export interface WebSocketLike {
  readonly readyState: number;
  close(code?: number, reason?: string): void;
  send(data: string): void;
  addEventListener(type: string, listener: (event: unknown) => void): void;
  removeEventListener(type: string, listener: (event: unknown) => void): void;
}

export type WebSocketConstructorLike = new (
  url: string,
  protocols?: string | string[],
) => WebSocketLike;

export interface SignalClientTokenSource {
  readonly baseUrl: string;
  readonly nodes: {
    meshToken(terminalId?: string): Promise<MeshTokenResponse>;
  };
}

export interface SignalClientOptions {
  /** `FusionControlClient` used to mint/refresh signaling channel tokens via `nodes.meshToken`. */
  readonly client?: SignalClientTokenSource;
  /** Node identifier (`terminal_id`, `device_net_id`, or node UUID) passed to `nodes.meshToken`. */
  readonly terminalId?: string;
  /** Custom channel-token fetcher (alternative to passing `client`). */
  readonly getChannelToken?: () => Promise<MeshControlPlane>;
  /** Optional initial channel token (e.g., returned by `nodes.meshRegister`). */
  readonly initialControlPlane?: MeshControlPlane;
  /** Optional WebSocket URL override (e.g. `ws://127.0.0.1:8080/v1/signal/ws`). */
  readonly websocketUrl?: string;
  /** Automatically reconnect on unexpected disconnect (default: `true`). */
  readonly reconnect?: boolean;
  /** Initial reconnect backoff delay in ms (default: `500`). */
  readonly initialReconnectDelayMs?: number;
  /** Maximum reconnect backoff delay in ms (default: `30000`). */
  readonly maxReconnectDelayMs?: number;
  /** Proactive reconnect window before channel JWT expiration in ms (default: `60000`). */
  readonly refreshBeforeExpiryMs?: number;
  /** Keepalive heartbeat interval in ms (default: `25000`; set `0` to disable). */
  readonly heartbeatIntervalMs?: number;
  /**
   * Authentication transport for `/v1/signal/ws` (default: `'subprotocol'` which sends
   * `Sec-WebSocket-Protocol: token.<jwt>` to keep tokens out of URLs and proxy logs;
   * set `'query'` only for legacy proxies that strip WebSocket subprotocols).
   */
  readonly tokenTransport?: 'subprotocol' | 'query';
  /** Optional WebSocket implementation override (defaults to `globalThis.WebSocket`). */
  readonly webSocketConstructor?: WebSocketConstructorLike;
}

const WS_OPEN = 1;
const WS_CLOSE_POLICY_VIOLATION = 1008;

function toWebSocketBase(httpUrl: string): string {
  const trimmed = httpUrl.trim().replace(/\/+$/, '');
  if (trimmed.startsWith('https://')) {
    return `wss://${trimmed.slice('https://'.length)}`;
  }
  if (trimmed.startsWith('http://')) {
    return `ws://${trimmed.slice('http://'.length)}`;
  }
  return trimmed;
}

function buildSignalWebSocketUrl(
  rawUrl: string,
  token: string,
  fallbackBaseUrl?: string,
  includeQueryToken = false,
): string {
  let wsUrl = rawUrl.trim();
  if (!wsUrl) {
    wsUrl = '/v1/signal/ws';
  }
  if (wsUrl.startsWith('/')) {
    if (!fallbackBaseUrl) {
      throw new Error(`Relative websocket_url "${wsUrl}" requires baseUrl or websocketUrl option`);
    }
    wsUrl = `${toWebSocketBase(fallbackBaseUrl)}${wsUrl}`;
  } else if (wsUrl.startsWith('http://') || wsUrl.startsWith('https://')) {
    wsUrl = toWebSocketBase(wsUrl);
  }
  const parsed = new URL(wsUrl);
  if (includeQueryToken) {
    parsed.searchParams.set('token', token);
  }
  return parsed.toString();
}

function extractMessageText(event: unknown): string | null {
  const data = (event as { data?: unknown } | undefined)?.data;
  if (typeof data === 'string') {
    return data;
  }
  if (data instanceof ArrayBuffer) {
    return new TextDecoder().decode(new Uint8Array(data));
  }
  if (ArrayBuffer.isView(data)) {
    return new TextDecoder().decode(data);
  }
  return null;
}

export class SignalClient {
  private readonly options: SignalClientOptions;
  private readonly reconnectEnabled: boolean;
  private readonly initialReconnectDelayMs: number;
  private readonly maxReconnectDelayMs: number;
  private readonly refreshBeforeExpiryMs: number;
  private readonly heartbeatIntervalMs: number;
  private readonly tokenTransport: 'subprotocol' | 'query';

  private readonly listeners = new Map<
    keyof SignalClientEventMap,
    Set<(...args: unknown[]) => void>
  >();

  private ws: WebSocketLike | null = null;
  private initialCP: MeshControlPlane | undefined;
  private closed = false;
  private started = false;
  private reconnectAttempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  private refreshTimer: ReturnType<typeof setTimeout> | undefined;
  private heartbeatTimer: ReturnType<typeof setInterval> | undefined;
  private pendingConnect: Promise<void> | null = null;

  constructor(options: SignalClientOptions) {
    if (!options.client && !options.getChannelToken) {
      throw new Error('SignalClient requires either `client` or `getChannelToken`');
    }
    this.options = options;
    this.initialCP = options.initialControlPlane;
    this.reconnectEnabled = options.reconnect ?? true;
    this.initialReconnectDelayMs = options.initialReconnectDelayMs ?? 500;
    this.maxReconnectDelayMs = options.maxReconnectDelayMs ?? 30_000;
    this.refreshBeforeExpiryMs = options.refreshBeforeExpiryMs ?? 60_000;
    this.heartbeatIntervalMs = options.heartbeatIntervalMs ?? 25_000;
    this.tokenTransport = options.tokenTransport ?? 'subprotocol';
  }

  get connected(): boolean {
    return this.ws !== null && this.ws.readyState === WS_OPEN;
  }

  on<K extends keyof SignalClientEventMap>(
    event: K,
    listener: (...args: SignalClientEventMap[K]) => void,
  ): () => void {
    let set = this.listeners.get(event);
    if (!set) {
      set = new Set();
      this.listeners.set(event, set);
    }
    const fn = listener as (...args: unknown[]) => void;
    set.add(fn);
    return () => {
      this.off(event, listener);
    };
  }

  once<K extends keyof SignalClientEventMap>(
    event: K,
    listener: (...args: SignalClientEventMap[K]) => void,
  ): () => void {
    const wrapped = (...args: SignalClientEventMap[K]) => {
      this.off(event, wrapped);
      listener(...args);
    };
    return this.on(event, wrapped);
  }

  off<K extends keyof SignalClientEventMap>(
    event: K,
    listener: (...args: SignalClientEventMap[K]) => void,
  ): void {
    const set = this.listeners.get(event);
    if (!set) return;
    set.delete(listener as (...args: unknown[]) => void);
  }

  /** Connects to `/v1/signal/ws` and resolves once the initial WebSocket handshake opens. */
  connect(): Promise<void> {
    if (this.connected) {
      return Promise.resolve();
    }
    if (this.pendingConnect) {
      return this.pendingConnect;
    }
    this.closed = false;
    this.started = true;
    this.clearTimers();

    const promise = this.openOnce(true).finally(() => {
      if (this.pendingConnect === promise) {
        this.pendingConnect = null;
      }
    });
    this.pendingConnect = promise;
    return promise;
  }

  /** Permanently closes the signaling connection and cancels all reconnect/refresh timers. */
  close(): void {
    this.closed = true;
    this.started = false;
    this.clearTimers();
    const active = this.ws;
    this.ws = null;
    if (active) {
      try {
        active.close(1000, 'client_closed');
      } catch {
        // ignore close errors
      }
    }
  }

  private emit<K extends keyof SignalClientEventMap>(
    event: K,
    ...args: SignalClientEventMap[K]
  ): void {
    const set = this.listeners.get(event);
    if (!set || set.size === 0) return;
    for (const fn of [...set]) {
      try {
        fn(...args);
      } catch {
        // Isolate user listener exceptions
      }
    }
  }

  private clearTimers(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = undefined;
    }
    if (this.refreshTimer) {
      clearTimeout(this.refreshTimer);
      this.refreshTimer = undefined;
    }
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = undefined;
    }
  }

  private async fetchControlPlane(): Promise<MeshControlPlane> {
    if (this.initialCP) {
      const cp = this.initialCP;
      this.initialCP = undefined;
      const expMs = Date.parse(cp.expires_at);
      if (!Number.isFinite(expMs) || expMs - Date.now() > 5_000) {
        return cp;
      }
    }
    if (this.options.getChannelToken) {
      return this.options.getChannelToken();
    }
    const resp = await this.options.client!.nodes.meshToken(this.options.terminalId);
    return resp.control_plane;
  }

  private resolveWebSocketCtor(): WebSocketConstructorLike {
    const ctor =
      this.options.webSocketConstructor ??
      (globalThis as unknown as { WebSocket?: WebSocketConstructorLike }).WebSocket;
    if (typeof ctor !== 'function') {
      throw new Error(
        'Global WebSocket is unavailable; use Node.js >= 22 or pass `webSocketConstructor`',
      );
    }
    return ctor;
  }

  private async openOnce(rejectOnInitialFailure: boolean): Promise<void> {
    if (this.closed) return;

    let cp: MeshControlPlane;
    try {
      cp = await this.fetchControlPlane();
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      this.emit('error', error);
      if (rejectOnInitialFailure) {
        throw error;
      }
      this.scheduleReconnect();
      return;
    }

    if (this.closed) return;

    const baseWsUrl = this.options.websocketUrl ?? cp.websocket_url;
    const useQuery = this.tokenTransport === 'query';
    const fullUrl = buildSignalWebSocketUrl(
      baseWsUrl,
      cp.token,
      this.options.client?.baseUrl,
      useQuery,
    );
    const WSCtor = this.resolveWebSocketCtor();

    await new Promise<void>((resolve, reject) => {
      let opened = false;
      let settled = false;

      const ws = useQuery ? new WSCtor(fullUrl) : new WSCtor(fullUrl, [`token.${cp.token}`]);
      this.ws = ws;

      const onOpen = () => {
        if (this.closed || this.ws !== ws) {
          try {
            ws.close(1000, 'superseded');
          } catch {
            // ignore
          }
          if (!settled) {
            settled = true;
            resolve();
          }
          return;
        }
        opened = true;
        this.reconnectAttempt = 0;
        this.scheduleTokenRefresh(cp.expires_at, ws);
        this.startHeartbeat(ws);
        this.emit('open');
        if (!settled) {
          settled = true;
          resolve();
        }
      };

      const onMessage = (event: unknown) => {
        if (this.ws !== ws) return;
        const text = extractMessageText(event);
        if (!text) return;
        let env: SignalEnvelope;
        try {
          env = JSON.parse(text) as SignalEnvelope;
        } catch {
          return;
        }
        if (!env || typeof env !== 'object' || typeof env.kind !== 'string') {
          return;
        }
        this.emit('signal', env);
        if (env.kind === 'policy.revoked') {
          const payload = (env.payload ?? {}) as PolicyRevokedEvent;
          this.emit('policy.revoked', payload, env as SignalEnvelope<PolicyRevokedEvent>);
        } else if (env.kind === 'node.access_changed') {
          const payload = (env.payload ?? {}) as NodeAccessChangedEvent;
          this.emit(
            'node.access_changed',
            payload,
            env as SignalEnvelope<NodeAccessChangedEvent>,
          );
        }
      };

      const onError = (event: unknown) => {
        const rawErr = (event as { error?: unknown; message?: string } | undefined)?.error;
        const error =
          rawErr instanceof Error
            ? rawErr
            : new Error(
                (event as { message?: string } | undefined)?.message ||
                  'SignalClient WebSocket error',
              );
        this.emit('error', error);
        if (!opened && !settled && rejectOnInitialFailure) {
          settled = true;
          reject(error);
        }
      };

      const onClose = (event: unknown) => {
        const code = typeof (event as { code?: unknown })?.code === 'number'
          ? (event as { code: number }).code
          : 1006;
        const reason = typeof (event as { reason?: unknown })?.reason === 'string'
          ? (event as { reason: string }).reason
          : '';

        if (this.ws === ws) {
          this.ws = null;
          if (this.refreshTimer) {
            clearTimeout(this.refreshTimer);
            this.refreshTimer = undefined;
          }
          if (this.heartbeatTimer) {
            clearInterval(this.heartbeatTimer);
            this.heartbeatTimer = undefined;
          }
          // Close code 1008 (Policy Violation: node archived or user disabled) is terminal:
          // do NOT auto-reconnect in a loop.
          if (code === WS_CLOSE_POLICY_VIOLATION) {
            this.closed = true;
            this.started = false;
          }
          this.emit('close', { code, reason });
          if (!this.closed && this.started && this.reconnectEnabled && code !== WS_CLOSE_POLICY_VIOLATION) {
            this.scheduleReconnect();
          }
        }

        if (!opened && !settled) {
          settled = true;
          if (rejectOnInitialFailure) {
            reject(new Error(`SignalClient WebSocket closed before open (code ${code})`));
          } else {
            resolve();
          }
        }
      };

      ws.addEventListener('open', onOpen);
      ws.addEventListener('message', onMessage);
      ws.addEventListener('error', onError);
      ws.addEventListener('close', onClose);
    });
  }

  private scheduleTokenRefresh(expiresAt: string, ws: WebSocketLike): void {
    if (this.refreshTimer) {
      clearTimeout(this.refreshTimer);
      this.refreshTimer = undefined;
    }
    const expMs = Date.parse(expiresAt);
    if (!Number.isFinite(expMs)) return;

    const refreshAtMs = expMs - this.refreshBeforeExpiryMs;
    const delayMs = Math.max(1_000, refreshAtMs - Date.now());
    this.refreshTimer = setTimeout(() => {
      if (this.closed || this.ws !== ws) return;
      // Closing the expiring socket triggers an immediate clean reconnect with a fresh token.
      this.reconnectAttempt = 0;
      try {
        ws.close(1000, 'token_refresh');
      } catch {
        // ignore
      }
    }, delayMs);
    this.refreshTimer.unref?.();
  }

  private startHeartbeat(ws: WebSocketLike): void {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = undefined;
    }
    if (this.heartbeatIntervalMs <= 0) return;

    this.heartbeatTimer = setInterval(() => {
      if (this.closed || this.ws !== ws || ws.readyState !== WS_OPEN) {
        if (this.heartbeatTimer) {
          clearInterval(this.heartbeatTimer);
          this.heartbeatTimer = undefined;
        }
        return;
      }
      try {
        ws.send(JSON.stringify({ kind: 'ping', ts: Date.now() }));
      } catch {
        // Ignore send errors; close event will handle reconnection.
      }
    }, this.heartbeatIntervalMs);
    this.heartbeatTimer.unref?.();
  }

  private scheduleReconnect(): void {
    if (this.closed || !this.started || !this.reconnectEnabled) return;
    if (this.reconnectTimer) return;

    const expDelay = Math.min(
      this.maxReconnectDelayMs,
      this.initialReconnectDelayMs * Math.pow(2, this.reconnectAttempt),
    );
    this.reconnectAttempt += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = undefined;
      void this.openOnce(false);
    }, expDelay);
    this.reconnectTimer.unref?.();
  }
}
