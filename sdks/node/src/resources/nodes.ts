import type { RequestExecutor } from '../client.js';
import type {
  ExchangePairingRequest,
  ListNodesFilter,
  MeshDevice,
  MeshEndpointsRequest,
  MeshReadyRequest,
  MeshRegisterRequest,
  MeshRegisterResponse,
  MeshTokenResponse,
  Node,
  OkResponse,
  PairExchangeResponse,
  PairingCode,
  RequestOptions,
  StartPairingRequest,
  UpdateNodeRequest,
} from '../types.js';

export class NodesResource {
  constructor(private readonly client: RequestExecutor) {}

  /** GET /v1/nodes */
  async list(filter?: ListNodesFilter, options?: RequestOptions): Promise<Node[]> {
    const ids = Array.isArray(filter?.ids) ? filter.ids.join(',') : filter?.ids;
    const res = await this.client.request<{ nodes?: Node[] }>('/v1/nodes', {
      query: {
        status: filter?.status,
        ids,
        owner_id: filter?.ownerId,
        device_net_id: filter?.deviceNetId,
        terminal_id: filter?.terminalId,
      },
      options,
    });
    return res.nodes ?? [];
  }

  /** GET /v1/nodes/:id */
  get(id: string, options?: RequestOptions): Promise<Node> {
    return this.client.request<Node>(`/v1/nodes/${encodeURIComponent(id)}`, { options });
  }

  /** PATCH /v1/nodes/:id */
  update(id: string, input: UpdateNodeRequest, options?: RequestOptions): Promise<Node> {
    return this.client.request<Node>(`/v1/nodes/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: input,
      options,
    });
  }

  /** PUT /v1/nodes/:id/access — toggle persisted allow_remote_access flag. */
  setRemoteAccess(
    id: string,
    allowRemoteAccess: boolean,
    options?: RequestOptions,
  ): Promise<Node> {
    return this.client.request<Node>(`/v1/nodes/${encodeURIComponent(id)}/access`, {
      method: 'PUT',
      body: { allow_remote_access: allowRemoteAccess },
      options,
    });
  }

  /** POST /v1/nodes/:id/archive */
  archive(id: string, options?: RequestOptions): Promise<Node> {
    return this.client.request<Node>(`/v1/nodes/${encodeURIComponent(id)}/archive`, {
      method: 'POST',
      options,
    });
  }

  /** POST /v1/pair/start (supports admin-delegated userId / externalId) */
  startPairing(input?: StartPairingRequest, options?: RequestOptions): Promise<PairingCode> {
    return this.client.request<PairingCode>('/v1/pair/start', {
      method: 'POST',
      body: input ?? {},
      options,
    });
  }

  /** POST /v1/pair/exchange */
  exchangePairing(
    input: ExchangePairingRequest,
    options?: RequestOptions,
  ): Promise<PairExchangeResponse> {
    return this.client.request<PairExchangeResponse>('/v1/pair/exchange', {
      method: 'POST',
      body: input,
      auth: false,
      options,
    });
  }

  /** POST /v1/pair/complete */
  completePairing(
    input: ExchangePairingRequest,
    options?: RequestOptions,
  ): Promise<PairExchangeResponse> {
    return this.client.request<PairExchangeResponse>('/v1/pair/complete', {
      method: 'POST',
      body: input,
      auth: false,
      options,
    });
  }

  /** POST /v1/mesh/devicenet/challenge */
  meshChallenge(options?: RequestOptions): Promise<{ nonce: string; expires_at: string }> {
    return this.client.request<{ nonce: string; expires_at: string }>(
      '/v1/mesh/devicenet/challenge',
      {
        method: 'POST',
        body: {},
        options,
      },
    );
  }

  /** POST /v1/mesh/devicenet/register (supports derp_public_key and allow_remote_access) */
  meshRegister(
    input: MeshRegisterRequest,
    options?: RequestOptions,
  ): Promise<MeshRegisterResponse> {
    return this.client.request<MeshRegisterResponse>('/v1/mesh/devicenet/register', {
      method: 'POST',
      body: input,
      options,
    });
  }

  /** POST /v1/mesh/devicenet/ready (heartbeat, supports optional derp_public_key) */
  meshReady(input: MeshReadyRequest, options?: RequestOptions): Promise<OkResponse> {
    return this.client.request<OkResponse>('/v1/mesh/devicenet/ready', {
      method: 'POST',
      body: input,
      options,
    });
  }

  /** POST /v1/mesh/devicenet/endpoints (supports optional derp_public_key) */
  meshUpdateEndpoints(input: MeshEndpointsRequest, options?: RequestOptions): Promise<OkResponse> {
    return this.client.request<OkResponse>('/v1/mesh/devicenet/endpoints', {
      method: 'POST',
      body: input,
      options,
    });
  }

  /** POST /v1/mesh/devicenet/token — mint or refresh a signaling channel WebSocket token. */
  meshToken(terminalId?: string, options?: RequestOptions): Promise<MeshTokenResponse> {
    const body = terminalId ? { terminal_id: terminalId } : {};
    return this.client.request<MeshTokenResponse>('/v1/mesh/devicenet/token', {
      method: 'POST',
      body,
      options,
    });
  }

  /** GET /v1/mesh/devicenet/devices (own + trusted peer devices with metadata) */
  async listMeshDevices(options?: RequestOptions): Promise<MeshDevice[]> {
    const res = await this.client.request<{ devices?: MeshDevice[] }>('/v1/mesh/devicenet/devices', {
      options,
    });
    return res.devices ?? [];
  }
}
