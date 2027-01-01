import type { RequestExecutor } from '../client.js';
import type {
  CreateInstanceRequest,
  HostNode,
  Instance,
  ListInstancesFilter,
  OkResponse,
  RegisterHostRequest,
  RequestOptions,
} from '../types.js';

/**
 * Optional Compute Module resource client (`/v1/instances` and `/v1/hosts`).
 * Available when harness-control runs with `HARNESS_MODULE_COMPUTE=true`.
 */
export class InstancesResource {
  constructor(private readonly client: RequestExecutor) {}

  /** GET /v1/instances (compute module) */
  async list(filter?: ListInstancesFilter, options?: RequestOptions): Promise<Instance[]> {
    const res = await this.client.request<{ instances?: Instance[] }>('/v1/instances', {
      query: {
        owner_id: filter?.ownerId,
        phase: filter?.phase,
        provider: filter?.provider,
      },
      options,
    });
    return res.instances ?? [];
  }

  /** POST /v1/instances (compute module) */
  create(input: CreateInstanceRequest = {}, options?: RequestOptions): Promise<Instance> {
    return this.client.request<Instance>('/v1/instances', {
      method: 'POST',
      body: input,
      options,
    });
  }

  /** GET /v1/instances/:id (compute module) */
  get(id: string, options?: RequestOptions): Promise<Instance> {
    return this.client.request<Instance>(`/v1/instances/${encodeURIComponent(id)}`, {
      options,
    });
  }

  /** POST /v1/instances/:id/start (compute module) */
  start(id: string, options?: RequestOptions): Promise<Instance> {
    return this.client.request<Instance>(`/v1/instances/${encodeURIComponent(id)}/start`, {
      method: 'POST',
      options,
    });
  }

  /** POST /v1/instances/:id/suspend (compute module) */
  suspend(id: string, options?: RequestOptions): Promise<Instance> {
    return this.client.request<Instance>(`/v1/instances/${encodeURIComponent(id)}/suspend`, {
      method: 'POST',
      options,
    });
  }

  /** POST /v1/instances/:id/stop (compute module) */
  stop(id: string, options?: RequestOptions): Promise<Instance> {
    return this.client.request<Instance>(`/v1/instances/${encodeURIComponent(id)}/stop`, {
      method: 'POST',
      options,
    });
  }

  /** DELETE /v1/instances/:id (compute module) */
  delete(id: string, options?: RequestOptions): Promise<OkResponse> {
    return this.client.request<OkResponse>(`/v1/instances/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      options,
    });
  }

  /** GET /v1/hosts (admin, compute module) */
  async listHosts(options?: RequestOptions): Promise<HostNode[]> {
    const res = await this.client.request<{ hosts?: HostNode[] }>('/v1/hosts', {
      options,
    });
    return res.hosts ?? [];
  }

  /** POST /v1/hosts/register (admin, compute module) */
  registerHost(input: RegisterHostRequest, options?: RequestOptions): Promise<HostNode> {
    return this.client.request<HostNode>('/v1/hosts/register', {
      method: 'POST',
      body: input,
      options,
    });
  }
}
