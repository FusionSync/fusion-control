import type { RequestExecutor } from '../client.js';
import type {
  CreateWebhookRequest,
  OkResponse,
  RequestOptions,
  UpdateWebhookRequest,
  WebhookDelivery,
  WebhookSubscription,
} from '../types.js';

export class WebhooksResource {
  constructor(private readonly client: RequestExecutor) {}

  /** GET /v1/webhooks — list all webhook subscriptions (admin only). */
  async list(options?: RequestOptions): Promise<WebhookSubscription[]> {
    const res = await this.client.request<{ webhooks?: WebhookSubscription[] }>('/v1/webhooks', {
      options,
    });
    return res.webhooks ?? [];
  }

  /** POST /v1/webhooks — create a webhook subscription (admin only). */
  create(input: CreateWebhookRequest, options?: RequestOptions): Promise<WebhookSubscription> {
    return this.client.request<WebhookSubscription>('/v1/webhooks', {
      method: 'POST',
      body: input,
      options,
    });
  }

  /** PATCH /v1/webhooks/:id — update a webhook subscription (admin only). */
  update(
    id: string,
    input: UpdateWebhookRequest,
    options?: RequestOptions,
  ): Promise<WebhookSubscription> {
    return this.client.request<WebhookSubscription>(`/v1/webhooks/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: input,
      options,
    });
  }

  /** DELETE /v1/webhooks/:id — delete a webhook subscription and its delivery logs (admin only). */
  delete(id: string, options?: RequestOptions): Promise<OkResponse> {
    return this.client.request<OkResponse>(`/v1/webhooks/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      options,
    });
  }

  /** POST /v1/webhooks/:id/test — send a signed webhook.test delivery synchronously (admin only). */
  test(id: string, options?: RequestOptions): Promise<WebhookDelivery> {
    return this.client.request<WebhookDelivery>(`/v1/webhooks/${encodeURIComponent(id)}/test`, {
      method: 'POST',
      options,
    });
  }

  /** GET /v1/webhooks/:id/deliveries — list recent delivery attempts (admin only). */
  async listDeliveries(
    id: string,
    filter?: { limit?: number },
    options?: RequestOptions,
  ): Promise<WebhookDelivery[]> {
    const res = await this.client.request<{ deliveries?: WebhookDelivery[] }>(
      `/v1/webhooks/${encodeURIComponent(id)}/deliveries`,
      {
        query: { limit: filter?.limit },
        options,
      },
    );
    return res.deliveries ?? [];
  }
}
