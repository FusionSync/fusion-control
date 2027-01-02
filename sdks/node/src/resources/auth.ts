import type { RequestExecutor } from '../client.js';
import type {
  AuthTokenResponse,
  ChangePasswordRequest,
  CreatePreAuthKeyRequest,
  DeviceAuthApproveRequest,
  DeviceAuthApproveResponse,
  DeviceAuthStartRequest,
  DeviceAuthStartResponse,
  ExternalExchangeRequest,
  LoginRequest,
  LogoutRequest,
  OkResponse,
  PreAuthExchangeRequest,
  PreAuthKey,
  RefreshTokenRequest,
  RequestOptions,
  SetupRequest,
  SetupStatus,
  User,
} from '../types.js';

export class AuthResource {
  constructor(private readonly client: RequestExecutor) {}

  /** GET /v1/auth/setup-status */
  setupStatus(options?: RequestOptions): Promise<SetupStatus> {
    return this.client.request<SetupStatus>('/v1/auth/setup-status', {
      auth: false,
      options,
    });
  }

  /** POST /v1/auth/setup */
  setup(input: SetupRequest, options?: RequestOptions): Promise<AuthTokenResponse> {
    return this.client.request<AuthTokenResponse>('/v1/auth/setup', {
      method: 'POST',
      body: input,
      auth: false,
      options,
    });
  }

  /** POST /v1/auth/login */
  login(input: LoginRequest, options?: RequestOptions): Promise<AuthTokenResponse> {
    return this.client.request<AuthTokenResponse>('/v1/auth/login', {
      method: 'POST',
      body: input,
      auth: false,
      options,
    });
  }

  /** POST /v1/auth/refresh — rotate refresh token and obtain fresh access/refresh tokens. */
  refresh(input: RefreshTokenRequest | string, options?: RequestOptions): Promise<AuthTokenResponse> {
    const body = typeof input === 'string' ? { refresh_token: input } : input;
    return this.client.request<AuthTokenResponse>('/v1/auth/refresh', {
      method: 'POST',
      body,
      auth: false,
      options,
    });
  }

  /** POST /v1/auth/logout — revoke refresh token family (or all caller sessions). */
  logout(input?: LogoutRequest, options?: RequestOptions): Promise<OkResponse> {
    return this.client.request<OkResponse>('/v1/auth/logout', {
      method: 'POST',
      body: input ?? {},
      options,
    });
  }

  /** POST /v1/auth/device/start — begin RFC 8628 browser one-click device authorization. */
  startDeviceAuth(
    input?: DeviceAuthStartRequest,
    options?: RequestOptions,
  ): Promise<DeviceAuthStartResponse> {
    return this.client.request<DeviceAuthStartResponse>('/v1/auth/device/start', {
      method: 'POST',
      body: input ?? {},
      auth: false,
      options,
    });
  }

  /** POST /v1/auth/device/poll — poll RFC 8628 device authorization status. */
  pollDeviceAuth(deviceCode: string, options?: RequestOptions): Promise<AuthTokenResponse> {
    return this.client.request<AuthTokenResponse>('/v1/auth/device/poll', {
      method: 'POST',
      body: { device_code: deviceCode },
      auth: false,
      options,
    });
  }

  /** POST /v1/auth/device/approve — approve or deny a pending user_code as authenticated user. */
  approveDeviceAuth(
    input: DeviceAuthApproveRequest,
    options?: RequestOptions,
  ): Promise<DeviceAuthApproveResponse> {
    return this.client.request<DeviceAuthApproveResponse>('/v1/auth/device/approve', {
      method: 'POST',
      body: input,
      options,
    });
  }

  /** POST /v1/auth/keys — create a persistent hashed device pre-auth key (secret returned once). */
  createPreAuthKey(input?: CreatePreAuthKeyRequest, options?: RequestOptions): Promise<PreAuthKey> {
    const body = input
      ? {
          ...input,
          expires_at:
            input.expires_at instanceof Date ? input.expires_at.toISOString() : input.expires_at,
        }
      : {};
    return this.client.request<PreAuthKey>('/v1/auth/keys', {
      method: 'POST',
      body,
      options,
    });
  }

  /** GET /v1/auth/keys — list device pre-auth keys. */
  async listPreAuthKeys(
    filter?: { userId?: string },
    options?: RequestOptions,
  ): Promise<PreAuthKey[]> {
    const res = await this.client.request<{ keys?: PreAuthKey[] }>('/v1/auth/keys', {
      query: { user_id: filter?.userId },
      options,
    });
    return res.keys ?? [];
  }

  /** DELETE /v1/auth/keys/:id — revoke a device pre-auth key. */
  revokePreAuthKey(id: string, options?: RequestOptions): Promise<OkResponse> {
    return this.client.request<OkResponse>(`/v1/auth/keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      options,
    });
  }

  /** POST /v1/auth/preauth — exchange a pre-auth key for an access/refresh token pair. */
  exchangePreAuthKey(
    input: PreAuthExchangeRequest,
    options?: RequestOptions,
  ): Promise<AuthTokenResponse> {
    return this.client.request<AuthTokenResponse>('/v1/auth/preauth', {
      method: 'POST',
      body: input,
      auth: false,
      options,
    });
  }

  /** POST /v1/auth/exchange — exchange a third-party JWT/opaque token for a fusion-control session. */
  exchangeExternalToken(
    input: ExternalExchangeRequest | string,
    options?: RequestOptions,
  ): Promise<AuthTokenResponse> {
    const body = typeof input === 'string' ? { external_token: input } : input;
    return this.client.request<AuthTokenResponse>('/v1/auth/exchange', {
      method: 'POST',
      body,
      auth: false,
      options,
    });
  }

  /** GET /v1/auth/me */
  me(options?: RequestOptions): Promise<User> {
    return this.client.request<User>('/v1/auth/me', { options });
  }

  /** PUT /v1/auth/password */
  changePassword(input: ChangePasswordRequest, options?: RequestOptions): Promise<OkResponse> {
    return this.client.request<OkResponse>('/v1/auth/password', {
      method: 'PUT',
      body: input,
      options,
    });
  }
}
