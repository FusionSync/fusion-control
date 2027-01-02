import { getCurrentLocale } from './i18n';
import type {
  ApiErrorBody,
  AuthTokenResponse,
  CapabilityDefinition,
  ConnectionRecordView,
  ConnectionSummaryView,
  ConsoleModuleNav,
  DeviceAuthApproveResponse,
  DomainCapabilities,
  HostView,
  InstanceDesiredState,
  InstanceProvider,
  InstanceSpec,
  InstanceView,
  NodeStatus,
  NodeView,
  PairingCodeResponse,
  PathKind,
  PlatformRole,
  PolicyEffect,
  PolicyResourceType,
  PolicyRuleView,
  PolicySource,
  PolicySubjectType,
  PreAuthKeyView,
  RelayAuthConfig,
  RelayKind,
  RelayProbeResponse,
  RelayView,
  SetupStatusResponse,
  UserStatus,
  UserView,
  WebhookDeliveryView,
  WebhookSubscriptionView,
} from './types';

const TOKEN_STORAGE_KEY = 'fusion_console_token';
const REFRESH_TOKEN_STORAGE_KEY = 'fusion_console_refresh_token';

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

export function getStoredToken(): string | null {
  try {
    return window.localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) {
      window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      window.localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage quota or private browsing errors.
  }
}

export function getStoredRefreshToken(): string | null {
  try {
    return window.localStorage.getItem(REFRESH_TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredRefreshToken(token: string | null): void {
  try {
    if (token) {
      window.localStorage.setItem(REFRESH_TOKEN_STORAGE_KEY, token);
    } else {
      window.localStorage.removeItem(REFRESH_TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage quota or private browsing errors.
  }
}

type UnauthorizedHandler = () => void;
let onUnauthorized: UnauthorizedHandler | null = null;
let refreshInFlight: Promise<string | null> | null = null;

export function setUnauthorizedHandler(fn: UnauthorizedHandler | null): void {
  onUnauthorized = fn;
}

async function refreshAccessToken(): Promise<string | null> {
  if (refreshInFlight) {
    return refreshInFlight;
  }
  const refreshToken = getStoredRefreshToken();
  if (!refreshToken) {
    return null;
  }

  refreshInFlight = (async () => {
    try {
      const res = await fetch('/v1/auth/refresh', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Accept-Language': getCurrentLocale(),
        },
        body: JSON.stringify({ refresh_token: refreshToken }),
      });
      if (!res.ok) {
        setStoredToken(null);
        setStoredRefreshToken(null);
        return null;
      }
      const data = (await res.json()) as AuthTokenResponse;
      const nextAccess = data.access_token || data.token;
      if (!nextAccess) {
        setStoredToken(null);
        setStoredRefreshToken(null);
        return null;
      }
      setStoredToken(nextAccess);
      if (data.refresh_token) {
        setStoredRefreshToken(data.refresh_token);
      }
      return nextAccess;
    } catch {
      return null;
    } finally {
      refreshInFlight = null;
    }
  })();

  return refreshInFlight;
}

async function request<T>(
  path: string,
  options: {
    method?: string;
    body?: unknown;
    auth?: boolean;
    retried?: boolean;
  } = {},
): Promise<T> {
  const { method = 'GET', body, auth = true, retried = false } = options;
  const headers: Record<string, string> = {
    'Accept-Language': getCurrentLocale(),
  };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (auth) {
    const token = getStoredToken();
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
  }

  const res = await fetch(path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  if (res.status === 401 && auth && !retried && path !== '/v1/auth/refresh') {
    const nextToken = await refreshAccessToken();
    if (nextToken) {
      return request<T>(path, { method, body, auth, retried: true });
    }
    if (onUnauthorized) {
      onUnauthorized();
    }
  } else if (res.status === 401 && auth && onUnauthorized) {
    onUnauthorized();
  }

  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }

  if (!res.ok) {
    const errBody = (parsed && typeof parsed === 'object' ? parsed : {}) as ApiErrorBody;
    throw new ApiError(
      res.status,
      errBody.code || `http_${res.status}`,
      errBody.message || res.statusText || 'Request failed',
    );
  }

  return parsed as T;
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v).trim() !== '') {
      sp.set(k, String(v));
    }
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : '';
}

export const api = {
  // 1. Auth
  getSetupStatus(): Promise<SetupStatusResponse> {
    return request<SetupStatusResponse>('/v1/auth/setup-status', { auth: false });
  },

  setupAdmin(input: {
    username: string;
    password: string;
    displayName?: string;
  }): Promise<AuthTokenResponse> {
    return request<AuthTokenResponse>('/v1/auth/setup', {
      method: 'POST',
      body: input,
      auth: false,
    });
  },

  login(input: { username: string; password: string }): Promise<AuthTokenResponse> {
    return request<AuthTokenResponse>('/v1/auth/login', {
      method: 'POST',
      body: input,
      auth: false,
    });
  },

  getMe(): Promise<UserView> {
    return request<UserView>('/v1/auth/me');
  },

  changePassword(input: { oldPassword: string; newPassword: string }): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>('/v1/auth/password', {
      method: 'PUT',
      body: input,
    });
  },

  logout(input?: { refresh_token?: string; all?: boolean }): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>('/v1/auth/logout', {
      method: 'POST',
      body: input ?? {},
    });
  },

  approveDeviceAuth(input: {
    user_code: string;
    approve: boolean;
  }): Promise<DeviceAuthApproveResponse> {
    return request<DeviceAuthApproveResponse>('/v1/auth/device/approve', {
      method: 'POST',
      body: input,
    });
  },

  async listPreAuthKeys(userId?: string): Promise<PreAuthKeyView[]> {
    const qs = buildQuery({ user_id: userId });
    const res = await request<{ keys: PreAuthKeyView[] }>(`/v1/auth/keys${qs}`);
    return res.keys ?? [];
  },

  createPreAuthKey(input: {
    label?: string;
    reusable?: boolean;
    expires_in_seconds?: number;
  }): Promise<PreAuthKeyView> {
    return request<PreAuthKeyView>('/v1/auth/keys', {
      method: 'POST',
      body: input,
    });
  },

  revokePreAuthKey(id: string): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>(`/v1/auth/keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  // 2. Users
  async listUsers(filter?: {
    status?: string;
    auth_provider?: string;
    q?: string;
  }): Promise<UserView[]> {
    const qs = buildQuery({
      status: filter?.status,
      auth_provider: filter?.auth_provider,
      q: filter?.q,
    });
    const res = await request<{ users: UserView[] }>(`/v1/users${qs}`);
    return res.users ?? [];
  },

  createUser(input: {
    username: string;
    password: string;
    displayName?: string;
    platformRole?: PlatformRole;
  }): Promise<UserView> {
    return request<UserView>('/v1/users', {
      method: 'POST',
      body: input,
    });
  },

  updateUser(
    id: string,
    input: {
      displayName?: string;
      platformRole?: PlatformRole;
      status?: UserStatus;
    },
  ): Promise<UserView> {
    return request<UserView>(`/v1/users/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: input,
    });
  },

  resetUserPassword(id: string, newPassword: string): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>(`/v1/users/${encodeURIComponent(id)}/reset-password`, {
      method: 'POST',
      body: { newPassword },
    });
  },

  // 3. Nodes & Pairing
  startPairing(ttlSeconds?: number): Promise<PairingCodeResponse> {
    return request<PairingCodeResponse>('/v1/pair/start', {
      method: 'POST',
      body: ttlSeconds ? { ttlSeconds } : {},
    });
  },

  async listNodes(filter?: { status?: NodeStatus; owner_id?: string }): Promise<NodeView[]> {
    const qs = buildQuery({
      status: filter?.status,
      owner_id: filter?.owner_id,
    });
    const res = await request<{ nodes: NodeView[] }>(`/v1/nodes${qs}`);
    return res.nodes ?? [];
  },

  getNode(id: string): Promise<NodeView> {
    return request<NodeView>(`/v1/nodes/${encodeURIComponent(id)}`);
  },

  updateNode(
    id: string,
    input: {
      displayName?: string;
      capabilities?: string[];
      allowRemoteAccess?: boolean;
      derpPublicKey?: string;
      extra?: Record<string, unknown>;
    },
  ): Promise<NodeView> {
    return request<NodeView>(`/v1/nodes/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: input,
    });
  },

  setNodeRemoteAccess(id: string, allowRemoteAccess: boolean): Promise<NodeView> {
    return request<NodeView>(`/v1/nodes/${encodeURIComponent(id)}/access`, {
      method: 'PUT',
      body: { allow_remote_access: allowRemoteAccess },
    });
  },

  archiveNode(id: string): Promise<NodeView> {
    return request<NodeView>(`/v1/nodes/${encodeURIComponent(id)}/archive`, {
      method: 'POST',
    });
  },

  // 4. Relays (DERP primary + STUN/TURN)
  async listRelays(filter?: {
    kind?: RelayKind;
    region?: string;
    enabled?: boolean;
  }): Promise<RelayView[]> {
    const qs = buildQuery({
      kind: filter?.kind,
      region: filter?.region,
      enabled: filter?.enabled,
    });
    const res = await request<{ relays: RelayView[] }>(`/v1/relays${qs}`);
    return res.relays ?? [];
  },

  createRelay(input: {
    name: string;
    kind: RelayKind;
    endpoint: string;
    region?: string;
    authConfig?: RelayAuthConfig;
    weight?: number;
    enabled?: boolean;
  }): Promise<RelayView> {
    return request<RelayView>('/v1/relays', {
      method: 'POST',
      body: input,
    });
  },

  updateRelay(
    id: string,
    input: {
      name?: string;
      kind?: RelayKind;
      endpoint?: string;
      region?: string;
      authConfig?: RelayAuthConfig;
      weight?: number;
      enabled?: boolean;
    },
  ): Promise<RelayView> {
    return request<RelayView>(`/v1/relays/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: input,
    });
  },

  deleteRelay(id: string): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>(`/v1/relays/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  probeRelay(id: string): Promise<RelayProbeResponse> {
    return request<RelayProbeResponse>(`/v1/relays/${encodeURIComponent(id)}/probe`, {
      method: 'POST',
    });
  },

  // 5. Connections
  async listConnections(filter?: {
    status?: string;
    path_kind?: PathKind;
    node_id?: string;
    limit?: number;
    offset?: number;
  }): Promise<{ connections: ConnectionRecordView[]; total: number }> {
    const qs = buildQuery({
      status: filter?.status,
      path_kind: filter?.path_kind,
      node_id: filter?.node_id,
      limit: filter?.limit,
      offset: filter?.offset,
    });
    const res = await request<{ connections: ConnectionRecordView[]; total: number }>(
      `/v1/connections${qs}`,
    );
    return {
      connections: res.connections ?? [],
      total: res.total ?? 0,
    };
  },

  getConnectionsSummary(filter?: {
    node_id?: string;
    from?: string;
    to?: string;
  }): Promise<ConnectionSummaryView> {
    const qs = buildQuery({
      node_id: filter?.node_id,
      from: filter?.from,
      to: filter?.to,
    });
    return request<ConnectionSummaryView>(`/v1/connections/summary${qs}`);
  },

  // 6. Policies & Capabilities
  async listPolicies(filter?: {
    domain?: string;
    source?: string;
    subject_id?: string;
    resource_type?: string;
    resource_id?: string;
  }): Promise<PolicyRuleView[]> {
    const qs = buildQuery({
      domain: filter?.domain,
      source: filter?.source,
      subject_id: filter?.subject_id,
      resource_type: filter?.resource_type,
      resource_id: filter?.resource_id,
    });
    const res = await request<{ policies: PolicyRuleView[] }>(`/v1/policies${qs}`);
    return res.policies ?? [];
  },

  upsertPolicy(input: {
    source?: PolicySource;
    domain: string;
    subjectType: PolicySubjectType;
    subjectId: string;
    resourceType: PolicyResourceType;
    resourceId: string;
    action: string;
    effect: PolicyEffect;
    conditions?: Record<string, unknown>;
    expiresAt?: string | null;
    extra?: Record<string, unknown>;
  }): Promise<PolicyRuleView> {
    return request<PolicyRuleView>('/v1/policies', {
      method: 'POST',
      body: input,
    });
  },

  updatePolicy(
    id: string,
    input: {
      source?: PolicySource;
      domain?: string;
      subjectType?: PolicySubjectType;
      subjectId?: string;
      resourceType?: PolicyResourceType;
      resourceId?: string;
      action?: string;
      effect?: PolicyEffect;
      conditions?: Record<string, unknown>;
      expiresAt?: string | null;
      extra?: Record<string, unknown>;
    },
  ): Promise<PolicyRuleView> {
    return request<PolicyRuleView>(`/v1/policies/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: input,
    });
  },

  deletePolicy(id: string): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>(`/v1/policies/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  async listCapabilities(): Promise<DomainCapabilities[]> {
    const res = await request<{ domains: DomainCapabilities[] }>('/v1/policy/capabilities');
    return res.domains ?? [];
  },

  registerCapabilities(input: {
    domain: string;
    description?: string;
    capabilities: CapabilityDefinition[];
  }): Promise<DomainCapabilities> {
    return request<DomainCapabilities>('/v1/policy/capabilities', {
      method: 'POST',
      body: input,
    });
  },

  // 7. Console Extension Navigation
  async listConsoleModules(): Promise<ConsoleModuleNav[]> {
    const res = await request<{ modules: ConsoleModuleNav[] }>('/v1/console/modules');
    return res.modules ?? [];
  },

  // 8. Optional Compute Module (enabled via FUSION_MODULE_COMPUTE=true)
  async listInstances(filter?: {
    owner_id?: string;
    phase?: string;
    provider?: string;
  }): Promise<InstanceView[]> {
    const qs = buildQuery({
      owner_id: filter?.owner_id,
      phase: filter?.phase,
      provider: filter?.provider,
    });
    const res = await request<{ instances: InstanceView[] }>(`/v1/instances${qs}`);
    return res.instances ?? [];
  },

  createInstance(input: {
    ownerId?: string;
    nodeId?: string;
    provider?: InstanceProvider;
    profile?: string;
    desiredState?: InstanceDesiredState;
    spec?: InstanceSpec;
    extra?: Record<string, unknown>;
    startNow?: boolean;
  }): Promise<InstanceView> {
    return request<InstanceView>('/v1/instances', {
      method: 'POST',
      body: input,
    });
  },

  startInstance(id: string): Promise<InstanceView> {
    return request<InstanceView>(`/v1/instances/${encodeURIComponent(id)}/start`, {
      method: 'POST',
    });
  },

  suspendInstance(id: string): Promise<InstanceView> {
    return request<InstanceView>(`/v1/instances/${encodeURIComponent(id)}/suspend`, {
      method: 'POST',
    });
  },

  stopInstance(id: string): Promise<InstanceView> {
    return request<InstanceView>(`/v1/instances/${encodeURIComponent(id)}/stop`, {
      method: 'POST',
    });
  },

  deleteInstance(id: string): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>(`/v1/instances/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  async listHosts(): Promise<HostView[]> {
    const res = await request<{ hosts: HostView[] }>('/v1/hosts');
    return res.hosts ?? [];
  },

  // 9. Admin-Only Signed Webhooks
  async listWebhooks(): Promise<WebhookSubscriptionView[]> {
    const res = await request<{ webhooks: WebhookSubscriptionView[] }>('/v1/webhooks');
    return res.webhooks ?? [];
  },

  createWebhook(input: {
    url: string;
    secret?: string;
    events?: string[];
    enabled?: boolean;
    description?: string;
  }): Promise<WebhookSubscriptionView> {
    return request<WebhookSubscriptionView>('/v1/webhooks', {
      method: 'POST',
      body: input,
    });
  },

  updateWebhook(
    id: string,
    input: {
      url?: string;
      secret?: string;
      events?: string[];
      enabled?: boolean;
      description?: string;
    },
  ): Promise<WebhookSubscriptionView> {
    return request<WebhookSubscriptionView>(`/v1/webhooks/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: input,
    });
  },

  deleteWebhook(id: string): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>(`/v1/webhooks/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  testWebhook(id: string): Promise<WebhookDeliveryView> {
    return request<WebhookDeliveryView>(`/v1/webhooks/${encodeURIComponent(id)}/test`, {
      method: 'POST',
    });
  },

  async listWebhookDeliveries(id: string, limit = 50): Promise<WebhookDeliveryView[]> {
    const qs = buildQuery({ limit });
    const res = await request<{ deliveries: WebhookDeliveryView[] }>(
      `/v1/webhooks/${encodeURIComponent(id)}/deliveries${qs}`,
    );
    return res.deliveries ?? [];
  },
};
