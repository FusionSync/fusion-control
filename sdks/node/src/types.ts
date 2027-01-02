// ---------------------------------------------------------------------------
// Shared scalar & union types
// ---------------------------------------------------------------------------

export type PlatformRole = 'admin' | 'member';
export type UserStatus = 'active' | 'disabled';
export type NodeStatus = 'active' | 'archived';
export type RelayKind = 'derp' | 'stun' | 'turn';
export type PathKind = 'lan' | 'p2p' | 'turn' | 'derp' | 'relay';
export type ConnectionStatus = 'active' | 'closed' | 'rejected';
export type PolicySource = 'admin' | 'external' | 'owner';
export type PolicySubjectType = 'user' | 'any';
export type PolicyResourceType = string;
export type PolicyEffect = 'allow' | 'deny';

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export type TokenProvider = () => string | null | undefined | Promise<string | null | undefined>;

export interface FusionControlClientOptions {
  baseUrl: string;
  token?: string;
  getToken?: TokenProvider;
  acceptLanguage?: string;
  timeoutMs?: number;
  fetch?: FetchLike;
  headers?: Record<string, string>;
}

export interface RequestOptions {
  acceptLanguage?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  headers?: Record<string, string>;
}

export interface HealthStatus {
  status: string;
}

export interface OkResponse {
  ok: boolean;
}

// ---------------------------------------------------------------------------
// 1. Auth
// ---------------------------------------------------------------------------

export interface SetupStatus {
  initialized: boolean;
}

export interface SetupRequest {
  username: string;
  password: string;
  displayName?: string;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface ChangePasswordRequest {
  oldPassword: string;
  newPassword: string;
}

export interface User {
  id: string;
  authProvider: string;
  authSubject: string;
  username?: string;
  platformRole: PlatformRole;
  displayName: string;
  status: UserStatus;
  extra?: Record<string, unknown>;
  createdBy?: string;
  updatedBy?: string;
  createdAt: string;
  updatedAt: string;
}

export interface AuthTokenResponse {
  access_token?: string;
  token: string;
  refresh_token?: string;
  expires_in?: number;
  token_type?: string;
  expiresAt: string;
  user: User;
}

export interface RefreshTokenRequest {
  refresh_token: string;
}

export interface LogoutRequest {
  refresh_token?: string;
  all?: boolean;
}

export interface DeviceAuthStartRequest {
  client_name?: string;
  scope?: string;
}

export interface DeviceAuthStartResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
}

export interface DeviceAuthApproveRequest {
  user_code: string;
  approve?: boolean;
}

export interface DeviceAuthApproveResponse {
  ok: boolean;
  status: string;
  user_code: string;
}

export interface PreAuthKey {
  id: string;
  user_id: string;
  label: string;
  prefix: string;
  reusable: boolean;
  expires_at?: string;
  used_count: number;
  revoked_at?: string;
  created_at: string;
  /** Returned exactly once when the key is created. */
  key?: string;
}

export interface CreatePreAuthKeyRequest {
  label?: string;
  reusable?: boolean;
  expires_in_seconds?: number;
  expires_at?: string | Date;
  user_id?: string;
  external_id?: string;
  subjectExternalId?: string;
  auth_provider?: string;
  authProvider?: string;
}

export interface PreAuthExchangeRequest {
  preauth_key: string;
  device_name?: string;
}

export interface ExternalExchangeRequest {
  external_token: string;
}

// ---------------------------------------------------------------------------
// 2. Users
// ---------------------------------------------------------------------------

export interface ListUsersFilter {
  status?: UserStatus;
  authProvider?: string;
  q?: string;
}

export interface CreateUserRequest {
  username: string;
  password: string;
  displayName?: string;
  platformRole?: PlatformRole;
  extra?: Record<string, unknown>;
}

export interface UpdateUserRequest {
  displayName?: string;
  platformRole?: PlatformRole;
  status?: UserStatus;
  extra?: Record<string, unknown>;
}

export interface ResetPasswordRequest {
  newPassword: string;
}

export interface UpsertExternalUserRequest {
  authProvider: string;
  authSubject: string;
  username?: string;
  displayName?: string;
  platformRole?: PlatformRole;
  status?: UserStatus;
  extra?: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// 3. Nodes & Pairing
// ---------------------------------------------------------------------------

export interface Node {
  id: string;
  deviceNetId: string;
  publicKey: string;
  derpPublicKey?: string;
  ownerId: string;
  displayName: string;
  capabilities: string[];
  status: NodeStatus;
  allowRemoteAccess: boolean;
  revocationEpoch: number;
  presence: string;
  bootId?: string;
  endpoints?: string[];
  lastSeenAt?: string;
  extra?: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface ListNodesFilter {
  status?: NodeStatus;
  ids?: string[] | string;
  ownerId?: string;
  deviceNetId?: string;
  terminalId?: string;
}

export interface UpdateNodeRequest {
  displayName?: string;
  capabilities?: string[];
  allowRemoteAccess?: boolean;
  derpPublicKey?: string;
  extra?: Record<string, unknown>;
}

export interface StartPairingRequest {
  ttlSeconds?: number;
  userId?: string;
  externalId?: string;
  authProvider?: string;
}

export interface PairingCode {
  code: string;
  expiresAt: string;
}

export interface ExchangePairingRequest {
  code: string;
  nodeId?: string;
  ttlSeconds?: number;
}

export interface PairExchangeResponse {
  access_token?: string;
  token: string;
  refresh_token?: string;
  expires_in?: number;
  token_type?: string;
  tenantId: string;
  userId: string;
  subject: string;
  expiresAt: string;
  user?: User;
}

export interface MeshRegisterRequest {
  terminal_id: string;
  device_net_id: string;
  public_key: string;
  derp_public_key?: string;
  allow_remote_access?: boolean;
  nonce: string;
  signature: string;
  boot_id: string;
  kind?: string;
  display_name?: string;
  hostname?: string;
  capabilities?: string[];
  endpoints?: string[];
  extra?: Record<string, unknown>;
}

export interface MeshControlPlane {
  websocket_url: string;
  token: string;
  expires_at: string;
}

export interface MeshTokenResponse {
  control_plane: MeshControlPlane;
}

export interface MeshRegisterResponse {
  node_id?: string;
  policy_public_key?: string;
  control_plane: MeshControlPlane;
  ice_servers: Array<{ urls: string[]; username?: string; credential?: string }>;
  relay_urls: string[];
  relay_services: Array<{ id: string; kind?: string; url?: string; region?: string; multiaddrs?: string[] }>;
  config_version: number;
}

export interface MeshReadyRequest {
  terminal_id: string;
  boot_id: string;
  derp_public_key?: string;
}

export interface MeshEndpointsRequest {
  terminal_id: string;
  boot_id: string;
  endpoints: string[];
  derp_public_key?: string;
}

export interface MeshGrantedPolicySummary {
  domain: string;
  action: string;
  effect: PolicyEffect;
  source: PolicySource;
  conditions?: Record<string, unknown>;
  expires_at?: string;
}

export interface MeshDevice {
  node_id?: string;
  terminal_id: string;
  device_net_id: string;
  public_key?: string;
  derp_public_key?: string;
  owner_user_id?: string;
  is_owned: boolean;
  kind: string;
  display_name?: string;
  hostname?: string;
  capabilities?: string[];
  online: boolean;
  presence: string;
  allow_remote_access: boolean;
  revocation_epoch: number;
  granted_policies?: MeshGrantedPolicySummary[];
  endpoints?: string[];
}

// ---------------------------------------------------------------------------
// 4. Relays
// ---------------------------------------------------------------------------

export interface RelayAuthConfig {
  sharedSecret?: string;
  username?: string;
  credential?: string;
}

export interface RelayEndpoint {
  id: string;
  name: string;
  kind: RelayKind;
  endpoint: string;
  region: string;
  hasAuthConfig: boolean;
  weight: number;
  enabled: boolean;
  extra?: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface ListRelaysFilter {
  kind?: RelayKind;
  region?: string;
  enabled?: boolean;
}

export interface CreateRelayRequest {
  name: string;
  kind: RelayKind;
  endpoint: string;
  region?: string;
  authConfig?: RelayAuthConfig;
  weight?: number;
  enabled?: boolean;
  extra?: Record<string, unknown>;
}

export interface UpdateRelayRequest {
  name?: string;
  kind?: RelayKind;
  endpoint?: string;
  region?: string;
  authConfig?: RelayAuthConfig;
  weight?: number;
  enabled?: boolean;
  extra?: Record<string, unknown>;
}

export interface RelayProbeResult {
  healthy: boolean;
  latencyMs: number;
  checkedAt: string;
  error?: string;
}

// ---------------------------------------------------------------------------
// 5. Connections
// ---------------------------------------------------------------------------

export interface ConnectionRecord {
  id: string;
  startedAt: string;
  connectionId: string;
  srcNodeId: string;
  srcOwnerId: string;
  dstNodeId: string;
  dstOwnerId: string;
  capability: string;
  pathKind: PathKind;
  relayEndpoint: string;
  rttMs?: number;
  status: ConnectionStatus;
  closeReason: string;
  endedAt?: string;
}

export interface ConnectionListResponse {
  connections: ConnectionRecord[];
  total: number;
}

export interface ConnectionSummary {
  totalCount: number;
  activeCount: number;
  closedCount: number;
  rejectedCount: number;
  directCount: number;
  relayCount: number;
  directRate: number;
  relayRate: number;
  avgRttMs: number;
}

export interface ConnectionSummaryFilter {
  nodeId?: string;
  from?: string | Date;
  to?: string | Date;
}

export interface ListConnectionsFilter {
  status?: ConnectionStatus;
  pathKind?: PathKind;
  nodeId?: string;
  from?: string | Date;
  to?: string | Date;
  limit?: number;
  offset?: number;
}

export interface ReportConnectionRequest {
  connectionId?: string;
  srcNodeId: string;
  srcOwnerId?: string;
  dstNodeId: string;
  dstOwnerId?: string;
  capability?: string;
  pathKind: PathKind;
  relayEndpoint?: string;
  rttMs?: number;
  status: ConnectionStatus;
  closeReason?: string;
  startedAt?: string | Date;
  endedAt?: string | Date;
}

// ---------------------------------------------------------------------------
// 6. Policies, Capabilities & Tickets
// ---------------------------------------------------------------------------

export interface PolicyRule {
  id: string;
  source: PolicySource;
  domain: string;
  subjectType: PolicySubjectType;
  subjectId: string;
  resourceType: PolicyResourceType;
  resourceId: string;
  action: string;
  effect: PolicyEffect;
  conditions?: Record<string, unknown>;
  expiresAt?: string;
  extra?: Record<string, unknown>;
  createdBy?: string;
  updatedBy?: string;
  createdAt: string;
  updatedAt: string;
}

export interface ListPoliciesFilter {
  domain?: string;
  source?: PolicySource;
  subjectId?: string;
  subjectExternalId?: string;
  authProvider?: string;
  resourceType?: PolicyResourceType;
  resourceId?: string;
}

export interface CreatePolicyRequest {
  source?: PolicySource;
  domain: string;
  subjectType?: PolicySubjectType;
  subjectId?: string;
  subjectExternalId?: string;
  authProvider?: string;
  resourceType: PolicyResourceType;
  resourceId: string;
  action: string;
  effect: PolicyEffect;
  conditions?: Record<string, unknown>;
  expiresAt?: string | Date | null;
  extra?: Record<string, unknown>;
}

export interface UpdatePolicyRequest {
  source?: PolicySource;
  domain?: string;
  subjectType?: PolicySubjectType;
  subjectId?: string;
  resourceType?: PolicyResourceType;
  resourceId?: string;
  action?: string;
  effect?: PolicyEffect;
  /** Pass null to explicitly clear conditions; omit (undefined) to keep existing value. */
  conditions?: Record<string, unknown> | null;
  /** Pass null to explicitly clear expiresAt; omit (undefined) to keep existing value. */
  expiresAt?: string | Date | null;
  /** Pass null to explicitly clear extra; omit (undefined) to keep existing value. */
  extra?: Record<string, unknown> | null;
}

export interface PolicyCapability {
  action: string;
  label?: string;
  description?: string;
  conditions?: string[];
}

export interface PolicyDomainCapabilities {
  domain: string;
  description?: string;
  capabilities: PolicyCapability[];
}

export interface RegisterCapabilityRequest {
  domain: string;
  description?: string;
  capabilities: PolicyCapability[];
}

export interface PolicyConditions {
  paths?: string[];
  readonly?: boolean;
  session_id?: string;
  session_ids?: string[];
  allowed_cidrs?: string[];
  allowed_ports?: string[];
  max_connections?: number;
  [key: string]: unknown;
}

export interface PolicyTicketActionRule {
  action: string;
  effect: PolicyEffect;
  reason?: string;
  conditions?: PolicyConditions;
}

export interface PolicyTicketClaims {
  domain: string;
  node_id: string;
  owner_id: string;
  is_owner: boolean;
  revocation_epoch?: number;
  subject_device_net_ids?: string[];
  session_id?: string;
  allow?: string[];
  deny?: string[];
  conditions?: PolicyConditions;
  rules?: PolicyTicketActionRule[];
  domain_claims?: Record<string, unknown>;
  sub?: string;
  jti?: string;
  iat?: number;
  exp?: number;
}

export interface IssuePolicyTicketRequest {
  nodeId: string;
  domain: string;
  sessionId?: string;
  ttlSeconds?: number;
}

export interface PolicyTicket {
  ticket: string;
  publicKey: string;
  claims: PolicyTicketClaims;
}

export interface PolicyPublicKey {
  publicKey: string;
  keyId?: string;
  algorithm: string;
}

// ---------------------------------------------------------------------------
// 7. Console Extension Navigation
// ---------------------------------------------------------------------------

export interface ConsoleModuleNav {
  id: string;
  module: string;
  group?: string;
  label: string;
  path: string;
  icon?: string;
  adminOnly?: boolean;
  order?: number;
}

// ---------------------------------------------------------------------------
// 8. Optional Compute Module APIs (requires FUSION_MODULE_COMPUTE=true)
// ---------------------------------------------------------------------------

export type InstanceProvider = 'supervisor_slot' | 'k8s_container' | 'cloud_vm';
export type InstanceDesiredState = 'running' | 'stopped';
export type InstancePhase = 'pending' | 'running' | 'suspended' | 'stopped' | 'error';

export interface InstanceLimits {
  cpu_milli?: number;
  memory_mib?: number;
  pids?: number;
}

export interface InstanceMount {
  name: string;
  source: string;
  target?: string;
  read_only?: boolean;
}

export interface InstanceSpec {
  profile?: string;
  limits?: InstanceLimits;
  mounts?: InstanceMount[];
  idle_suspend_seconds?: number;
}

export interface Instance {
  id: string;
  ownerId: string;
  nodeId?: string;
  provider: InstanceProvider | string;
  providerRef: string;
  desiredState: InstanceDesiredState;
  phase: InstancePhase;
  leaseEpoch: number;
  spec: InstanceSpec;
  tunnelBase: string;
  extra?: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface ListInstancesFilter {
  ownerId?: string;
  phase?: InstancePhase;
  provider?: string;
}

export interface CreateInstanceRequest {
  ownerId?: string;
  nodeId?: string;
  provider?: InstanceProvider | string;
  profile?: string;
  desiredState?: InstanceDesiredState;
  spec?: InstanceSpec;
  extra?: Record<string, unknown>;
  startNow?: boolean;
}

export interface HostCapacity {
  slotsTotal: number;
  slotsUsed: number;
  slotsWarm: number;
  activeTurns: number;
  draining: boolean;
  isolationLevel: string;
  memoryAvailableBytes: number;
}

export interface HostNode {
  hostId: string;
  baseUrl: string;
  provider: string;
  draining: boolean;
  capacity: HostCapacity;
  memoryUsedMib?: number;
  memoryCapMib?: number;
  lastHeartbeat: string;
}

export interface RegisterHostRequest {
  hostId: string;
  baseUrl: string;
  provider?: string;
  capacity?: Partial<HostCapacity>;
}

// ---------------------------------------------------------------------------
// 9. Signed Async Webhooks (Admin-only)
// ---------------------------------------------------------------------------

export type WebhookEventType =
  | 'node.registered'
  | 'node.online'
  | 'node.offline'
  | 'node.archived'
  | 'policy.changed'
  | 'connection.opened'
  | 'connection.closed'
  | 'webhook.test';

export type WebhookDeliveryStatus = 'pending' | 'retrying' | 'delivered' | 'dead_letter';

export interface WebhookEvent<TData = Record<string, unknown>> {
  id: string;
  type: WebhookEventType;
  occurredAt: string;
  subject: string;
  data?: TData;
}

export interface WebhookSubscription {
  id: string;
  url: string;
  events: string[];
  enabled: boolean;
  description: string;
  hasSecret: boolean;
  /** Returned once on creation only when auto-generated by the server. */
  secret?: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateWebhookRequest {
  url: string;
  secret?: string;
  events?: Array<WebhookEventType | '*'>;
  enabled?: boolean;
  description?: string;
}

export interface UpdateWebhookRequest {
  url?: string;
  secret?: string;
  events?: Array<WebhookEventType | '*'>;
  enabled?: boolean;
  description?: string;
}

export interface WebhookDelivery {
  id: string;
  subscriptionId: string;
  eventId: string;
  eventType: WebhookEventType | string;
  status: WebhookDeliveryStatus;
  attempt: number;
  httpStatus?: number;
  error?: string;
  nextRetryAt?: string;
  deliveredAt?: string;
  createdAt: string;
}
