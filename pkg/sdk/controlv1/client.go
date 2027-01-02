package controlv1

import (
	"context"

	"github.com/FusionSync/fusion-control/pkg/sdk/meshv1"
)

// Client is the northbound control-plane client contract of fusion-control.
// Instance and Host methods require the optional compute module (FUSION_MODULE_COMPUTE=true).
type Client interface {
	Setup(ctx context.Context, username, password, displayName string) (AuthTokenResponse, error)
	Login(ctx context.Context, username, password string) (AuthTokenResponse, error)
	GetExternalUser(ctx context.Context, authProvider, authSubject string) (UserView, error)
	ListNodes(ctx context.Context) ([]NodeView, error)
	GetNode(ctx context.Context, nodeID string) (NodeView, error)
	ArchiveNode(ctx context.Context, nodeID string) (NodeView, error)
	MeshToken(ctx context.Context, terminalID string) (meshv1.TokenResponse, error)
	ListRelays(ctx context.Context) ([]RelayView, error)
	ProbeRelay(ctx context.Context, relayID string) (RelayProbeResponse, error)
	GetConnectionsSummary(ctx context.Context, from, to string) (ConnectionSummaryView, error)
	GetPolicyPublicKey(ctx context.Context) (PolicyPublicKeyResponse, error)
	ListConsoleModules(ctx context.Context) ([]ConsoleModuleNav, error)

	// Admin-only Webhook subscription & delivery APIs
	ListWebhooks(ctx context.Context) ([]WebhookSubscriptionView, error)
	CreateWebhook(ctx context.Context, req CreateWebhookRequest) (WebhookSubscriptionView, error)
	UpdateWebhook(ctx context.Context, webhookID string, req UpdateWebhookRequest) (WebhookSubscriptionView, error)
	DeleteWebhook(ctx context.Context, webhookID string) error
	TestWebhook(ctx context.Context, webhookID string) (WebhookDeliveryView, error)
	ListWebhookDeliveries(ctx context.Context, webhookID string, limit int) ([]WebhookDeliveryView, error)

	// Optional compute module APIs (FUSION_MODULE_COMPUTE=true)
	ListInstances(ctx context.Context) ([]InstanceView, error)
	CreateInstance(ctx context.Context, req CreateInstanceRequest) (InstanceView, error)
	GetInstance(ctx context.Context, instanceID string) (InstanceView, error)
	StartInstance(ctx context.Context, instanceID string) (InstanceView, error)
	SuspendInstance(ctx context.Context, instanceID string) (InstanceView, error)
	StopInstance(ctx context.Context, instanceID string) (InstanceView, error)
	DeleteInstance(ctx context.Context, instanceID string) error
	ListHosts(ctx context.Context) ([]HostView, error)
	RegisterHost(ctx context.Context, hostID, baseURL, provider string) (HostView, error)
}

// WebhookVerifier verifies inbound signed webhook deliveries.
type WebhookVerifier interface {
	Verify(id, timestamp, signature string, body []byte) (WebhookEvent, error)
}
