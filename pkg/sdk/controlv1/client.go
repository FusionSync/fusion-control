package controlv1

import "context"

// Client is the northbound connectivity control-plane client contract of harness-control.
type Client interface {
	Setup(ctx context.Context, username, password, displayName string) (AuthTokenResponse, error)
	Login(ctx context.Context, username, password string) (AuthTokenResponse, error)
	ListNodes(ctx context.Context) ([]NodeView, error)
	GetNode(ctx context.Context, nodeID string) (NodeView, error)
	ArchiveNode(ctx context.Context, nodeID string) (NodeView, error)
	ListRelays(ctx context.Context) ([]RelayView, error)
	ListConsoleModules(ctx context.Context) ([]ConsoleModuleNav, error)
}

// WebhookVerifier verifies inbound signed webhook deliveries.
type WebhookVerifier interface {
	Verify(id, timestamp, signature string, body []byte) (WebhookEvent, error)
}
