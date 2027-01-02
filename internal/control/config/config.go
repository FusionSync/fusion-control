package config

import "time"

// Config is the immutable fusion-control configuration.
type Config struct {
	ListenAddr     string
	PublicBaseURL  string
	DB             DBConfig
	Redis          RedisConfig
	Auth           AuthConfig
	Relays         RelaySeedConfig
	DERP           DERPConfig
	Webhooks       WebhookConfig
	Modules        ModulesConfig
	CompatPrefixes []string // e.g. ["/client"]; empty disables compat
}

// ModulesConfig configures optional built-in control-plane modules (all disabled by default).
type ModulesConfig struct {
	Compute ComputeModuleConfig
}

// ComputeModuleConfig configures the optional built-in `compute` module
// enabled by FUSION_MODULE_COMPUTE=true.
type ComputeModuleConfig struct {
	Enabled             bool          // FUSION_MODULE_COMPUTE (default false)
	SupervisorTokenFile string        // FUSION_COMPUTE_SUPERVISOR_TOKEN_FILE
	SupervisorToken     string        // FUSION_COMPUTE_SUPERVISOR_TOKEN
	LeaseTTL            time.Duration // FUSION_COMPUTE_LEASE_TTL (default 30s)
	WakeHoldTTL         time.Duration // FUSION_COMPUTE_WAKE_HOLD_TTL (default 30s)
	WakeRetryAfter      time.Duration // FUSION_COMPUTE_WAKE_RETRY_AFTER (default 1500ms)
}

// DBConfig configures PostgreSQL 16 (production) or pure-Go SQLite (dev/tests).
type DBConfig struct {
	Driver string // "postgres" | "sqlite"
	DSN    string // PostgreSQL DSN or SQLite file path / ":memory:"
}

// RedisConfig configures go-redis/v9 for distributed leases, pairing codes, and node presence.
type RedisConfig struct {
	URL       string // redis://... or host:port
	Password  string
	DB        int
	KeyPrefix string
}

// ExternalAuthConfig configures third-party token exchange (POST /v1/auth/exchange).
type ExternalAuthConfig struct {
	Mode               string        // FUSION_EXTERNAL_AUTH_MODE: "disabled" (default) | "jwks" | "introspect"
	Provider           string        // FUSION_EXTERNAL_PROVIDER (default "external")
	JWKSURL            string        // FUSION_EXTERNAL_JWKS_URL
	JWKSCacheTTL       time.Duration // FUSION_EXTERNAL_JWKS_CACHE_TTL (default 5m)
	Issuer             string        // FUSION_EXTERNAL_ISSUER
	Audience           string        // FUSION_EXTERNAL_AUDIENCE
	ClaimSub           string        // FUSION_EXTERNAL_CLAIM_SUB (default "sub")
	ClaimUsername      string        // FUSION_EXTERNAL_CLAIM_USERNAME (default "preferred_username")
	ClaimName          string        // FUSION_EXTERNAL_CLAIM_NAME (default "name")
	ClaimEmail         string        // FUSION_EXTERNAL_CLAIM_EMAIL (default "email")
	ClaimRole          string        // FUSION_EXTERNAL_CLAIM_ROLE (default "" — opt-in only)
	IntrospectURL      string        // FUSION_EXTERNAL_INTROSPECT_URL
	IntrospectAuth     string        // FUSION_EXTERNAL_INTROSPECT_AUTH_HEADER
	IntrospectAuthFile string        // FUSION_EXTERNAL_INTROSPECT_AUTH_HEADER_FILE
	HTTPTimeout        time.Duration // default 10s
}

// AuthConfig configures standalone JWT signing, refresh tokens, external auth exchange,
// optional static API keys, persistent Ed25519 ticket signing key, and relay encryption.
type AuthConfig struct {
	JWTSecretFile      string
	JWTSecret          string
	TicketKeyFile      string        // FUSION_CONTROL_TICKET_KEY_FILE
	TokenTTL           time.Duration // FUSION_ACCESS_TOKEN_TTL (default 2h)
	RefreshTokenTTL    time.Duration // FUSION_REFRESH_TOKEN_TTL (default 336h)
	RelayCipherKeyFile string
	RelayCipherKey     string
	APIKeysFile        string
	External           ExternalAuthConfig
}

// RelaySeedConfig optionally seeds relay_endpoints on startup from env vars.
type RelaySeedConfig struct {
	DERPURLs       []string // Primary Tailscale derper URLs, e.g. http://10.0.0.5/derp
	STUNURLs       []string // Optional STUN URLs, e.g. stun:10.0.0.5:3478
	TURNURLs       []string // Optional TURN URLs, e.g. turn:10.0.0.5:3478
	TURNSecretFile string
	CredentialTTL  time.Duration
}

// DERPConfig configures the optional POST /internal/derp/verify endpoint
// compatible with Tailscale derper --verify-client-url.
type DERPConfig struct {
	VerifyEnabled   bool   // FUSION_CONTROL_DERP_VERIFY_ENABLED (default false)
	VerifyTokenFile string // FUSION_CONTROL_DERP_VERIFY_TOKEN_FILE
	VerifyToken     string // FUSION_CONTROL_DERP_VERIFY_TOKEN
	VerifyMatchMode string // FUSION_CONTROL_DERP_VERIFY_MODE: "extra_or_pubkey" (default) | "extra_only"
}

// WebhookConfig configures the async signed webhook dispatcher, static env bootstrap,
// SSRF private-CIDR allowlist, and retry behavior.
type WebhookConfig struct {
	BootstrapURL        string        // FUSION_WEBHOOK_URL
	BootstrapSecret     string        // FUSION_WEBHOOK_SECRET
	BootstrapSecretFile string        // FUSION_WEBHOOK_SECRET_FILE
	BootstrapEvents     []string      // FUSION_WEBHOOK_EVENTS (default ["*"] when URL is set)
	AllowPrivateCIDRs   []string      // FUSION_WEBHOOK_ALLOW_PRIVATE_CIDRS (empty blocks all loopback/private IPs)
	Workers             int           // FUSION_WEBHOOK_WORKERS (default 4)
	MaxAttempts         int           // FUSION_WEBHOOK_MAX_ATTEMPTS (default 5)
	BaseBackoff         time.Duration // FUSION_WEBHOOK_BASE_BACKOFF (default 1s)
	Timeout             time.Duration // FUSION_WEBHOOK_TIMEOUT (default 10s)
}
