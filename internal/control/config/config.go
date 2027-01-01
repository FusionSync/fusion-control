package config

import "time"

// Config is the immutable harness-control configuration.
type Config struct {
	ListenAddr     string
	PublicBaseURL  string
	DB             DBConfig
	Redis          RedisConfig
	Auth           AuthConfig
	Relays         RelaySeedConfig
	DERP           DERPConfig
	CompatPrefixes []string // e.g. ["/client"]; empty disables compat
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

// AuthConfig configures standalone JWT signing, optional static API keys, and relay encryption.
type AuthConfig struct {
	JWTSecretFile      string
	JWTSecret          string
	TokenTTL           time.Duration // default 24h
	RelayCipherKeyFile string
	RelayCipherKey     string
	APIKeysFile        string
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
	VerifyEnabled   bool   // HARNESS_CONTROL_DERP_VERIFY_ENABLED (default false)
	VerifyTokenFile string // HARNESS_CONTROL_DERP_VERIFY_TOKEN_FILE
	VerifyToken     string // HARNESS_CONTROL_DERP_VERIFY_TOKEN
	VerifyMatchMode string // HARNESS_CONTROL_DERP_VERIFY_MODE: "extra_or_pubkey" (default) | "extra_only"
}
