package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// EnvConfigFile is the environment variable pointing to an optional JSON config file.
const EnvConfigFile = "FUSION_CONTROL_CONFIG"

// ErrInvalidConfig is returned when configuration validation fails.
var ErrInvalidConfig = errors.New("config: invalid configuration")

const (
	// DERPVerifyModeExtraOrPubkey matches nodes.derp_public_key and nodes.extra.derp_node_key first,
	// then falls back to direct 32-byte nodes.public_key comparison.
	DERPVerifyModeExtraOrPubkey = "extra_or_pubkey"
	// DERPVerifyModeExtraOnly matches only explicit nodes.derp_public_key or nodes.extra.derp_node_key values.
	DERPVerifyModeExtraOnly = "extra_only"

	ExternalAuthModeDisabled   = "disabled"
	ExternalAuthModeJWKS       = "jwks"
	ExternalAuthModeIntrospect = "introspect"
)

// Defaults returns a Config populated with safe, production-neutral defaults.
func Defaults() Config {
	return Config{
		ListenAddr:    ":8080",
		PublicBaseURL: "http://127.0.0.1:8080",
		DB: DBConfig{
			Driver: "sqlite",
			DSN:    ":memory:",
		},
		Auth: AuthConfig{
			TokenTTL:        2 * time.Hour,
			RefreshTokenTTL: 336 * time.Hour,
			External: ExternalAuthConfig{
				Mode:          ExternalAuthModeDisabled,
				Provider:      "external",
				JWKSCacheTTL:  5 * time.Minute,
				ClaimSub:      "sub",
				ClaimUsername: "preferred_username",
				ClaimName:     "name",
				ClaimEmail:    "email",
				ClaimRole:     "",
				HTTPTimeout:   10 * time.Second,
			},
		},
		Relays: RelaySeedConfig{
			CredentialTTL: 12 * time.Hour,
		},
		DERP: DERPConfig{
			VerifyEnabled:   false,
			VerifyMatchMode: DERPVerifyModeExtraOrPubkey,
		},
		Webhooks: WebhookConfig{
			Workers:     4,
			MaxAttempts: 5,
			BaseBackoff: 1 * time.Second,
			Timeout:     10 * time.Second,
		},
		Modules: ModulesConfig{
			Compute: ComputeModuleConfig{
				Enabled:        false,
				LeaseTTL:       30 * time.Second,
				WakeHoldTTL:    30 * time.Second,
				WakeRetryAfter: 1500 * time.Millisecond,
			},
		},
		CompatPrefixes: []string{"/client"},
	}
}

// Load reads configuration from defaults, optional JSON file, and environment overrides.
func Load() (Config, error) {
	return LoadFrom(os.LookupEnv)
}

// LoadFrom is the testable variant of Load using a custom environment lookup function.
func LoadFrom(lookup func(string) (string, bool)) (Config, error) {
	cfg := Defaults()

	if path, ok := lookup(EnvConfigFile); ok && strings.TrimSpace(path) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(path))
		if err != nil {
			return Config{}, fmt.Errorf("config: read %s: %w", path, err)
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return Config{}, fmt.Errorf("config: parse %s: %w", path, err)
		}
	}

	if v, ok := lookup("FUSION_CONTROL_LISTEN_ADDR"); ok && strings.TrimSpace(v) != "" {
		cfg.ListenAddr = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_CONTROL_PUBLIC_BASE_URL"); ok && strings.TrimSpace(v) != "" {
		cfg.PublicBaseURL = strings.TrimRight(strings.TrimSpace(v), "/")
	}

	// Database configuration (PostgreSQL 16 primary; SQLite for dev/tests).
	if v, ok := lookup("FUSION_CONTROL_DB_DRIVER"); ok && strings.TrimSpace(v) != "" {
		cfg.DB.Driver = strings.ToLower(strings.TrimSpace(v))
	}
	if v, ok := lookup("FUSION_CONTROL_DB_DSN"); ok && strings.TrimSpace(v) != "" {
		cfg.DB.DSN = strings.TrimSpace(v)
	} else if v, ok := lookup("DATABASE_URL"); ok && strings.TrimSpace(v) != "" {
		cfg.DB.DSN = strings.TrimSpace(v)
	} else if v, ok := lookup("FUSION_CONTROL_POSTGRES_DSN"); ok && strings.TrimSpace(v) != "" {
		cfg.DB.Driver = "postgres"
		cfg.DB.DSN = strings.TrimSpace(v)
	}
	if strings.HasPrefix(cfg.DB.DSN, "postgres://") || strings.HasPrefix(cfg.DB.DSN, "postgresql://") || strings.Contains(cfg.DB.DSN, "host=") {
		cfg.DB.Driver = "postgres"
	}

	// Redis configuration (go-redis/v9).
	if v, ok := lookup("FUSION_CONTROL_REDIS_URL"); ok && strings.TrimSpace(v) != "" {
		cfg.Redis.URL = strings.TrimSpace(v)
	} else if v, ok := lookup("REDIS_URL"); ok && strings.TrimSpace(v) != "" {
		cfg.Redis.URL = strings.TrimSpace(v)
	} else if v, ok := lookup("REDIS_ADDR"); ok && strings.TrimSpace(v) != "" {
		cfg.Redis.URL = strings.TrimSpace(v)
	}
	if v, ok := lookup("REDIS_PASSWORD"); ok && strings.TrimSpace(v) != "" {
		cfg.Redis.Password = strings.TrimSpace(v)
	}
	if v, ok := lookup("REDIS_DB"); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 {
			return Config{}, fmt.Errorf("%w: REDIS_DB must be >= 0", ErrInvalidConfig)
		}
		cfg.Redis.DB = n
	}
	if v, ok := lookup("FUSION_CONTROL_REDIS_PREFIX"); ok && strings.TrimSpace(v) != "" {
		cfg.Redis.KeyPrefix = strings.TrimSpace(v)
	}

	// Auth & Secrets.
	if v, ok := lookup("FUSION_CONTROL_JWT_SECRET_FILE"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.JWTSecretFile = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_CONTROL_JWT_SECRET"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.JWTSecret = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_CONTROL_TICKET_KEY_FILE"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.TicketKeyFile = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_ACCESS_TOKEN_TTL"); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return Config{}, fmt.Errorf("%w: FUSION_ACCESS_TOKEN_TTL: %v", ErrInvalidConfig, err)
		}
		cfg.Auth.TokenTTL = d
	} else if v, ok := lookup("FUSION_CONTROL_JWT_TTL"); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return Config{}, fmt.Errorf("%w: FUSION_CONTROL_JWT_TTL: %v", ErrInvalidConfig, err)
		}
		cfg.Auth.TokenTTL = d
	}
	if v, ok := lookup("FUSION_REFRESH_TOKEN_TTL"); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return Config{}, fmt.Errorf("%w: FUSION_REFRESH_TOKEN_TTL: %v", ErrInvalidConfig, err)
		}
		cfg.Auth.RefreshTokenTTL = d
	}
	if v, ok := lookup("FUSION_CONTROL_RELAY_KEY_FILE"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.RelayCipherKeyFile = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_CONTROL_RELAY_KEY"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.RelayCipherKey = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_CONTROL_AUTH_API_KEYS_FILE"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.APIKeysFile = strings.TrimSpace(v)
	}

	// External Auth Exchange (POST /v1/auth/exchange).
	if v, ok := lookup("FUSION_EXTERNAL_AUTH_MODE"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.External.Mode = strings.ToLower(strings.TrimSpace(v))
	}
	if v, ok := lookup("FUSION_EXTERNAL_PROVIDER"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.External.Provider = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_EXTERNAL_JWKS_URL"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.External.JWKSURL = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_EXTERNAL_JWKS_CACHE_TTL"); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("%w: FUSION_EXTERNAL_JWKS_CACHE_TTL: invalid duration", ErrInvalidConfig)
		}
		cfg.Auth.External.JWKSCacheTTL = d
	}
	if v, ok := lookup("FUSION_EXTERNAL_ISSUER"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.External.Issuer = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_EXTERNAL_AUDIENCE"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.External.Audience = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_EXTERNAL_CLAIM_SUB"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.External.ClaimSub = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_EXTERNAL_CLAIM_USERNAME"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.External.ClaimUsername = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_EXTERNAL_CLAIM_NAME"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.External.ClaimName = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_EXTERNAL_CLAIM_EMAIL"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.External.ClaimEmail = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_EXTERNAL_CLAIM_ROLE"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.External.ClaimRole = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_EXTERNAL_INTROSPECT_URL"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.External.IntrospectURL = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_EXTERNAL_INTROSPECT_AUTH_HEADER"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.External.IntrospectAuth = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_EXTERNAL_INTROSPECT_AUTH_HEADER_FILE"); ok && strings.TrimSpace(v) != "" {
		cfg.Auth.External.IntrospectAuthFile = strings.TrimSpace(v)
	}

	// Relay seeds (DERP primary + STUN/TURN).
	if v, ok := lookup("FUSION_CONTROL_DERP_URLS"); ok && strings.TrimSpace(v) != "" {
		cfg.Relays.DERPURLs = splitCSV(v)
	}
	if v, ok := lookup("FUSION_CONTROL_STUN_URLS"); ok && strings.TrimSpace(v) != "" {
		cfg.Relays.STUNURLs = splitCSV(v)
	}
	if v, ok := lookup("FUSION_CONTROL_TURN_URLS"); ok && strings.TrimSpace(v) != "" {
		cfg.Relays.TURNURLs = splitCSV(v)
	}
	if v, ok := lookup("FUSION_CONTROL_TURN_SECRET_FILE"); ok && strings.TrimSpace(v) != "" {
		cfg.Relays.TURNSecretFile = strings.TrimSpace(v)
	}

	// Optional DERP client verification callback (/internal/derp/verify).
	if v, ok := lookup("FUSION_CONTROL_DERP_VERIFY_ENABLED"); ok && strings.TrimSpace(v) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return Config{}, fmt.Errorf("%w: FUSION_CONTROL_DERP_VERIFY_ENABLED: %v", ErrInvalidConfig, err)
		}
		cfg.DERP.VerifyEnabled = b
	}
	if v, ok := lookup("FUSION_CONTROL_DERP_VERIFY_TOKEN_FILE"); ok && strings.TrimSpace(v) != "" {
		cfg.DERP.VerifyTokenFile = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_CONTROL_DERP_VERIFY_TOKEN"); ok && strings.TrimSpace(v) != "" {
		cfg.DERP.VerifyToken = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_CONTROL_DERP_VERIFY_MODE"); ok && strings.TrimSpace(v) != "" {
		cfg.DERP.VerifyMatchMode = strings.ToLower(strings.TrimSpace(v))
	}
	if cfg.DERP.VerifyMatchMode == "" {
		cfg.DERP.VerifyMatchMode = DERPVerifyModeExtraOrPubkey
	}

	// Webhook async dispatcher, static env bootstrap, and SSRF allowlist.
	if v, ok := lookup("FUSION_WEBHOOK_URL"); ok && strings.TrimSpace(v) != "" {
		cfg.Webhooks.BootstrapURL = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_WEBHOOK_SECRET"); ok && strings.TrimSpace(v) != "" {
		cfg.Webhooks.BootstrapSecret = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_WEBHOOK_SECRET_FILE"); ok && strings.TrimSpace(v) != "" {
		cfg.Webhooks.BootstrapSecretFile = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_WEBHOOK_EVENTS"); ok && strings.TrimSpace(v) != "" {
		cfg.Webhooks.BootstrapEvents = splitCSV(v)
	}
	if v, ok := lookup("FUSION_WEBHOOK_ALLOW_PRIVATE_CIDRS"); ok && strings.TrimSpace(v) != "" {
		cfg.Webhooks.AllowPrivateCIDRs = splitCSV(v)
	}
	if v, ok := lookup("FUSION_WEBHOOK_WORKERS"); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n <= 0 {
			return Config{}, fmt.Errorf("%w: FUSION_WEBHOOK_WORKERS must be > 0", ErrInvalidConfig)
		}
		cfg.Webhooks.Workers = n
	}
	if v, ok := lookup("FUSION_WEBHOOK_MAX_ATTEMPTS"); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n <= 0 {
			return Config{}, fmt.Errorf("%w: FUSION_WEBHOOK_MAX_ATTEMPTS must be > 0", ErrInvalidConfig)
		}
		cfg.Webhooks.MaxAttempts = n
	}
	if v, ok := lookup("FUSION_WEBHOOK_BASE_BACKOFF"); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("%w: FUSION_WEBHOOK_BASE_BACKOFF: invalid duration", ErrInvalidConfig)
		}
		cfg.Webhooks.BaseBackoff = d
	}
	if v, ok := lookup("FUSION_WEBHOOK_TIMEOUT"); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("%w: FUSION_WEBHOOK_TIMEOUT: invalid duration", ErrInvalidConfig)
		}
		cfg.Webhooks.Timeout = d
	}

	// Optional built-in compute module (FUSION_MODULE_COMPUTE=true, default false).
	if v, ok := lookup("FUSION_MODULE_COMPUTE"); ok && strings.TrimSpace(v) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return Config{}, fmt.Errorf("%w: FUSION_MODULE_COMPUTE: %v", ErrInvalidConfig, err)
		}
		cfg.Modules.Compute.Enabled = b
	}
	if v, ok := lookup("FUSION_COMPUTE_SUPERVISOR_TOKEN_FILE"); ok && strings.TrimSpace(v) != "" {
		cfg.Modules.Compute.SupervisorTokenFile = strings.TrimSpace(v)
	} else if v, ok := lookup("FUSION_CONTROL_SUPERVISOR_TOKEN_FILE"); ok && strings.TrimSpace(v) != "" {
		cfg.Modules.Compute.SupervisorTokenFile = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_COMPUTE_SUPERVISOR_TOKEN"); ok && strings.TrimSpace(v) != "" {
		cfg.Modules.Compute.SupervisorToken = strings.TrimSpace(v)
	} else if v, ok := lookup("FUSION_CONTROL_SUPERVISOR_TOKEN"); ok && strings.TrimSpace(v) != "" {
		cfg.Modules.Compute.SupervisorToken = strings.TrimSpace(v)
	}
	if v, ok := lookup("FUSION_COMPUTE_LEASE_TTL"); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("%w: FUSION_COMPUTE_LEASE_TTL: invalid duration", ErrInvalidConfig)
		}
		cfg.Modules.Compute.LeaseTTL = d
	}
	if v, ok := lookup("FUSION_COMPUTE_WAKE_HOLD_TTL"); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("%w: FUSION_COMPUTE_WAKE_HOLD_TTL: invalid duration", ErrInvalidConfig)
		}
		cfg.Modules.Compute.WakeHoldTTL = d
	}
	if v, ok := lookup("FUSION_COMPUTE_WAKE_RETRY_AFTER"); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("%w: FUSION_COMPUTE_WAKE_RETRY_AFTER: invalid duration", ErrInvalidConfig)
		}
		cfg.Modules.Compute.WakeRetryAfter = d
	}

	// Compat wire prefixes.
	if v, ok := lookup("FUSION_CONTROL_COMPAT_PREFIXES"); ok {
		if strings.TrimSpace(v) == "" {
			cfg.CompatPrefixes = nil
		} else {
			cfg.CompatPrefixes = splitCSV(v)
		}
	}

	if err := Validate(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks configuration invariants.
func Validate(cfg Config) error {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return fmt.Errorf("%w: listenAddr must not be empty", ErrInvalidConfig)
	}
	switch cfg.DB.Driver {
	case "postgres", "sqlite":
	default:
		return fmt.Errorf("%w: unsupported db.driver %q", ErrInvalidConfig, cfg.DB.Driver)
	}
	if cfg.DB.Driver == "postgres" && strings.TrimSpace(cfg.DB.DSN) == "" {
		return fmt.Errorf("%w: postgres DSN is required", ErrInvalidConfig)
	}
	if cfg.Auth.TokenTTL <= 0 {
		return fmt.Errorf("%w: auth.tokenTTL must be positive", ErrInvalidConfig)
	}
	if cfg.Auth.RefreshTokenTTL <= 0 {
		return fmt.Errorf("%w: auth.refreshTokenTTL must be positive", ErrInvalidConfig)
	}
	switch cfg.Auth.External.Mode {
	case "", ExternalAuthModeDisabled:
	case ExternalAuthModeJWKS:
		if strings.TrimSpace(cfg.Auth.External.JWKSURL) == "" {
			return fmt.Errorf("%w: FUSION_EXTERNAL_JWKS_URL is required when FUSION_EXTERNAL_AUTH_MODE=jwks", ErrInvalidConfig)
		}
		if strings.TrimSpace(cfg.Auth.External.Issuer) == "" {
			return fmt.Errorf("%w: FUSION_EXTERNAL_ISSUER is required when FUSION_EXTERNAL_AUTH_MODE=jwks", ErrInvalidConfig)
		}
	case ExternalAuthModeIntrospect:
		if strings.TrimSpace(cfg.Auth.External.IntrospectURL) == "" {
			return fmt.Errorf("%w: FUSION_EXTERNAL_INTROSPECT_URL is required when FUSION_EXTERNAL_AUTH_MODE=introspect", ErrInvalidConfig)
		}
	default:
		return fmt.Errorf("%w: unsupported FUSION_EXTERNAL_AUTH_MODE %q", ErrInvalidConfig, cfg.Auth.External.Mode)
	}
	if cfg.Relays.CredentialTTL <= 0 {
		return fmt.Errorf("%w: relays.credentialTTL must be positive", ErrInvalidConfig)
	}
	switch cfg.DERP.VerifyMatchMode {
	case "", DERPVerifyModeExtraOrPubkey, DERPVerifyModeExtraOnly:
	default:
		return fmt.Errorf("%w: unsupported derp.verifyMatchMode %q", ErrInvalidConfig, cfg.DERP.VerifyMatchMode)
	}
	if cfg.Webhooks.Workers < 0 {
		return fmt.Errorf("%w: webhooks.workers must be >= 0", ErrInvalidConfig)
	}
	if cfg.Webhooks.MaxAttempts < 0 {
		return fmt.Errorf("%w: webhooks.maxAttempts must be >= 0", ErrInvalidConfig)
	}
	if cfg.Webhooks.BaseBackoff < 0 {
		return fmt.Errorf("%w: webhooks.baseBackoff must be >= 0", ErrInvalidConfig)
	}
	if cfg.Webhooks.Timeout < 0 {
		return fmt.Errorf("%w: webhooks.timeout must be >= 0", ErrInvalidConfig)
	}
	for _, prefix := range cfg.CompatPrefixes {
		if !strings.HasPrefix(prefix, "/") {
			return fmt.Errorf("%w: compat prefix %q must start with '/'", ErrInvalidConfig, prefix)
		}
	}
	return nil
}

func splitCSV(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}
