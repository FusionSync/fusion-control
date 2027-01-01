package config

import (
	"testing"
	"time"
)

func TestDefaultsAndValidate(t *testing.T) {
	cfg := Defaults()
	if err := Validate(cfg); err != nil {
		t.Fatalf("Defaults must validate: %v", err)
	}
	if cfg.DB.Driver != "sqlite" {
		t.Fatalf("expected default sqlite driver, got %q", cfg.DB.Driver)
	}
	if cfg.DERP.VerifyEnabled {
		t.Fatal("expected DERP.VerifyEnabled default to be false")
	}
	if cfg.DERP.VerifyMatchMode != DERPVerifyModeExtraOrPubkey {
		t.Fatalf("expected default DERP verify match mode %q, got %q", DERPVerifyModeExtraOrPubkey, cfg.DERP.VerifyMatchMode)
	}
}

func TestLoadFromDERPVerifySettings(t *testing.T) {
	cfg, err := LoadFrom(func(k string) (string, bool) {
		switch k {
		case "HARNESS_CONTROL_DERP_VERIFY_ENABLED":
			return "true", true
		case "HARNESS_CONTROL_DERP_VERIFY_TOKEN":
			return "internal-secret", true
		case "HARNESS_CONTROL_DERP_VERIFY_MODE":
			return "extra_only", true
		case "HARNESS_CONTROL_DERP_URLS":
			return "http://10.0.0.5/derp,https://relay.example.com/derp", true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("LoadFrom DERP settings: %v", err)
	}
	if !cfg.DERP.VerifyEnabled {
		t.Fatal("expected DERP.VerifyEnabled=true")
	}
	if cfg.DERP.VerifyToken != "internal-secret" {
		t.Fatalf("unexpected DERP.VerifyToken: %q", cfg.DERP.VerifyToken)
	}
	if cfg.DERP.VerifyMatchMode != DERPVerifyModeExtraOnly {
		t.Fatalf("unexpected DERP.VerifyMatchMode: %q", cfg.DERP.VerifyMatchMode)
	}
	if len(cfg.Relays.DERPURLs) != 2 || cfg.Relays.DERPURLs[0] != "http://10.0.0.5/derp" {
		t.Fatalf("unexpected Relays.DERPURLs: %+v", cfg.Relays.DERPURLs)
	}

	_, err = LoadFrom(func(k string) (string, bool) {
		if k == "HARNESS_CONTROL_DERP_VERIFY_ENABLED" {
			return "not-a-bool", true
		}
		return "", false
	})
	if err == nil {
		t.Fatal("expected error for invalid HARNESS_CONTROL_DERP_VERIFY_ENABLED")
	}

	_, err = LoadFrom(func(k string) (string, bool) {
		if k == "HARNESS_CONTROL_DERP_VERIFY_MODE" {
			return "unknown_mode", true
		}
		return "", false
	})
	if err == nil {
		t.Fatal("expected error for invalid HARNESS_CONTROL_DERP_VERIFY_MODE")
	}
}

func TestLoadFromEnvOverrides(t *testing.T) {
	env := map[string]string{
		"HARNESS_CONTROL_LISTEN_ADDR":     "127.0.0.1:9090",
		"HARNESS_CONTROL_PUBLIC_BASE_URL": "https://ctl.example.com/",
		"DATABASE_URL":                    "postgres://u:p@127.0.0.1:5432/harness?sslmode=disable",
		"REDIS_URL":                       "redis://127.0.0.1:6379/1",
		"HARNESS_CONTROL_JWT_TTL":         "2h",
		"HARNESS_CONTROL_COMPAT_PREFIXES": "/client,/legacy",
	}
	cfg, err := LoadFrom(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:9090" {
		t.Fatalf("unexpected listenAddr: %s", cfg.ListenAddr)
	}
	if cfg.PublicBaseURL != "https://ctl.example.com" {
		t.Fatalf("unexpected publicBaseURL: %s", cfg.PublicBaseURL)
	}
	if cfg.DB.Driver != "postgres" || cfg.DB.DSN != env["DATABASE_URL"] {
		t.Fatalf("expected postgres driver inferred from DATABASE_URL, got %+v", cfg.DB)
	}
	if cfg.Redis.URL != env["REDIS_URL"] {
		t.Fatalf("unexpected redis URL: %s", cfg.Redis.URL)
	}
	if cfg.Auth.TokenTTL != 2*time.Hour {
		t.Fatalf("unexpected token TTL: %v", cfg.Auth.TokenTTL)
	}
	if len(cfg.CompatPrefixes) != 2 || cfg.CompatPrefixes[0] != "/client" {
		t.Fatalf("unexpected compat prefixes: %+v", cfg.CompatPrefixes)
	}
}

func TestValidateRejectsInvalidDriver(t *testing.T) {
	cfg := Defaults()
	cfg.DB.Driver = "mysql"
	if err := Validate(cfg); err == nil {
		t.Fatal("expected error for unsupported driver")
	}
}
