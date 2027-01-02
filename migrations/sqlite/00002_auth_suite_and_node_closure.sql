-- +goose Up
-- +goose StatementBegin

-- 1. Node closure columns: truthful allow_remote_access, Curve25519 derp_public_key, monotonic revocation_epoch
ALTER TABLE nodes ADD COLUMN allow_remote_access INTEGER NOT NULL DEFAULT 1;
ALTER TABLE nodes ADD COLUMN derp_public_key     TEXT    NULL;
ALTER TABLE nodes ADD COLUMN revocation_epoch    INTEGER NOT NULL DEFAULT 1;

CREATE INDEX idx_nodes_derp_public_key
    ON nodes (derp_public_key)
    WHERE derp_public_key IS NOT NULL;

-- 2. Rotating refresh tokens (SHA-256 hashed, family replay protection)
CREATE TABLE auth_refresh_tokens (
    id          TEXT     PRIMARY KEY,
    user_id     TEXT     NOT NULL,
    token_hash  TEXT     NOT NULL UNIQUE,
    family_id   TEXT     NOT NULL,
    device_name TEXT     NOT NULL DEFAULT '',
    expires_at  DATETIME NOT NULL,
    revoked_at  DATETIME NULL,
    replaced_by TEXT     NULL,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_auth_refresh_tokens_user_active ON auth_refresh_tokens (user_id, revoked_at);
CREATE INDEX idx_auth_refresh_tokens_family      ON auth_refresh_tokens (family_id);

-- 3. RFC 8628 OAuth2 Device Authorization Grant requests
CREATE TABLE auth_device_codes (
    id               TEXT     PRIMARY KEY,
    device_code_hash TEXT     NOT NULL UNIQUE,
    user_code        TEXT     NOT NULL UNIQUE,
    client_name      TEXT     NOT NULL DEFAULT '',
    scope            TEXT     NOT NULL DEFAULT '',
    status           TEXT     NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
    approved_user_id TEXT     NULL,
    interval_seconds INTEGER  NOT NULL DEFAULT 5,
    last_polled_at   DATETIME NULL,
    expires_at       DATETIME NOT NULL,
    created_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_auth_device_codes_status_expires ON auth_device_codes (status, expires_at);

-- 4. Device Pre-Auth Keys (headless / self-hosted onboarding keys, SHA-256 hashed)
CREATE TABLE auth_preauth_keys (
    id         TEXT     PRIMARY KEY,
    user_id    TEXT     NOT NULL,
    label      TEXT     NOT NULL DEFAULT '',
    prefix     TEXT     NOT NULL,
    key_hash   TEXT     NOT NULL UNIQUE,
    reusable   INTEGER  NOT NULL DEFAULT 0,
    expires_at DATETIME NULL,
    used_count INTEGER  NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    revoked_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_auth_preauth_keys_user_revoked ON auth_preauth_keys (user_id, revoked_at);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS auth_preauth_keys;
DROP TABLE IF EXISTS auth_device_codes;
DROP TABLE IF EXISTS auth_refresh_tokens;
DROP INDEX IF EXISTS idx_nodes_derp_public_key;
-- +goose StatementEnd
