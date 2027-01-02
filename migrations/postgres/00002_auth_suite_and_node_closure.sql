-- +goose Up
-- +goose StatementBegin

-- 1. Node closure columns: truthful allow_remote_access, Curve25519 derp_public_key, monotonic revocation_epoch
ALTER TABLE nodes ADD COLUMN allow_remote_access boolean NOT NULL DEFAULT true;
ALTER TABLE nodes ADD COLUMN derp_public_key     text    NULL;
ALTER TABLE nodes ADD COLUMN revocation_epoch    bigint  NOT NULL DEFAULT 1;

CREATE INDEX idx_nodes_derp_public_key
    ON nodes (derp_public_key)
    WHERE derp_public_key IS NOT NULL;

-- 2. Rotating refresh tokens (SHA-256 hashed, family replay protection)
CREATE TABLE auth_refresh_tokens (
    id          uuid         PRIMARY KEY,
    user_id     uuid         NOT NULL,
    token_hash  varchar(64)  NOT NULL UNIQUE,
    family_id   uuid         NOT NULL,
    device_name varchar(128) NOT NULL DEFAULT '',
    expires_at  timestamptz  NOT NULL,
    revoked_at  timestamptz  NULL,
    replaced_by uuid         NULL,
    created_at  timestamptz  NOT NULL DEFAULT now()
);

CREATE INDEX idx_auth_refresh_tokens_user_active ON auth_refresh_tokens (user_id, revoked_at);
CREATE INDEX idx_auth_refresh_tokens_family      ON auth_refresh_tokens (family_id);

-- 3. RFC 8628 OAuth2 Device Authorization Grant requests
CREATE TABLE auth_device_codes (
    id               uuid         PRIMARY KEY,
    device_code_hash varchar(64)  NOT NULL UNIQUE,
    user_code        varchar(16)  NOT NULL UNIQUE,
    client_name      varchar(128) NOT NULL DEFAULT '',
    scope            varchar(255) NOT NULL DEFAULT '',
    status           varchar(16)  NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
    approved_user_id uuid         NULL,
    interval_seconds int          NOT NULL DEFAULT 5,
    last_polled_at   timestamptz  NULL,
    expires_at       timestamptz  NOT NULL,
    created_at       timestamptz  NOT NULL DEFAULT now(),
    updated_at       timestamptz  NOT NULL DEFAULT now()
);

CREATE INDEX idx_auth_device_codes_status_expires ON auth_device_codes (status, expires_at);

-- 4. Device Pre-Auth Keys (headless / self-hosted onboarding keys, SHA-256 hashed)
CREATE TABLE auth_preauth_keys (
    id         uuid         PRIMARY KEY,
    user_id    uuid         NOT NULL,
    label      varchar(128) NOT NULL DEFAULT '',
    prefix     varchar(32)  NOT NULL,
    key_hash   varchar(64)  NOT NULL UNIQUE,
    reusable   boolean      NOT NULL DEFAULT false,
    expires_at timestamptz  NULL,
    used_count int          NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    revoked_at timestamptz  NULL,
    created_at timestamptz  NOT NULL DEFAULT now()
);

CREATE INDEX idx_auth_preauth_keys_user_revoked ON auth_preauth_keys (user_id, revoked_at);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS auth_preauth_keys;
DROP TABLE IF EXISTS auth_device_codes;
DROP TABLE IF EXISTS auth_refresh_tokens;
DROP INDEX IF EXISTS idx_nodes_derp_public_key;
ALTER TABLE nodes DROP COLUMN IF EXISTS revocation_epoch;
ALTER TABLE nodes DROP COLUMN IF EXISTS derp_public_key;
ALTER TABLE nodes DROP COLUMN IF EXISTS allow_remote_access;
-- +goose StatementEnd
