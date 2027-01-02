-- +goose Up
-- +goose StatementBegin

-- 1. Webhook subscriptions (secrets encrypted at rest with AES-256-GCM)
CREATE TABLE webhook_subscriptions (
    id               TEXT     PRIMARY KEY,
    url              TEXT     NOT NULL,
    secret_encrypted BLOB     NOT NULL,
    events           TEXT     NOT NULL DEFAULT '["*"]',
    enabled          INTEGER  NOT NULL DEFAULT 1,
    description      TEXT     NOT NULL DEFAULT '',
    created_by       TEXT     NULL,
    updated_by       TEXT     NULL,
    created_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    extra            TEXT     NOT NULL DEFAULT '{}'
);

CREATE INDEX idx_webhook_subscriptions_enabled ON webhook_subscriptions (enabled);

-- 2. Webhook delivery attempts & dead-letter audit log
CREATE TABLE webhook_deliveries (
    id              TEXT     PRIMARY KEY,
    subscription_id TEXT     NOT NULL,
    event_id        TEXT     NOT NULL,
    event_type      TEXT     NOT NULL,
    status          TEXT     NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'retrying', 'delivered', 'dead_letter')),
    attempt         INTEGER  NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    http_status     INTEGER  NULL,
    error           TEXT     NOT NULL DEFAULT '',
    next_retry_at   DATETIME NULL,
    delivered_at    DATETIME NULL,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_webhook_deliveries_sub_created  ON webhook_deliveries (subscription_id, created_at DESC);
CREATE INDEX idx_webhook_deliveries_status_retry ON webhook_deliveries (status, next_retry_at);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS webhook_deliveries;
DROP TABLE IF EXISTS webhook_subscriptions;
-- +goose StatementEnd
