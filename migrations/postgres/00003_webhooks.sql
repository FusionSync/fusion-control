-- +goose Up
-- +goose StatementBegin

-- 1. Webhook subscriptions (secrets encrypted at rest with AES-256-GCM)
CREATE TABLE webhook_subscriptions (
    id               uuid          PRIMARY KEY,
    url              varchar(1024) NOT NULL,
    secret_encrypted bytea         NOT NULL,
    events           jsonb         NOT NULL DEFAULT '["*"]'::jsonb,
    enabled          boolean       NOT NULL DEFAULT true,
    description      varchar(255)  NOT NULL DEFAULT '',
    created_by       uuid          NULL,
    updated_by       uuid          NULL,
    created_at       timestamptz   NOT NULL DEFAULT now(),
    updated_at       timestamptz   NOT NULL DEFAULT now(),
    extra            jsonb         NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX idx_webhook_subscriptions_enabled ON webhook_subscriptions (enabled);

-- 2. Webhook delivery attempts & dead-letter audit log
CREATE TABLE webhook_deliveries (
    id              uuid         PRIMARY KEY,
    subscription_id uuid         NOT NULL,
    event_id        varchar(128) NOT NULL,
    event_type      varchar(64)  NOT NULL,
    status          varchar(16)  NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'retrying', 'delivered', 'dead_letter')),
    attempt         int          NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    http_status     int          NULL,
    error           text         NOT NULL DEFAULT '',
    next_retry_at   timestamptz  NULL,
    delivered_at    timestamptz  NULL,
    created_at      timestamptz  NOT NULL DEFAULT now()
);

CREATE INDEX idx_webhook_deliveries_sub_created  ON webhook_deliveries (subscription_id, created_at DESC);
CREATE INDEX idx_webhook_deliveries_status_retry ON webhook_deliveries (status, next_retry_at);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS webhook_deliveries;
DROP TABLE IF EXISTS webhook_subscriptions;
-- +goose StatementEnd
