-- +goose Up
-- +goose StatementBegin

-- Optional compute module table: instances (ZERO foreign key to core nodes table
-- for loose Click-to-Wake coupling; nullable node_id with partial unique index).
CREATE TABLE instances (
    id            uuid         PRIMARY KEY,
    created_at    timestamptz  NOT NULL DEFAULT now(),
    updated_at    timestamptz  NOT NULL DEFAULT now(),
    created_by    uuid         NULL,
    updated_by    uuid         NULL,
    extra         jsonb        NOT NULL DEFAULT '{}'::jsonb,
    owner_id      uuid         NOT NULL,
    node_id       uuid         NULL,
    provider      varchar(32)  NOT NULL DEFAULT 'supervisor_slot' CHECK (provider IN ('supervisor_slot', 'k8s_container', 'cloud_vm')),
    provider_ref  varchar(128) NOT NULL DEFAULT '',
    desired_state varchar(16)  NOT NULL DEFAULT 'running' CHECK (desired_state IN ('running', 'stopped')),
    phase         varchar(16)  NOT NULL DEFAULT 'pending' CHECK (phase IN ('pending', 'running', 'suspended', 'stopped', 'error')),
    lease_epoch   bigint       NOT NULL DEFAULT 1,
    spec          jsonb        NOT NULL DEFAULT '{}'::jsonb
);

CREATE UNIQUE INDEX idx_instances_node_id_unique
    ON instances (node_id)
    WHERE node_id IS NOT NULL;

CREATE INDEX idx_instances_owner_phase ON instances (owner_id, phase);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS instances;
-- +goose StatementEnd
