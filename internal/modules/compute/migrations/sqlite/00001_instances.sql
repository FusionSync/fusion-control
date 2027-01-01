-- +goose Up
-- +goose StatementBegin

-- Optional compute module table: instances (SQLite parity schema, ZERO foreign key to nodes).
CREATE TABLE instances (
    id            TEXT     PRIMARY KEY,
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by    TEXT     NULL,
    updated_by    TEXT     NULL,
    extra         TEXT     NOT NULL DEFAULT '{}',
    owner_id      TEXT     NOT NULL,
    node_id       TEXT     NULL,
    provider      TEXT     NOT NULL DEFAULT 'supervisor_slot' CHECK (provider IN ('supervisor_slot', 'k8s_container', 'cloud_vm')),
    provider_ref  TEXT     NOT NULL DEFAULT '',
    desired_state TEXT     NOT NULL DEFAULT 'running' CHECK (desired_state IN ('running', 'stopped')),
    phase         TEXT     NOT NULL DEFAULT 'pending' CHECK (phase IN ('pending', 'running', 'suspended', 'stopped', 'error')),
    lease_epoch   INTEGER  NOT NULL DEFAULT 1,
    spec          TEXT     NOT NULL DEFAULT '{}'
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
