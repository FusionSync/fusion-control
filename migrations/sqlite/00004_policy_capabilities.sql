-- +goose Up
-- +goose StatementBegin

CREATE TABLE policy_capabilities (
    domain            TEXT     PRIMARY KEY,
    description       TEXT     NOT NULL DEFAULT '',
    capabilities_json TEXT     NOT NULL DEFAULT '[]',
    updated_at        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS policy_capabilities;
-- +goose StatementEnd
