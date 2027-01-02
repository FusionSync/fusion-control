-- +goose Up
-- +goose StatementBegin

CREATE TABLE policy_capabilities (
    domain            varchar(64)  PRIMARY KEY,
    description       varchar(256) NOT NULL DEFAULT '',
    capabilities_json jsonb        NOT NULL DEFAULT '[]'::jsonb,
    updated_at        timestamptz  NOT NULL DEFAULT now()
);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS policy_capabilities;
-- +goose StatementEnd
