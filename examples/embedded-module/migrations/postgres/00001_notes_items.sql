-- +goose Up
-- +goose StatementBegin
CREATE TABLE notes_items (
    id         uuid        PRIMARY KEY,
    owner_id   uuid        NOT NULL,
    title      varchar(128) NOT NULL,
    body       text        NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS notes_items;
-- +goose StatementEnd
