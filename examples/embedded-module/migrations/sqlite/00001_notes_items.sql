-- +goose Up
-- +goose StatementBegin
CREATE TABLE notes_items (
    id         TEXT     PRIMARY KEY,
    owner_id   TEXT     NOT NULL,
    title      TEXT     NOT NULL,
    body       TEXT     NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS notes_items;
-- +goose StatementEnd
