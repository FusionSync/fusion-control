package migrations

import (
	"embed"
	"io/fs"
)

//go:embed postgres/*.sql
var postgresFS embed.FS

//go:embed sqlite/*.sql
var sqliteFS embed.FS

// PostgresFS returns the embedded PostgreSQL 16 goose migration filesystem for the compute module.
func PostgresFS() fs.FS {
	sub, err := fs.Sub(postgresFS, "postgres")
	if err != nil {
		panic("compute/migrations: postgres sub-fs: " + err.Error())
	}
	return sub
}

// SQLiteFS returns the embedded SQLite goose migration filesystem for the compute module.
func SQLiteFS() fs.FS {
	sub, err := fs.Sub(sqliteFS, "sqlite")
	if err != nil {
		panic("compute/migrations: sqlite sub-fs: " + err.Error())
	}
	return sub
}
