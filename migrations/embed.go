// Package migrations встраивает SQL-миграции в бинарник.
package migrations

import "embed"

// PG — миграции PostgreSQL (goose), применяются при старте в pg.Connect.
//
//go:embed pg/*.sql
var PG embed.FS
