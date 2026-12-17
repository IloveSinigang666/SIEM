// Package store owns the PostgreSQL connection, schema migrations and all
// data access.
package store

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store wraps the connection pool.
type Store struct {
	Pool *pgxpool.Pool
}

// New connects to PostgreSQL and runs pending migrations.
func New(ctx context.Context, url string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	cfg.MaxConns = 10

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	s := &Store{Pool: pool}
	if err := s.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}

	// Pre-create event partitions around today so the first ingests never
	// race DDL.
	now := time.Now()
	for d := -1; d <= 2; d++ {
		if err := s.EnsurePartition(ctx, now.AddDate(0, 0, d)); err != nil {
			return nil, fmt.Errorf("ensure partition: %w", err)
		}
	}
	return s, nil
}

func (s *Store) Close() { s.Pool.Close() }

func (s *Store) migrate(ctx context.Context) error {
	_, err := s.Pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    INT PRIMARY KEY,
			name       TEXT NOT NULL DEFAULT '',
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`)
	if err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("read embedded migrations: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)

	for _, name := range names {
		var applied bool
		version := versionOf(name)
		err := s.Pool.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version).Scan(&applied)
		if err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if applied {
			continue
		}

		sqlBytes, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}

		tx, err := s.Pool.Begin(ctx)
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, version, name); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("record migration %s: %w", name, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit migration %s: %w", name, err)
		}
		log.Printf("[store] applied migration %s", name)
	}
	return nil
}

// versionOf extracts the numeric version from a migration filename such as
// 0001_init.sql -> 1.
func versionOf(name string) int {
	name = strings.TrimSuffix(name, ".sql")
	i := 0
	for i < len(name) && name[i] >= '0' && name[i] <= '9' {
		i++
	}
	n, err := strconv.Atoi(name[:i])
	if err != nil {
		return 0
	}
	return n
}

// EnsurePartition creates the daily partition covering t if it does not exist.
// The in-memory cache avoids repeated DDL for hot paths.
func (s *Store) EnsurePartition(ctx context.Context, t time.Time) error {
	day := t.UTC().Format("2006-01-02")
	if _, ok := partitionCache.Load(day); ok {
		return nil
	}
	dayStart := t.UTC().Truncate(24 * time.Hour)
	name := "events_" + dayStart.Format("2006_01_02")
	from := dayStart.Format("2006-01-02")
	to := dayStart.AddDate(0, 0, 1).Format("2006-01-02")
	// name/from/to are derived from a parsed time, never user input.
	_, err := s.Pool.Exec(ctx,
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s PARTITION OF events FOR VALUES FROM ('%s') TO ('%s')`, name, from, to))
	if err != nil {
		return fmt.Errorf("create partition %s: %w", name, err)
	}
	partitionCache.Store(day, struct{}{})
	return nil
}
