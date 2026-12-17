package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"aegis/internal/models"
)

// ============ users ============

// CountUsers reports whether any account exists (bootstrap check).
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// CreateUser inserts an account. Role must be admin, analyst or viewer.
func (s *Store) CreateUser(ctx context.Context, email, name, passwordHash, role string) (*models.User, error) {
	u := &models.User{}
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO users (email, name, password_hash, role)
		VALUES ($1, $2, $3, $4)
		RETURNING id, email, name, role, created_at, NULL::timestamptz`,
		email, name, passwordHash, role).
		Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.CreatedAt, &u.LastLogin)
	if err != nil {
		return nil, fmt.Errorf("create user: %w", err)
	}
	return u, nil
}

// GetUserByEmail returns the user with credential fields for login checks.
type UserCredentials struct {
	ID           string
	Email        string
	Name         string
	Role         string
	PasswordHash string
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (*UserCredentials, error) {
	uc := &UserCredentials{}
	err := s.Pool.QueryRow(ctx, `
		SELECT id, email, name, role, password_hash
		FROM users WHERE lower(email) = lower($1)`, email).
		Scan(&uc.ID, &uc.Email, &uc.Name, &uc.Role, &uc.PasswordHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get user: %w", err)
	}
	return uc, nil
}

// TouchUserLogin records a successful login.
func (s *Store) TouchUserLogin(ctx context.Context, userID string) {
	_, _ = s.Pool.Exec(ctx, `UPDATE users SET last_login = now() WHERE id = $1`, userID)
}

// ============ api keys ============

// CreateAPIKey stores a key and returns its metadata. The plaintext secret is
// the caller's responsibility to show exactly once.
func (s *Store) CreateAPIKey(ctx context.Context, name, prefix, keyHash string, scopes []string, createdBy *string) (*models.APIKey, error) {
	k := &models.APIKey{Scopes: scopes}
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO api_keys (name, key_prefix, key_hash, scopes, created_by)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, name, key_prefix, scopes, coalesce(created_by::text,''), created_at, NULL::timestamptz, NULL::timestamptz`,
		name, prefix, keyHash, scopes, createdBy).
		Scan(&k.ID, &k.Name, &k.Prefix, &k.Scopes, &k.CreatedBy, &k.CreatedAt, &k.LastUsedAt, &k.RevokedAt)
	if err != nil {
		return nil, fmt.Errorf("create api key: %w", err)
	}
	return k, nil
}

// APIKeyCredentials is the lookup result for authenticating a request.
type APIKeyCredentials struct {
	ID       string
	Name     string
	Scopes   []string
	Revoked  bool
}

func (s *Store) GetAPIKeyByHash(ctx context.Context, keyHash string) (*APIKeyCredentials, error) {
	k := &APIKeyCredentials{}
	err := s.Pool.QueryRow(ctx, `
		SELECT id::text, name, scopes, (revoked_at IS NOT NULL)
		FROM api_keys WHERE key_hash = $1`, keyHash).
		Scan(&k.ID, &k.Name, &k.Scopes, &k.Revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get api key: %w", err)
	}
	return k, nil
}

// TouchAPIKey records usage (best effort).
func (s *Store) TouchAPIKey(ctx context.Context, keyID string) {
	_, _ = s.Pool.Exec(ctx, `UPDATE api_keys SET last_used_at = now() WHERE id = $1`, keyID)
}

// ListAPIKeys returns key metadata without secrets.
func (s *Store) ListAPIKeys(ctx context.Context) ([]models.APIKey, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id::text, name, key_prefix, scopes, coalesce(created_by::text,''),
		       created_at, last_used_at, revoked_at
		FROM api_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}
	defer rows.Close()

	out := []models.APIKey{}
	for rows.Next() {
		var k models.APIKey
		if err := rows.Scan(&k.ID, &k.Name, &k.Prefix, &k.Scopes, &k.CreatedBy,
			&k.CreatedAt, &k.LastUsedAt, &k.RevokedAt); err != nil {
			return nil, fmt.Errorf("scan api key: %w", err)
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// ============ audit log ============

// AuditEntry is one row of the immutable audit trail.
type AuditEntry struct {
	ID       int64     `json:"id"`
	TS       time.Time `json:"ts"`
	Actor    string    `json:"actor"`
	Action   string    `json:"action"`
	Target   string    `json:"target"`
	SourceIP string    `json:"source_ip"`
	Result   string    `json:"result"`
}

// ListAudit returns the most recent audit entries.
func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, ts, actor, action, target, source_ip, result
		FROM audit_log ORDER BY ts DESC LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit: %w", err)
	}
	defer rows.Close()

	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Target, &e.SourceIP, &e.Result); err != nil {
			return nil, fmt.Errorf("scan audit: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// WriteAudit records a privileged action (best effort; never blocks the request).
func (s *Store) WriteAudit(ctx context.Context, actor, action, target, sourceIP, result string, detail map[string]any) {
	if detail == nil {
		detail = map[string]any{}
	}
	_, _ = s.Pool.Exec(ctx, `
		INSERT INTO audit_log (actor, action, target, source_ip, result, detail)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		actor, action, target, sourceIP, result, detail)
}

// ============ agents ============

// UpsertAgent registers or refreshes a collection agent.
func (s *Store) UpsertAgent(ctx context.Context, id, hostname, platform, version string) {
	_, _ = s.Pool.Exec(ctx, `
		INSERT INTO agents (id, hostname, platform, version)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (id) DO UPDATE SET
		  hostname = EXCLUDED.hostname,
		  platform = CASE WHEN EXCLUDED.platform <> '' THEN EXCLUDED.platform ELSE agents.platform END,
		  version  = CASE WHEN EXCLUDED.version  <> '' THEN EXCLUDED.version  ELSE agents.version  END,
		  last_seen = now()`,
		id, hostname, platform, version)
}

// ListAgents returns all registered agents.
func (s *Store) ListAgents(ctx context.Context) ([]models.Agent, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, hostname, platform, version, first_seen, last_seen
		FROM agents ORDER BY last_seen DESC`)
	if err != nil {
		return nil, fmt.Errorf("list agents: %w", err)
	}
	defer rows.Close()

	out := []models.Agent{}
	for rows.Next() {
		var a models.Agent
		if err := rows.Scan(&a.ID, &a.Hostname, &a.Platform, &a.Version, &a.FirstSeen, &a.LastSeen); err != nil {
			return nil, fmt.Errorf("scan agent: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ============ bootstrap ============

// BootstrapAdmin creates the first admin account if the users table is empty.
func (s *Store) BootstrapAdmin(ctx context.Context, email, passwordHash string) (created bool, err error) {
	n, err := s.CountUsers(ctx)
	if err != nil {
		return false, err
	}
	if n > 0 {
		return false, nil
	}
	_, err = s.CreateUser(ctx, email, "Administrator", passwordHash, "admin")
	return err == nil, err
}

// ============ time helper ============

// TruncateDay is a small helper used by stats windows.
func TruncateDay(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }
