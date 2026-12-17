package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"aegis/internal/models"
)

// StoredRule is a rule row with its raw definition for compilation.
type StoredRule struct {
	ID         string
	Name       string
	Slug       string
	Type       string
	Status     string
	Severity   string
	Definition []byte
	Tactics    []string
	Techniques []string
	Platforms  []string
}

// LoadEnabledRules returns every enabled rule for the engine.
func (s *Store) LoadEnabledRules(ctx context.Context) ([]StoredRule, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id::text, name, slug, type, status, severity, definition,
		       attack_tactics, attack_techniques, platform
		FROM rules WHERE status = 'enabled' ORDER BY created_at`)
	if err != nil {
		return nil, fmt.Errorf("load rules: %w", err)
	}
	defer rows.Close()

	out := []StoredRule{}
	for rows.Next() {
		var r StoredRule
		if err := rows.Scan(&r.ID, &r.Name, &r.Slug, &r.Type, &r.Status, &r.Severity,
			&r.Definition, &r.Tactics, &r.Techniques, &r.Platforms); err != nil {
			return nil, fmt.Errorf("scan rule: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListRules returns all rules with metadata for the console.
func (s *Store) ListRules(ctx context.Context) ([]models.Rule, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id::text, name, slug, coalesce(description,''), type, status, severity,
		       definition, attack_tactics, attack_techniques, platform,
		       created_at, updated_at
		FROM rules ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	defer rows.Close()

	out := []models.Rule{}
	for rows.Next() {
		var r models.Rule
		if err := rows.Scan(&r.ID, &r.Name, &r.Slug, &r.Description, &r.Type, &r.Status,
			&r.Severity, &r.Definition, &r.Tactics, &r.Techniques, &r.Platforms,
			&r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan rule: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateRule stores a new rule; the slug is uniquified if taken.
func (s *Store) CreateRule(ctx context.Context, name, slug, description, typ, severity string,
	definition []byte, tactics, techniques, platforms []string, createdBy *string) (*models.Rule, error) {

	finalSlug := slug
	for i := 2; ; i++ {
		var exists bool
		if err := s.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rules WHERE slug = $1)`, finalSlug).Scan(&exists); err != nil {
			return nil, fmt.Errorf("check slug: %w", err)
		}
		if !exists {
			break
		}
		finalSlug = fmt.Sprintf("%s-%d", slug, i)
	}

	r := &models.Rule{}
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO rules (name, slug, description, type, status, severity, definition,
		                   attack_tactics, attack_techniques, platform, created_by)
		VALUES ($1, $2, $3, $4, 'enabled', $5, $6, $7, $8, $9, $10)
		RETURNING id::text, name, slug, coalesce(description,''), type, status, severity,
		          definition, attack_tactics, attack_techniques, platform, created_at, updated_at`,
		name, finalSlug, description, typ, severity, definition,
		tactics, techniques, platforms, createdBy).
		Scan(&r.ID, &r.Name, &r.Slug, &r.Description, &r.Type, &r.Status, &r.Severity,
			&r.Definition, &r.Tactics, &r.Techniques, &r.Platforms, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("create rule: %w", err)
	}
	return r, nil
}

// RuleSlugExists reports whether a rule with the given slug already exists.
func (s *Store) RuleSlugExists(ctx context.Context, slug string, out *bool) error {
	return s.Pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM rules WHERE slug = $1)`, slug).Scan(out)
}

// UpdateRuleStatus flips a rule enabled/disabled.
func (s *Store) UpdateRuleStatus(ctx context.Context, id, status string) (bool, error) {
	tag, err := s.Pool.Exec(ctx,
		`UPDATE rules SET status = $2, updated_at = now() WHERE id = $1`, id, status)
	if err != nil {
		return false, fmt.Errorf("update rule status: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// DeleteRule removes a rule entirely.
func (s *Store) DeleteRule(ctx context.Context, id string) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `DELETE FROM rules WHERE id = $1`, id)
	if err != nil {
		return false, fmt.Errorf("delete rule: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// EnabledTechniqueSet returns the set of ATT&CK technique IDs referenced by
// enabled rules.
func (s *Store) EnabledTechniqueSet(ctx context.Context) (map[string]bool, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT unnest(attack_techniques) FROM rules WHERE status = 'enabled'`)
	if err != nil {
		return nil, fmt.Errorf("enabled techniques: %w", err)
	}
	defer rows.Close()

	set := map[string]bool{}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err == nil {
			set[t] = true
		}
	}
	return set, rows.Err()
}

// ActiveTechniqueCounts counts open alerts (new/acknowledged) per technique.
func (s *Store) ActiveTechniqueCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT t.tech, count(*)
		FROM alerts a, unnest(a.attack_techniques) AS t(tech)
		WHERE a.status IN ('new', 'acknowledged')
		GROUP BY 1`)
	if err != nil {
		return nil, fmt.Errorf("active techniques: %w", err)
	}
	defer rows.Close()

	counts := map[string]int{}
	for rows.Next() {
		var tech string
		var n int
		if err := rows.Scan(&tech, &n); err == nil {
			counts[tech] = n
		}
	}
	return counts, rows.Err()
}

// SeedRulesIfEmpty inserts the starter detection pack on first boot.
func (s *Store) SeedRulesIfEmpty(ctx context.Context) error {
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM rules`).Scan(&n); err != nil {
		return fmt.Errorf("count rules: %w", err)
	}
	if n > 0 {
		return nil
	}

	seeds := []struct {
		name, slug, description, typ, severity string
		definition                             string
		tactics, techniques, platforms         []string
	}{
		{
			name:        "User brute force (multiple failed logons)",
			slug:        "user-brute-force",
			description: "20+ failed logons for a single user within 10 minutes.",
			typ:         "threshold", severity: "high",
			definition: `{"threshold":{"where":[{"field":"category","op":"equals","value":"authentication"},{"field":"outcome","op":"equals","value":"failure"}],"group_by":"user","count":20,"window_secs":600}}`,
			tactics:    []string{"Credential Access"}, techniques: []string{"T1110.001"},
			platforms: []string{"windows", "linux"},
		},
		{
			name:        "LSASS memory access",
			slug:        "lsass-access",
			description: "A process opened a handle to lsass.exe, common in credential dumping.",
			typ:         "match", severity: "critical",
			definition: `{"match":{"all":[{"field":"category","op":"equals","value":"process"},{"field":"action","op":"equals","value":"lsass-access"}]}}`,
			tactics:    []string{"Credential Access"}, techniques: []string{"T1003.001"},
			platforms:  []string{"windows"},
		},
		{
			name:        "PowerShell encoded command",
			slug:        "ps-encoded-command",
			description: "PowerShell launched with an encoded command, a common staging technique.",
			typ:         "match", severity: "critical",
			definition: `{"match":{"all":[{"field":"category","op":"equals","value":"process"},{"field":"action","op":"equals","value":"encoded-command"}]}}`,
			tactics:    []string{"Execution"}, techniques: []string{"T1059.001"},
			platforms:  []string{"windows"},
		},
		{
			name:        "Port scan from single source",
			slug:        "port-scan-source",
			description: "30+ denied connections from one source IP within 2 minutes.",
			typ:         "threshold", severity: "medium",
			definition: `{"threshold":{"where":[{"field":"category","op":"equals","value":"network"},{"field":"action","op":"equals","value":"port-scan-deny"}],"group_by":"src_ip","count":30,"window_secs":120}}`,
			tactics:    []string{"Discovery"}, techniques: []string{"T1046"},
			platforms:  []string{"network"},
		},
		{
			name:        "Remote interactive logon",
			slug:        "remote-interactive-logon",
			description: "RemoteInteractive (RDP-style) logon detected.",
			typ:         "match", severity: "low",
			definition: `{"match":{"all":[{"field":"category","op":"equals","value":"authentication"},{"field":"action","op":"equals","value":"logon-success"},{"field":"message","op":"contains","value":"RemoteInteractive"}]}}`,
			tactics:    []string{"Initial Access"}, techniques: []string{"T1078"},
			platforms:  []string{"windows"},
		},
	}

	for i := range seeds {
		sd := &seeds[i]
		_, err := s.Pool.Exec(ctx, `
			INSERT INTO rules (name, slug, description, type, status, severity, definition,
			                   attack_tactics, attack_techniques, platform)
			VALUES ($1, $2, $3, $4, 'enabled', $5, $6, $7, $8, $9)
			ON CONFLICT (slug) DO NOTHING`,
			sd.name, sd.slug, sd.description, sd.typ, sd.severity,
			[]byte(sd.definition), sd.tactics, sd.techniques, sd.platforms)
		if err != nil {
			return fmt.Errorf("seed rule %s: %w", sd.slug, err)
		}
	}
	if len(seeds) > 0 {
		fmt.Printf("[store] seeded %d starter detection rules\n", len(seeds))
	}
	return nil
}

// ErrNotFound is returned by lookups that miss.
var ErrNotFound = errors.New("not found")

var _ = pgx.ErrNoRows // keep pgx import for future lookups
