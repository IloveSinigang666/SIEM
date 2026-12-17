package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"aegis/internal/models"
)

// AlertInput carries everything needed to persist (or dedup-merge) an alert.
type AlertInput struct {
	RuleID      string
	RuleName    string
	Severity    string
	Title       string
	Summary     string
	EntityType  string
	EntityValue string
	Host        string
	Tactics     []string
	Techniques  []string
	EventCount  int
	Risk        int
	FirstSeen   time.Time
	LastSeen    time.Time
	Evidence    []models.Event
}

// UpsertAlert merges the candidate into an existing open alert for the same
// (rule, entity) when one was seen recently; otherwise it creates a new alert.
// Returns the alert and whether it was newly created.
func (s *Store) UpsertAlert(ctx context.Context, in AlertInput) (*models.Alert, bool, error) {
	entity, err := json.Marshal(models.AlertEntity{Type: in.EntityType, Value: in.EntityValue, Host: in.Host})
	if err != nil {
		return nil, false, fmt.Errorf("marshal entity: %w", err)
	}

	var id string
	var created bool
	err = s.Pool.QueryRow(ctx, `
		SELECT id::text FROM alerts
		WHERE rule_id = $1 AND entity->>'value' = $2
		  AND status IN ('new','acknowledged')
		  AND last_seen > now() - interval '10 minutes'
		ORDER BY last_seen DESC LIMIT 1`,
		in.RuleID, in.EntityValue).Scan(&id)

	switch {
	case errors.Is(err, pgx.ErrNoRows):
		created = true
	case err != nil:
		return nil, false, fmt.Errorf("find open alert: %w", err)
	}

	var row pgx.Row
	if created {
		row = s.Pool.QueryRow(ctx, `
			INSERT INTO alerts (rule_id, rule_name, severity, risk_score, status, title,
			                    summary, entity, event_count, attack_tactics, attack_techniques,
			                    first_seen, last_seen)
			VALUES ($1, $2, $3, $4, 'new', $5, $6, $7, $8, $9, $10, $11, $12)
			RETURNING ` + alertColumns,
			in.RuleID, in.RuleName, in.Severity, in.Risk, in.Title, in.Summary,
			entity, in.EventCount, in.Tactics, in.Techniques, in.FirstSeen, in.LastSeen)
	} else {
		row = s.Pool.QueryRow(ctx, `
			UPDATE alerts SET
			  event_count = event_count + $2,
			  risk_score  = $3,
			  last_seen   = $4,
			  summary     = $5
			WHERE id = $1
			RETURNING ` + alertColumns,
			id, in.EventCount, in.Risk, in.LastSeen, in.Summary)
	}

	alert, err := scanAlert(row)
	if err != nil {
		return nil, false, err
	}

	// Evidence (capped): which raw events back this alert.
	for i, ev := range in.Evidence {
		if i >= 50 {
			break
		}
		_, _ = s.Pool.Exec(ctx, `
			INSERT INTO alert_events (alert_id, event_id, event_ts)
			VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
			alert.ID, ev.ID, ev.TS)
	}
	return alert, created, nil
}

const alertColumns = `id::text, coalesce(rule_id::text,''), rule_name, severity, risk_score, status,
	title, coalesce(summary,''), entity, event_count, attack_tactics, attack_techniques,
	coalesce(assigned_to::text,''), coalesce(incident_id::text,''), first_seen, last_seen, created_at`

func scanAlert(row pgx.Row) (*models.Alert, error) {
	var a models.Alert
	var entity []byte
	var ruleID, assigned, incident string
	if err := row.Scan(&a.ID, &ruleID, &a.RuleName, &a.Severity, &a.RiskScore, &a.Status,
		&a.Title, &a.Summary, &entity, &a.EventCount, &a.Tactics, &a.Techniques,
		&assigned, &incident, &a.FirstSeen, &a.LastSeen, &a.CreatedAt); err != nil {
		return nil, fmt.Errorf("scan alert: %w", err)
	}
	a.RuleID, a.AssignedTo, a.IncidentID = ruleID, assigned, incident
	if len(entity) > 0 {
		e := &models.AlertEntity{}
		if err := json.Unmarshal(entity, e); err == nil {
			a.Entity = e
		}
	}
	return &a, nil
}

// ListAlerts returns a page of alerts with filters and the total count.
func (s *Store) ListAlerts(ctx context.Context, status, severity string, limit, offset int) ([]models.Alert, int, error) {
	where := "TRUE"
	args := []any{}
	if status != "" {
		args = append(args, status)
		where += fmt.Sprintf(" AND status = $%d", len(args))
	}
	if models.ValidSeverity(severity) {
		args = append(args, severity)
		where += fmt.Sprintf(" AND severity = $%d", len(args))
	}

	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM alerts WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count alerts: %w", err)
	}

	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	args = append(args, limit, offset)

	rows, err := s.Pool.Query(ctx, `
		SELECT `+alertColumns+` FROM alerts WHERE `+where+`
		ORDER BY last_seen DESC LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list alerts: %w", err)
	}
	defer rows.Close()

	out := []models.Alert{}
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *a)
	}
	return out, total, rows.Err()
}

// UpdateAlertStatus moves an alert through the triage workflow.
func (s *Store) UpdateAlertStatus(ctx context.Context, id, status string) (*models.Alert, error) {
	a, err := scanAlert(s.Pool.QueryRow(ctx, `
		UPDATE alerts SET status = $2 WHERE id = $1 RETURNING `+alertColumns, id, status))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

// GetAlertEvidence returns the events backing an alert, newest first.
func (s *Store) GetAlertEvidence(ctx context.Context, alertID string) ([]models.Event, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT e.id, e.ts, e.received_at, e.source_type, e.agent_id, e.host,
		       e.event_category, e.event_action, e.event_outcome, e.event_code,
		       e.severity, e.user_name, e.user_domain, e.process_name, e.process_id,
		       e.src_ip, e.src_port, e.dst_ip, e.dst_port, e.message, e.fields
		FROM alert_events ae
		JOIN events e ON e.id = ae.event_id AND e.ts = ae.event_ts
		WHERE ae.alert_id = $1
		ORDER BY e.ts DESC`, alertID)
	if err != nil {
		return nil, fmt.Errorf("alert evidence: %w", err)
	}
	defer rows.Close()

	out := []models.Event{}
	for rows.Next() {
		var e models.Event
		if err := rows.Scan(&e.ID, &e.TS, &e.ReceivedAt, &e.SourceType, &e.AgentID, &e.Host,
			&e.Category, &e.Action, &e.Outcome, &e.Code, &e.Severity,
			&e.UserName, &e.UserDomain, &e.Process, &e.ProcessID,
			&e.SrcIP, &e.SrcPort, &e.DstIP, &e.DstPort, &e.Message, &e.Fields); err != nil {
			return nil, fmt.Errorf("scan evidence: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteAllAlerts removes all alerts (admin only).
func (s *Store) DeleteAllAlerts(ctx context.Context) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM alerts`)
	return err
}
