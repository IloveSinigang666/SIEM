package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"aegis/internal/models"
)

// incident status workflow order (for validation).
var incidentWorkflow = []string{"open", "investigating", "contained", "closed"}

// ValidIncidentStatus reports whether s is a known status.
func ValidIncidentStatus(s string) bool {
	for _, st := range incidentWorkflow {
		if s == st {
			return true
		}
	}
	return false
}

// CreateIncident inserts a new incident with a generated INC-YYYY-NNNN ref.
func (s *Store) CreateIncident(ctx context.Context, title, summary, severity, ownerID string, techniques []string) (*models.Incident, error) {
	year := time.Now().Year()
	ref := ""
	for i := 1; i <= 5; i++ {
		candidate := fmt.Sprintf("INC-%d-%04d", year, i)
		var exists bool
		if err := s.Pool.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM incidents WHERE ref = $1)`, candidate).Scan(&exists); err != nil {
			return nil, fmt.Errorf("check incident ref: %w", err)
		}
		if !exists {
			ref = candidate
			break
		}
	}
	if ref == "" {
		// Fall back to a timestamp-based ref if the first 9999 are taken.
		ref = fmt.Sprintf("INC-%d-%d", year, time.Now().UnixMilli()%1000000)
	}

	inc := &models.Incident{}
	var owner any
	if ownerID != "" {
		owner = ownerID
	}
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO incidents (ref, title, severity, status, summary, owner_id, attack_techniques)
		VALUES ($1, $2, $3, 'open', $4, $5, $6)
		RETURNING id::text, ref, title, severity, status, coalesce(summary,''),
		          coalesce(owner_id::text,''), attack_techniques, created_at, updated_at, NULL::timestamptz`,
		ref, title, severity, summary, owner, techniques).
		Scan(&inc.ID, &inc.Ref, &inc.Title, &inc.Severity, &inc.Status, &inc.Summary,
			&inc.OwnerID, &inc.Techniques, &inc.CreatedAt, &inc.UpdatedAt, &inc.ClosedAt)
	if err != nil {
		return nil, fmt.Errorf("create incident: %w", err)
	}
	return inc, nil
}

// ListIncidents returns incidents (optionally filtered by status) with alert counts.
func (s *Store) ListIncidents(ctx context.Context, status string, limit int) ([]models.Incident, int, error) {
	where := "TRUE"
	args := []any{}
	if status != "" {
		args = append(args, status)
		where += fmt.Sprintf(" AND i.status = $%d", len(args))
	}

	var total int
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM incidents i WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count incidents: %w", err)
	}

	if limit <= 0 || limit > 200 {
		limit = 100
	}
	args = append(args, limit)

	rows, err := s.Pool.Query(ctx, `
		SELECT i.id::text, i.ref, i.title, i.severity, i.status, coalesce(i.summary,''),
		       coalesce(i.owner_id::text,''), i.attack_techniques,
		       coalesce(a.cnt, 0), i.created_at, i.updated_at, i.closed_at
		FROM incidents i
		LEFT JOIN (SELECT incident_id, count(*) AS cnt FROM alerts WHERE incident_id IS NOT NULL GROUP BY 1) a
		       ON a.incident_id = i.id
		WHERE `+where+`
		ORDER BY i.created_at DESC
		LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list incidents: %w", err)
	}
	defer rows.Close()

	out := []models.Incident{}
	for rows.Next() {
		var inc models.Incident
		if err := rows.Scan(&inc.ID, &inc.Ref, &inc.Title, &inc.Severity, &inc.Status, &inc.Summary,
			&inc.OwnerID, &inc.Techniques, &inc.AlertCount, &inc.CreatedAt, &inc.UpdatedAt, &inc.ClosedAt); err != nil {
			return nil, 0, fmt.Errorf("scan incident: %w", err)
		}
		out = append(out, inc)
	}
	return out, total, rows.Err()
}

// GetIncident returns one incident or nil.
func (s *Store) GetIncident(ctx context.Context, id string) (*models.Incident, error) {
	inc := &models.Incident{}
	err := s.Pool.QueryRow(ctx, `
		SELECT i.id::text, i.ref, i.title, i.severity, i.status, coalesce(i.summary,''),
		       coalesce(i.owner_id::text,''), i.attack_techniques,
		       (SELECT count(*) FROM alerts WHERE incident_id = i.id),
		       i.created_at, i.updated_at, i.closed_at
		FROM incidents i WHERE i.id = $1`, id).
		Scan(&inc.ID, &inc.Ref, &inc.Title, &inc.Severity, &inc.Status, &inc.Summary,
			&inc.OwnerID, &inc.Techniques, &inc.AlertCount, &inc.CreatedAt, &inc.UpdatedAt, &inc.ClosedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get incident: %w", err)
	}
	return inc, nil
}

// UpdateIncidentStatus moves the workflow forward and writes a timeline action.
func (s *Store) UpdateIncidentStatus(ctx context.Context, id, status, actor string) (*models.Incident, error) {
	tag, err := s.Pool.Exec(ctx,
		`UPDATE incidents SET status = $2, updated_at = now(),
		        closed_at = CASE WHEN $2 = 'closed' THEN now() ELSE closed_at END
		 WHERE id = $1`, id, status)
	if err != nil {
		return nil, fmt.Errorf("update incident status: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil, nil
	}
	_, _ = s.Pool.Exec(ctx, `
		INSERT INTO incident_timeline (incident_id, kind, actor, body)
		VALUES ($1, 'action', $2, $3)`, id, actor, "Status changed to "+status)
	return s.GetIncident(ctx, id)
}

// UpdateIncidentSummary overwrites the incident description.
func (s *Store) UpdateIncidentSummary(ctx context.Context, id, summary string) error {
	_, err := s.Pool.Exec(ctx,
		`UPDATE incidents SET summary = $2, updated_at = now() WHERE id = $1`, id, summary)
	return err
}

// AddIncidentNote appends an analyst note to the timeline.
func (s *Store) AddIncidentNote(ctx context.Context, id, actor, body string) (*models.TimelineEntry, error) {
	e := &models.TimelineEntry{Kind: "note", Actor: actor, Body: body}
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO incident_timeline (incident_id, kind, actor, body)
		VALUES ($1, 'note', $2, $3)
		RETURNING id, ts`, id, actor, body).
		Scan(&e.ID, &e.TS)
	if err != nil {
		return nil, fmt.Errorf("add note: %w", err)
	}
	_, _ = s.Pool.Exec(ctx, `UPDATE incidents SET updated_at = now() WHERE id = $1`, id)
	return e, nil
}

// LinkAlert attaches an alert to an incident and records it on the timeline.
// Escalation also acknowledges the alert if it is still new.
func (s *Store) LinkAlert(ctx context.Context, incidentID, alertID, actor string) (*models.Alert, error) {
	var already string
	err := s.Pool.QueryRow(ctx, `SELECT coalesce(incident_id::text,'') FROM alerts WHERE id = $1`, alertID).Scan(&already)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("check alert: %w", err)
	}
	if already != "" {
		return nil, fmt.Errorf("alert already belongs to incident %s", already)
	}

	tag, err := s.Pool.Exec(ctx, `
		UPDATE alerts SET incident_id = $2,
		                  status = CASE WHEN status = 'new' THEN 'acknowledged' ELSE status END
		WHERE id = $1`, alertID, incidentID)
	if err != nil {
		return nil, fmt.Errorf("link alert: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil, nil
	}

	var title, severity string
	if err := s.Pool.QueryRow(ctx, `SELECT title, severity FROM alerts WHERE id = $1`, alertID).
		Scan(&title, &severity); err == nil {
		_, _ = s.Pool.Exec(ctx, `
			INSERT INTO incident_timeline (incident_id, kind, ref_id, actor, body)
			VALUES ($1, 'alert', $2, $3, $4)`, incidentID, alertID, actor, title)
		_, _ = s.Pool.Exec(ctx, `UPDATE incidents SET updated_at = now() WHERE id = $1`, incidentID)
	}

	alert, err := s.getAlertByID(ctx, alertID)
	if err != nil {
		return nil, err
	}
	return alert, nil
}

// getAlertByID scans a full alert row.
func (s *Store) getAlertByID(ctx context.Context, id string) (*models.Alert, error) {
	a, err := scanAlert(s.Pool.QueryRow(ctx, `SELECT `+alertColumns+` FROM alerts WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

// GetAlertByID returns one alert (exported for the escalation flow).
func (s *Store) GetAlertByID(ctx context.Context, id string) (*models.Alert, error) {
	return s.getAlertByID(ctx, id)
}

// GetIncidentTimeline returns the merged investigation timeline, oldest first.
func (s *Store) GetIncidentTimeline(ctx context.Context, incidentID string) ([]models.TimelineEntry, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, ts, kind, coalesce(ref_id,''), coalesce(actor,''), body
		FROM incident_timeline WHERE incident_id = $1 ORDER BY ts ASC, id ASC`, incidentID)
	if err != nil {
		return nil, fmt.Errorf("incident timeline: %w", err)
	}
	defer rows.Close()

	out := []models.TimelineEntry{}
	for rows.Next() {
		var e models.TimelineEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.Kind, &e.RefID, &e.Actor, &e.Body); err != nil {
			return nil, fmt.Errorf("scan timeline: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetIncidentAlerts returns the alerts linked to an incident.
func (s *Store) GetIncidentAlerts(ctx context.Context, incidentID string) ([]models.Alert, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+alertColumns+` FROM alerts WHERE incident_id = $1 ORDER BY last_seen DESC`, incidentID)
	if err != nil {
		return nil, fmt.Errorf("incident alerts: %w", err)
	}
	defer rows.Close()

	out := []models.Alert{}
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}
