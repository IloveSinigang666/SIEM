package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"aegis/internal/models"
)

var partitionCache sync.Map // day (2006-01-02) -> struct{}

// InsertEvents writes a batch of normalized events in a single round trip.
// It returns the number of rows accepted.
func (s *Store) InsertEvents(ctx context.Context, evs []models.Event) (int, error) {
	if len(evs) == 0 {
		return 0, nil
	}

	days := map[string]struct{}{}
	for i := range evs {
		days[evs[i].TS.UTC().Format("2006-01-02")] = struct{}{}
	}
	for day := range days {
		t, err := time.Parse("2006-01-02", day)
		if err != nil {
			return 0, err
		}
		if err := s.EnsurePartition(ctx, t); err != nil {
			return 0, err
		}
	}

	batch := &pgx.Batch{}
	const q = `INSERT INTO events
		(ts, source_type, agent_id, host, event_category, event_action, event_outcome,
		 event_code, severity, user_name, user_domain, process_name, process_id,
		 src_ip, src_port, dst_ip, dst_port, message, fields, raw)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
		RETURNING id`

	for i := range evs {
		e := &evs[i]
		batch.Queue(q,
			e.TS, e.SourceType, e.AgentID, e.Host, e.Category, e.Action, e.Outcome,
			e.Code, e.Severity, e.UserName, e.UserDomain, e.Process, e.ProcessID,
			e.SrcIP, e.SrcPort, e.DstIP, e.DstPort, e.Message, e.Fields, e.Raw,
		)
	}

	br := s.Pool.SendBatch(ctx, batch)
	defer br.Close()

	accepted := 0
	for i := range evs {
		rows, err := br.Query()
		if err != nil {
			return accepted, fmt.Errorf("insert event: %w", err)
		}
		if rows.Next() {
			if err := rows.Scan(&evs[i].ID); err != nil {
				rows.Close()
				return accepted, fmt.Errorf("scan event id: %w", err)
			}
		}
		rowsErr := rows.Err()
		rows.Close()
		if rowsErr != nil {
			return accepted, fmt.Errorf("insert event: %w", rowsErr)
		}
		accepted++
	}
	return accepted, nil
}

// EventFilter is the query surface for the Event Explorer.
type EventFilter struct {
	From     time.Time
	To       time.Time
	Host     string
	Category string
	User     string
	Severity string
	Outcome  string
	Q        string // substring match on message
	Limit    int
	Offset   int
}

// QueryEvents returns a page of events plus the total match count.
func (s *Store) QueryEvents(ctx context.Context, f EventFilter) ([]models.Event, int, error) {
	where, args := eventFilterWhere(f)

	var total int
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM events `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count events: %w", err)
	}

	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}

	q := `SELECT id, ts, received_at, source_type, agent_id, host, event_category,
	             event_action, event_outcome, event_code, severity, user_name,
	             user_domain, process_name, process_id, src_ip, src_port,
	             dst_ip, dst_port, message, fields
	      FROM events ` + where + `
	      ORDER BY ts DESC
	      LIMIT $` + itoa(len(args)+1) + ` OFFSET $` + itoa(len(args)+2)

	rows, err := s.Pool.Query(ctx, q, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("query events: %w", err)
	}
	defer rows.Close()

	out := make([]models.Event, 0, f.Limit)
	for rows.Next() {
		var e models.Event
		if err := rows.Scan(
			&e.ID, &e.TS, &e.ReceivedAt, &e.SourceType, &e.AgentID, &e.Host,
			&e.Category, &e.Action, &e.Outcome, &e.Code, &e.Severity,
			&e.UserName, &e.UserDomain, &e.Process, &e.ProcessID,
			&e.SrcIP, &e.SrcPort, &e.DstIP, &e.DstPort, &e.Message, &e.Fields,
		); err != nil {
			return nil, 0, fmt.Errorf("scan event: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		// A queried partition may be missing if the retention cleanup removed
		// it mid-query; treat only that case as empty rather than fatal.
		if strings.Contains(err.Error(), "does not exist") {
			return out, total, nil
		}
		return nil, 0, fmt.Errorf("iterate events: %w", err)
	}
	return out, total, nil
}

// DeleteAllEvents removes all events from the store (admin only).
func (s *Store) DeleteAllEvents(ctx context.Context) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM events`)
	return err
}

// GetEvent returns one event by id (most recent partition first).
func (s *Store) GetEvent(ctx context.Context, id int64) (*models.Event, error) {
	var e models.Event
	var raw []byte
	err := s.Pool.QueryRow(ctx, `
		SELECT id, ts, received_at, source_type, agent_id, host, event_category,
		       event_action, event_outcome, event_code, severity, user_name,
		       user_domain, process_name, process_id, src_ip, src_port,
		       dst_ip, dst_port, message, fields, raw
		FROM events WHERE id = $1 ORDER BY ts DESC LIMIT 1`, id).
		Scan(&e.ID, &e.TS, &e.ReceivedAt, &e.SourceType, &e.AgentID, &e.Host,
			&e.Category, &e.Action, &e.Outcome, &e.Code, &e.Severity,
			&e.UserName, &e.UserDomain, &e.Process, &e.ProcessID,
			&e.SrcIP, &e.SrcPort, &e.DstIP, &e.DstPort, &e.Message, &e.Fields, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get event: %w", err)
	}
	e.Raw = raw
	return &e, nil
}

func eventFilterWhere(f EventFilter) (string, []any) {
	conds := []string{}
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		conds = append(conds, fmt.Sprintf("%s $%d", cond, len(args)))
	}

	if !f.From.IsZero() {
		add("ts >=", f.From)
	}
	if !f.To.IsZero() {
		add("ts <", f.To)
	}
	if f.Host != "" {
		add("host =", f.Host)
	}
	if f.Category != "" {
		add("event_category =", f.Category)
	}
	if f.User != "" {
		add("user_name =", f.User)
	}
	if models.ValidSeverity(f.Severity) {
		add("severity =", f.Severity)
	}
	if f.Outcome != "" {
		add("event_outcome =", f.Outcome)
	}
	if f.Q != "" {
		add("message ILIKE", "%"+f.Q+"%")
	}
	if len(conds) == 0 {
		return "WHERE ts > now() - interval '24 hours'", args
	}
	return "WHERE " + strings.Join(conds, " AND "), args
}

func itoa(n int) string { return fmt.Sprintf("%d", n) }
