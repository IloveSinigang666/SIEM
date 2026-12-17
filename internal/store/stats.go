package store

import (
	"context"
	"fmt"
)

// StatsSummary powers the dashboard KPI row and small charts.
type StatsSummary struct {
	Events24h      int64            `json:"events_24h"`
	IngestRatePeak float64          `json:"ingest_rate_peak_eps"`
	ActiveAlerts   int64            `json:"active_alerts"`
	CriticalAlerts int64            `json:"critical_alerts"`
	RulesEnabled   int64            `json:"rules_enabled"`
	RulesTotal     int64            `json:"rules_total"`
	BySeverity     []SeverityCount  `json:"by_severity"`
	TopHosts       []CountByHost    `json:"top_hosts"`
	TopCategories  []CountByCategory `json:"top_categories"`
}

type SeverityCount struct {
	Severity string `json:"severity"`
	Count    int64  `json:"count"`
}

type CountByHost struct {
	Host  string `json:"host"`
	Count int64  `json:"count"`
}

type CountByCategory struct {
	Category string `json:"category"`
	Count    int64  `json:"count"`
}

// TimeseriesPoint is one hour bucket for the dashboard volume chart.
type TimeseriesPoint struct {
	Hour   string `json:"hour"`
	Events int64  `json:"events"`
	Alerts int64  `json:"alerts"`
}

// Timeseries returns event and alert counts bucketed over a time range.
// rangeKey: 24h (hourly), 7d or 30d (daily).
func (s *Store) Timeseries(ctx context.Context, rangeKey string) ([]TimeseriesPoint, error) {
	var series, bucket, fromClause, label string
	switch rangeKey {
	case "7d":
		series = `generate_series(date_trunc('day', now()) - interval '6 days', date_trunc('day', now()), interval '1 day')`
		bucket, label = "day", "DD Mon"
		fromClause = `ts >= date_trunc('day', now()) - interval '6 days'`
	case "30d":
		series = `generate_series(date_trunc('day', now()) - interval '29 days', date_trunc('day', now()), interval '1 day')`
		bucket, label = "day", "DD Mon"
		fromClause = `ts >= date_trunc('day', now()) - interval '29 days'`
	default: // 24h
		series = `generate_series(date_trunc('hour', now()) - interval '23 hours', date_trunc('hour', now()), interval '1 hour')`
		bucket, label = "hour", "HH24:00"
		fromClause = `ts >= date_trunc('hour', now()) - interval '23 hours'`
	}

	evRows, err := s.Pool.Query(ctx, `
		WITH buckets AS (
		  SELECT `+series+` AS h
		)
		SELECT to_char(h, '`+label+`'), coalesce(e.c, 0)
		FROM buckets b
		LEFT JOIN (
		  SELECT date_trunc('`+bucket+`', ts) AS bt, count(*) AS c FROM events
		  WHERE `+fromClause+` GROUP BY 1
		) e ON e.bt = b.h
		ORDER BY b.h`)
	if err != nil {
		return nil, fmt.Errorf("timeseries events: %w", err)
	}
	defer evRows.Close()

	points := make([]TimeseriesPoint, 0, 24)
	for evRows.Next() {
		var p TimeseriesPoint
		if err := evRows.Scan(&p.Hour, &p.Events); err != nil {
			return nil, fmt.Errorf("scan timeseries: %w", err)
		}
		points = append(points, p)
	}
	if err := evRows.Err(); err != nil {
		return nil, err
	}

	alRows, err := s.Pool.Query(ctx, `
		SELECT to_char(date_trunc('`+bucket+`', created_at), '`+label+`'), count(*)
		FROM alerts
		WHERE created_at >= date_trunc('`+bucket+`', now()) - interval '`+map[string]string{"24h": "23 hours", "7d": "6 days", "30d": "29 days"}[rangeKey]+`'
		GROUP BY 1`)
	if err == nil {
		defer alRows.Close()
		byHour := map[string]int64{}
		for alRows.Next() {
			var h string
			var c int64
			if err := alRows.Scan(&h, &c); err == nil {
				byHour[h] = c
			}
		}
		for i := range points {
			points[i].Alerts = byHour[points[i].Hour]
		}
	}
	return points, nil
}

// Summary aggregates the last 24 hours of activity.
func (s *Store) Summary(ctx context.Context) (*StatsSummary, error) {
	st := &StatsSummary{BySeverity: []SeverityCount{}, TopHosts: []CountByHost{}, TopCategories: []CountByCategory{}}

	err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE ts > now() - interval '24 hours'`).
		Scan(&st.Events24h)
	if err != nil {
		return nil, fmt.Errorf("stats events: %w", err)
	}

	_ = s.Pool.QueryRow(ctx, `
		SELECT coalesce(max(c),0) FROM (
		  SELECT count(*) AS c FROM events
		  WHERE ts > now() - interval '1 hour'
		  GROUP BY date_trunc('minute', ts)
		) m`).Scan(&st.IngestRatePeak)

	_ = s.Pool.QueryRow(ctx, `SELECT count(*) FROM alerts WHERE status IN ('new','acknowledged')`).Scan(&st.ActiveAlerts)
	_ = s.Pool.QueryRow(ctx, `SELECT count(*) FROM alerts WHERE status IN ('new','acknowledged') AND severity = 'critical'`).Scan(&st.CriticalAlerts)
	_ = s.Pool.QueryRow(ctx, `SELECT count(*) FROM rules WHERE status = 'enabled'`).Scan(&st.RulesEnabled)
	_ = s.Pool.QueryRow(ctx, `SELECT count(*) FROM rules`).Scan(&st.RulesTotal)

	rows, err := s.Pool.Query(ctx, `
		SELECT severity, count(*) FROM events
		WHERE ts > now() - interval '24 hours'
		GROUP BY severity`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var sc SeverityCount
			if err := rows.Scan(&sc.Severity, &sc.Count); err == nil {
				st.BySeverity = append(st.BySeverity, sc)
			}
		}
	}

	rows2, err := s.Pool.Query(ctx, `
		SELECT host, count(*) FROM events
		WHERE ts > now() - interval '24 hours'
		GROUP BY host ORDER BY count(*) DESC LIMIT 5`)
	if err == nil {
		defer rows2.Close()
		for rows2.Next() {
			var hb CountByHost
			if err := rows2.Scan(&hb.Host, &hb.Count); err == nil {
				st.TopHosts = append(st.TopHosts, hb)
			}
		}
	}

	rows3, err := s.Pool.Query(ctx, `
		SELECT event_category, count(*) FROM events
		WHERE ts > now() - interval '24 hours'
		GROUP BY event_category ORDER BY count(*) DESC LIMIT 5`)
	if err == nil {
		defer rows3.Close()
		for rows3.Next() {
			var cb CountByCategory
			if err := rows3.Scan(&cb.Category, &cb.Count); err == nil {
				st.TopCategories = append(st.TopCategories, cb)
			}
		}
	}

	return st, nil
}
