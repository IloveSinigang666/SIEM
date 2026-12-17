package detect

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aegis/internal/models"
	"aegis/internal/store"
	"aegis/internal/ws"
)

// dedupWindow is how long an open alert with the same (rule, entity) absorbs
// new events instead of spawning another alert.
const dedupWindow = 10 * time.Minute

const (
	eventBuffer   = 8192
	candBuffer    = 512
	maxEvidence   = 50
	reloadPeriod  = 30 * time.Second
	droppedLimit  = 5 // log at most this many dropped-event notices
)

// Candidate is an alert awaiting persistence.
type Candidate struct {
	RuleID       string
	RuleName     string
	Severity     string
	Tactics      []string
	Techniques   []string
	EntityType   string
	EntityValue  string
	Host         string
	Title        string
	Summary      string
	FirstSeen    time.Time
	LastSeen     time.Time
	EventCount   int
	Evidence     []models.Event
}

// RiskScore combines severity weight, asset criticality and frequency into the
// 0-100 score shown in the console.
func RiskScore(severity, host string, eventCount int) int {
	base := map[string]int{"critical": 40, "high": 30, "medium": 18, "low": 8, "info": 3}[severity]
	asset := 5
	h := strings.ToLower(host)
	switch {
	case strings.Contains(h, "dc") || strings.Contains(h, "db"):
		asset = 25
	case strings.HasPrefix(h, "srv"):
		asset = 15
	}
	freq := eventCount * 2
	if freq > 25 {
		freq = 25
	}
	risk := base + asset + freq
	if risk > 100 {
		risk = 100
	}
	return risk
}

// ---- engine ----

// Engine evaluates incoming events against the enabled rule set.
type Engine struct {
	st      *store.Store
	alerter *Alerter

	mu         sync.RWMutex
	stream     []*CompiledRule
	thresholds []*CompiledRule

	thrState map[string]map[string]*thrGroup // ruleID -> groupValue -> state
	in       chan *models.Event
	dropped  atomic.Int64
	dropLogs atomic.Int64
}

type thrGroup struct {
	events   []*models.Event // ring, oldest first
	lastFire time.Time
}

func NewEngine(st *store.Store, alerter *Alerter) *Engine {
	return &Engine{
		st:       st,
		alerter:  alerter,
		thrState: map[string]map[string]*thrGroup{},
		in:       make(chan *models.Event, eventBuffer),
	}
}

// Submit hands an event to the engine. Non-blocking: under sustained overload
// events are dropped (counted) rather than slowing ingestion.
func (e *Engine) Submit(ev *models.Event) {
	select {
	case e.in <- ev:
	default:
		if n := e.dropLogs.Add(1); n <= droppedLimit {
			log.Printf("[engine] event buffer full; dropping events (total dropped: %d)", e.dropped.Add(1))
		} else {
			e.dropped.Add(1)
		}
	}
}

// Dropped reports how many events were dropped due to backpressure.
func (e *Engine) Dropped() int64 { return e.dropped.Load() }

// Run drives evaluation and periodic rule refreshes until ctx is done.
func (e *Engine) Run(ctx context.Context) {
	e.reload(ctx)
	ticker := time.NewTicker(reloadPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-e.in:
			e.evaluate(ev)
		case <-ticker.C:
			e.reload(ctx)
		}
	}
}

// ReloadNow forces a rule refresh (used by the rules API after mutations).
func (e *Engine) ReloadNow(ctx context.Context) { e.reload(ctx) }

func (e *Engine) reload(ctx context.Context) {
	rows, err := e.st.LoadEnabledRules(ctx)
	if err != nil {
		log.Printf("[engine] load rules: %v", err)
		return
	}
	stream := make([]*CompiledRule, 0, len(rows))
	thresholds := make([]*CompiledRule, 0)
	for i := range rows {
		r := &rows[i]
		md, td, err := CompileDefinition(r.Type, r.Definition)
		if err != nil {
			log.Printf("[engine] skip rule %s (%s): %v", r.Name, r.Slug, err)
			continue
		}
		cr := &CompiledRule{
			ID: r.ID, Name: r.Name, Type: r.Type, Severity: r.Severity,
			Tactics: r.Tactics, Techniques: r.Techniques,
			Match: md, Threshold: td,
		}
		if td != nil {
			thresholds = append(thresholds, cr)
		} else {
			stream = append(stream, cr)
		}
	}

	e.mu.Lock()
	prevStream, prevThresholds := len(e.stream), len(e.thresholds)
	e.stream = stream
	e.thresholds = thresholds
	e.mu.Unlock()
	if prevStream != len(stream) || prevThresholds != len(thresholds) {
		log.Printf("[engine] %d stream rules, %d threshold rules active", len(stream), len(thresholds))
	}
}

func (e *Engine) evaluate(ev *models.Event) {
	fields := parseFields(ev)

	e.mu.RLock()
	stream := e.stream
	thresholds := e.thresholds
	e.mu.RUnlock()

	for _, r := range stream {
		if r.Match != nil && r.Match.matches(ev, fields) {
			c := Candidate{
				RuleID: r.ID, RuleName: r.Name, Severity: r.Severity,
				Tactics: r.Tactics, Techniques: r.Techniques,
				EntityType: "host", EntityValue: ev.Host, Host: ev.Host,
				Title:      r.Name,
				Summary:    firstNonEmpty(ev.Message, ev.Action+" on "+ev.Host),
				FirstSeen:  ev.TS, LastSeen: ev.TS,
				EventCount: 1,
				Evidence:   []models.Event{*ev},
			}
			e.alerter.Submit(c)
		}
	}

	for _, r := range thresholds {
		td := r.Threshold
		if !td.matchesWhere(ev, fields) {
			continue
		}
		key := fieldValue(ev, fields, td.group)
		if key == "" {
			continue
		}
		e.mu.Lock()
		perRule, ok := e.thrState[r.ID]
		if !ok {
			perRule = map[string]*thrGroup{}
			e.thrState[r.ID] = perRule
		}
		g, ok := perRule[key]
		if !ok {
			g = &thrGroup{}
			perRule[key] = g
		}
		g.events = append(g.events, ev)
		// Correlate on event time, not processing time: backdated batches
		// (agent reconnects, replays, syslog bursts) must still correlate.
		windowStart := ev.TS.Add(-td.window)
		for len(g.events) > 0 && g.events[0].TS.Before(windowStart) {
			g.events = g.events[1:]
		}
		cooldown := td.window / 2
		if cooldown < time.Minute {
			cooldown = time.Minute
		}
		shouldFire := len(g.events) >= td.count && ev.TS.Sub(g.lastFire) >= cooldown
		var evidence []models.Event
		if shouldFire {
			n := len(g.events)
			if n > maxEvidence {
				n = maxEvidence
			}
			evidence = make([]models.Event, 0, n)
			for _, ge := range g.events[len(g.events)-n:] {
				evidence = append(evidence, *ge)
			}
			g.lastFire = ev.TS
		}
		e.mu.Unlock()

		if shouldFire {
			first := evidence[0].TS
			last := evidence[len(evidence)-1].TS
			label := entityLabel(td.group)
			c := Candidate{
				RuleID: r.ID, RuleName: r.Name, Severity: r.Severity,
				Tactics: r.Tactics, Techniques: r.Techniques,
				EntityType: label, EntityValue: key, Host: ev.Host,
				Title: r.Name,
				Summary: fmt.Sprintf("%d matching events for %s %q within %s (latest on %s)",
					len(evidence), label, key, td.window, ev.Host),
				FirstSeen: first, LastSeen: last,
				EventCount: len(evidence),
				Evidence:   evidence,
			}
			e.alerter.Submit(c)
		}
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// ---- alerter ----

// Alerter persists candidates with dedup and broadcasts the result.
type Alerter struct {
	st  *store.Store
	hub *ws.Hub
	in  chan Candidate
}

func NewAlerter(st *store.Store, hub *ws.Hub) *Alerter {
	return &Alerter{st: st, hub: hub, in: make(chan Candidate, candBuffer)}
}

// Submit queues a candidate. Non-blocking.
func (a *Alerter) Submit(c Candidate) {
	select {
	case a.in <- c:
	default:
		log.Printf("[alerter] queue full; dropping candidate %q", c.Title)
	}
}

// Run processes candidates until ctx is done.
func (a *Alerter) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case c := <-a.in:
			a.handle(c)
		}
	}
}

func (a *Alerter) handle(c Candidate) {
	risk := RiskScore(c.Severity, c.Host, c.EventCount)
	alert, created, err := a.st.UpsertAlert(context.Background(), store.AlertInput{
		RuleID: c.RuleID, RuleName: c.RuleName, Severity: c.Severity,
		Title: c.Title, Summary: c.Summary,
		EntityType: c.EntityType, EntityValue: c.EntityValue, Host: c.Host,
		Tactics: c.Tactics, Techniques: c.Techniques,
		EventCount: c.EventCount, Risk: risk,
		FirstSeen: c.FirstSeen, LastSeen: c.LastSeen,
		Evidence: c.Evidence,
	})
	if err != nil {
		log.Printf("[alerter] persist alert: %v", err)
		return
	}
	kind := "alert.updated"
	if created {
		kind = "alert.new"
	}
	a.hub.Broadcast(map[string]any{"type": kind, "alert": alert})
}
