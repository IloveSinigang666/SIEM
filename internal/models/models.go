// Package models holds the shared domain types stored in PostgreSQL and
// returned by the API.
package models

import (
	"encoding/json"
	"time"
)

// Severity levels, ordered from most to least severe.
var SeverityLevels = []string{"critical", "high", "medium", "low", "info"}

// ValidSeverity reports whether s is a known severity level.
func ValidSeverity(s string) bool {
	for _, lvl := range SeverityLevels {
		if s == lvl {
			return true
		}
	}
	return false
}

// Event is the normalized, queryable form of a log record.
type Event struct {
	ID         int64           `json:"id,omitempty"`
	TS         time.Time       `json:"ts"`
	ReceivedAt time.Time       `json:"received_at,omitempty"`
	SourceType string          `json:"source,omitempty"`
	AgentID    string          `json:"agent_id,omitempty"`
	Host       string          `json:"host,omitempty"`
	Category   string          `json:"category,omitempty"`
	Action     string          `json:"action,omitempty"`
	Outcome    string          `json:"outcome,omitempty"`
	Code       *int32          `json:"code,omitempty"`
	Severity   string          `json:"severity,omitempty"`
	UserName   string          `json:"user_name,omitempty"`
	UserDomain string          `json:"user_domain,omitempty"`
	Process    string          `json:"process_name,omitempty"`
	ProcessID  *int32          `json:"process_id,omitempty"`
	SrcIP      string          `json:"src_ip,omitempty"`
	SrcPort    *int32          `json:"src_port,omitempty"`
	DstIP      string          `json:"dst_ip,omitempty"`
	DstPort    *int32          `json:"dst_port,omitempty"`
	Message    string          `json:"message,omitempty"`
	Fields     json.RawMessage `json:"fields,omitempty"`
	Raw        json.RawMessage `json:"raw,omitempty"`
}

// User is an authenticated console account.
type User struct {
	ID        string     `json:"id"`
	Email     string     `json:"email"`
	Name      string     `json:"name"`
	Role      string     `json:"role"`
	CreatedAt time.Time  `json:"created_at"`
	LastLogin *time.Time `json:"last_login,omitempty"`
}

// APIKey is the metadata view of a key; the plaintext secret is only ever
// shown once at creation.
type APIKey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Scopes     []string   `json:"scopes"`
	CreatedBy  string     `json:"created_by,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// Agent is a registered log-collection endpoint.
type Agent struct {
	ID        string    `json:"id"`
	Hostname  string    `json:"hostname"`
	Platform  string    `json:"platform"`
	Version   string    `json:"version"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Rule is a stored detection rule.
type Rule struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Slug        string          `json:"slug"`
	Description string          `json:"description,omitempty"`
	Type        string          `json:"type"` // sigma | match | threshold
	Status      string          `json:"status"`
	Severity    string          `json:"severity"`
	Definition  json.RawMessage `json:"definition"`
	Tactics     []string        `json:"attack_tactics,omitempty"`
	Techniques  []string        `json:"attack_techniques,omitempty"`
	Platforms   []string        `json:"platform,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// AlertEntity identifies what an alert is about (host, user, ip...).
type AlertEntity struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Host  string `json:"host,omitempty"`
}

// Alert is a triageable detection outcome.
type Alert struct {
	ID         string       `json:"id"`
	RuleID     string       `json:"rule_id,omitempty"`
	RuleName   string       `json:"rule_name"`
	Severity   string       `json:"severity"`
	RiskScore  int          `json:"risk_score"`
	Status     string       `json:"status"`
	Title      string       `json:"title"`
	Summary    string       `json:"summary,omitempty"`
	Entity     *AlertEntity `json:"entity"`
	EventCount int          `json:"event_count"`
	Tactics    []string     `json:"attack_tactics,omitempty"`
	Techniques []string     `json:"attack_techniques,omitempty"`
	AssignedTo string       `json:"assigned_to,omitempty"`
	IncidentID string       `json:"incident_id,omitempty"`
	FirstSeen  time.Time    `json:"first_seen"`
	LastSeen   time.Time    `json:"last_seen"`
	CreatedAt  time.Time    `json:"created_at"`
}

// Incident groups related alerts into an investigated campaign.
type Incident struct {
	ID           string    `json:"id"`
	Ref          string    `json:"ref"`
	Title        string    `json:"title"`
	Severity     string    `json:"severity"`
	Status       string    `json:"status"`
	Summary      string    `json:"summary,omitempty"`
	OwnerID      string    `json:"owner_id,omitempty"`
	Techniques   []string  `json:"attack_techniques,omitempty"`
	AlertCount   int       `json:"alert_count"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	ClosedAt     *time.Time `json:"closed_at,omitempty"`
}

// TimelineEntry is one row of an incident's investigation timeline.
type TimelineEntry struct {
	ID    int64     `json:"id"`
	TS    time.Time `json:"ts"`
	Kind  string    `json:"kind"` // alert | event | note | action
	RefID string    `json:"ref_id,omitempty"`
	Actor string    `json:"actor,omitempty"`
	Body  string    `json:"body"`
}
