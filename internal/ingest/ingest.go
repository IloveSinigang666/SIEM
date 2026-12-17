// Package ingest normalizes incoming log records into the common event model.
package ingest

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"aegis/internal/models"
)

// IngestEvent is the wire format accepted by POST /api/v1/ingest/events.
// Only "host" and "category" are effectively required; everything else is
// optional and normalized.
type IngestEvent struct {
	TS       string         `json:"ts"`
	Source   string         `json:"source"`
	AgentID  string         `json:"agent_id"`
	Host     string         `json:"host"`
	Category string         `json:"category"`
	Action   string         `json:"action"`
	Outcome  string         `json:"outcome"`
	Code     *int32         `json:"code"`
	Severity string         `json:"severity"`
	User     *UserRef       `json:"user"`
	Process  *ProcessRef    `json:"process"`
	Src      *Endpoint      `json:"src"`
	Dst      *Endpoint      `json:"dst"`
	Message  string         `json:"message"`
	Fields   map[string]any `json:"fields"`
}

type UserRef struct {
	Name   string `json:"name"`
	Domain string `json:"domain"`
}

type ProcessRef struct {
	Name string `json:"name"`
	PID  *int32 `json:"pid"`
}

type Endpoint struct {
	IP   string `json:"ip"`
	Port *int32 `json:"port"`
}

var validSources = map[string]bool{"agent": true, "syslog": true, "api": true}

// Normalize validates and maps an IngestEvent to the storage model.
// now is used when the event carries no timestamp.
func Normalize(in *IngestEvent, now time.Time) (models.Event, error) {
	e := models.Event{TS: now}

	if in.TS != "" {
		t, err := time.Parse(time.RFC3339Nano, in.TS)
		if err != nil {
			return e, fmt.Errorf("ts: must be RFC3339 (got %q)", in.TS)
		}
		if t.After(now.Add(24 * time.Hour)) {
			return e, fmt.Errorf("ts: more than 24h in the future")
		}
		e.TS = t
	}

	e.SourceType = strings.ToLower(strings.TrimSpace(in.Source))
	if e.SourceType == "" {
		e.SourceType = "api"
	}
	if !validSources[e.SourceType] {
		return e, fmt.Errorf("source: must be agent, syslog or api")
	}

	e.AgentID = strings.TrimSpace(in.AgentID)
	e.Host = strings.TrimSpace(in.Host)
	if e.Host == "" {
		return e, fmt.Errorf("host: is required")
	}

	e.Category = strings.ToLower(strings.TrimSpace(in.Category))
	if e.Category == "" {
		e.Category = "other"
	}
	e.Action = strings.TrimSpace(in.Action)

	e.Outcome = strings.ToLower(strings.TrimSpace(in.Outcome))
	switch e.Outcome {
	case "", "unknown":
		e.Outcome = "unknown"
	case "success", "failure":
	default:
		return e, fmt.Errorf("outcome: must be success, failure or unknown")
	}

	if in.Severity != "" {
		s := strings.ToLower(strings.TrimSpace(in.Severity))
		if !models.ValidSeverity(s) {
			return e, fmt.Errorf("severity: unknown level %q", s)
		}
		e.Severity = s
	} else {
		e.Severity = "info"
	}

	if in.User != nil {
		e.UserName = strings.TrimSpace(in.User.Name)
		e.UserDomain = strings.TrimSpace(in.User.Domain)
	}
	if in.Process != nil {
		e.Process = strings.TrimSpace(in.Process.Name)
		e.ProcessID = in.Process.PID
	}

	for _, ep := range []*Endpoint{in.Src, in.Dst} {
		if ep == nil {
			continue
		}
		if ep.IP != "" && net.ParseIP(ep.IP) == nil {
			return e, fmt.Errorf("ip: invalid address %q", ep.IP)
		}
		if ep.Port != nil && (*ep.Port < 0 || *ep.Port > 65535) {
			return e, fmt.Errorf("port: out of range")
		}
	}
	if in.Src != nil {
		e.SrcIP, e.SrcPort = in.Src.IP, in.Src.Port
	}
	if in.Dst != nil {
		e.DstIP, e.DstPort = in.Dst.IP, in.Dst.Port
	}

	e.Code = in.Code
	e.Message = strings.TrimSpace(in.Message)

	if len(in.Fields) > 0 {
		b, err := json.Marshal(in.Fields)
		if err != nil {
			return e, fmt.Errorf("fields: %w", err)
		}
		e.Fields = b
	} else {
		e.Fields = json.RawMessage("{}")
	}

	// Keep the exact payload the client sent for forensics.
	if raw, err := json.Marshal(in); err == nil {
		e.Raw = raw
	} else {
		e.Raw = json.RawMessage("{}")
	}
	return e, nil
}
