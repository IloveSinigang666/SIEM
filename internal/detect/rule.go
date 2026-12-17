// Package detect implements the rule engine: compiled stream rules evaluated
// per event, threshold rules evaluated over in-memory sliding windows, and the
// alert pipeline (dedup, risk scoring, broadcast).
package detect

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"aegis/internal/models"
)

// ---- definitions (JSONB storage format) ----

// CondJSON is one matching condition as stored in a rule definition.
type CondJSON struct {
	Field  string   `json:"field"`
	Op     string   `json:"op"`
	Value  any      `json:"value,omitempty"`
	Values []string `json:"values,omitempty"`
}

// MatchDefJSON is a per-event (stream) rule definition.
type MatchDefJSON struct {
	All []CondJSON `json:"all,omitempty"`
	Any []CondJSON `json:"any,omitempty"`
	// Not excludes the event when all listed conditions match
	// (Sigma's "selection and not filter").
	Not []CondJSON `json:"not,omitempty"`
}

// ThresholdDefJSON is an aggregation rule definition.
type ThresholdDefJSON struct {
	Where      []CondJSON `json:"where,omitempty"`
	GroupBy    string     `json:"group_by"`
	Count      int        `json:"count"`
	WindowSecs int        `json:"window_secs"`
}

// DefinitionJSON is the top-level rule definition envelope.
type DefinitionJSON struct {
	Match     *MatchDefJSON     `json:"match,omitempty"`
	Threshold *ThresholdDefJSON `json:"threshold,omitempty"`
}

// ---- compiled form ----

type opFunc func(field, value string) bool

type cond struct {
	canonical string
	op        string
	value     string
	values    []string
	re        *regexp.Regexp
	fn        opFunc
}

// CompiledRule is a fully compiled, immutable rule ready for evaluation.
type CompiledRule struct {
	ID         string
	Name       string
	Type       string // sigma | match | threshold
	Severity   string
	Tactics    []string
	Techniques []string

	Match     *matchDef
	Threshold *thresholdDef
}

type matchDef struct {
	all       []cond
	anyGroups [][]cond // at least one group must fully match (if non-empty)
	not       [][]cond // excluded if any group fully matches
}

type thresholdDef struct {
	where  []cond
	group  string // canonical field to group by
	count  int
	window time.Duration
}

var validOps = map[string]bool{
	"equals": true, "not_equals": true, "contains": true,
	"startswith": true, "endswith": true, "regex": true, "in": true,
}

// CompileDefinition validates a stored definition and returns the compiled rule
// body. Type must be match, threshold or sigma (sigma compiles like match).
func CompileDefinition(ruleType string, def []byte) (*matchDef, *thresholdDef, error) {
	var dj DefinitionJSON
	if err := json.Unmarshal(def, &dj); err != nil {
		return nil, nil, fmt.Errorf("definition: invalid JSON: %w", err)
	}
	switch ruleType {
	case "match", "sigma":
		if dj.Match == nil {
			return nil, nil, fmt.Errorf(`definition: {"match": {...}} is required for %s rules`, ruleType)
		}
		md, err := compileMatch(dj.Match)
		return md, nil, err
	case "threshold":
		if dj.Threshold == nil {
			return nil, nil, fmt.Errorf(`definition: {"threshold": {...}} is required for threshold rules`)
		}
		td, err := compileThreshold(dj.Threshold)
		return nil, td, err
	default:
		return nil, nil, fmt.Errorf("unsupported rule type %q", ruleType)
	}
}

func compileMatch(m *MatchDefJSON) (*matchDef, error) {
	out := &matchDef{}
	var err error
	if out.all, err = compileConds(m.All); err != nil {
		return nil, err
	}
	if len(m.Any) > 0 {
		anyConds, err := compileConds(m.Any)
		if err != nil {
			return nil, err
		}
		out.anyGroups = [][]cond{anyConds}
	}
	if len(m.Not) > 0 {
		notConds, err := compileConds(m.Not)
		if err != nil {
			return nil, fmt.Errorf("not: %w", err)
		}
		out.not = [][]cond{notConds}
	}
	return out, nil
}

func compileThreshold(t *ThresholdDefJSON) (*thresholdDef, error) {
	where, err := compileConds(t.Where)
	if err != nil {
		return nil, err
	}
	group := canonicalField(t.GroupBy)
	if group == "" {
		return nil, fmt.Errorf("threshold.group_by: field is required")
	}
	if t.Count < 2 {
		return nil, fmt.Errorf("threshold.count: must be >= 2")
	}
	if t.WindowSecs < 10 {
		return nil, fmt.Errorf("threshold.window_secs: must be >= 10")
	}
	return &thresholdDef{where: where, group: group, count: t.Count, window: time.Duration(t.WindowSecs) * time.Second}, nil
}

func compileConds(in []CondJSON) ([]cond, error) {
	out := make([]cond, 0, len(in))
	for i, c := range in {
		if c.Field == "" {
			return nil, fmt.Errorf("condition %d: field is required", i)
		}
		if !validOps[c.Op] {
			return nil, fmt.Errorf("condition %d (%s): unknown op %q", i, c.Field, c.Op)
		}
		cc := cond{canonical: canonicalField(c.Field), op: c.Op}
		if cc.canonical == "" {
			return nil, fmt.Errorf("condition %d: field is required", i)
		}
		switch c.Op {
		case "in":
			if len(c.Values) == 0 {
				return nil, fmt.Errorf("condition %d (%s): values list is required for op in", i, c.Field)
			}
			cc.values = c.Values
		case "regex":
			s, ok := condString(c)
			if !ok {
				return nil, fmt.Errorf("condition %d (%s): value required for regex", i, c.Field)
			}
			re, err := regexp.Compile(s)
			if err != nil {
				return nil, fmt.Errorf("condition %d (%s): regex: %w", i, c.Field, err)
			}
			cc.re = re
		default:
			s, ok := condString(c)
			if !ok {
				return nil, fmt.Errorf("condition %d (%s): value required", i, c.Field)
			}
			cc.value = s
		}
		out = append(out, cc)
	}
	return out, nil
}

func condString(c CondJSON) (string, bool) {
	switch v := c.Value.(type) {
	case string:
		return v, true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case int:
		return strconv.Itoa(v), true
	case bool:
		return strconv.FormatBool(v), true
	case nil:
		return "", false
	default:
		b, err := json.Marshal(v)
		return string(b), err == nil
	}
}

func (c *cond) matches(ev *models.Event, fields map[string]any) bool {
	val := fieldValue(ev, fields, c.canonical)
	switch c.op {
	case "equals":
		return val == c.value
	case "not_equals":
		return val != c.value
	case "contains":
		return strings.Contains(strings.ToLower(val), strings.ToLower(c.value))
	case "startswith":
		return strings.HasPrefix(val, c.value)
	case "endswith":
		return strings.HasSuffix(val, c.value)
	case "regex":
		return c.re != nil && c.re.MatchString(val)
	case "in":
		for _, v := range c.values {
			if val == v {
				return true
			}
		}
		return false
	}
	return false
}

func (m *matchDef) matches(ev *models.Event, fields map[string]any) bool {
	for i := range m.all {
		if !m.all[i].matches(ev, fields) {
			return false
		}
	}
	if len(m.anyGroups) > 0 {
		ok := false
		for _, g := range m.anyGroups {
			all := true
			for i := range g {
				if !g[i].matches(ev, fields) {
					all = false
					break
				}
			}
			if all {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	for _, g := range m.not {
		all := true
		for i := range g {
			if !g[i].matches(ev, fields) {
				all = false
				break
			}
		}
		if all {
			return false // matches the exclusion filter
		}
	}
	return true
}

func (t *thresholdDef) matchesWhere(ev *models.Event, fields map[string]any) bool {
	for i := range t.where {
		if !t.where[i].matches(ev, fields) {
			return false
		}
	}
	return true
}

// ---- field resolution ----

// fieldAliases maps rule field names (and common Sigma names) to canonical
// event fields. Unknown names fall back to the event's fields JSONB.
var fieldAliases = map[string]string{
	"host": "host", "computer": "host", "computername": "host", "hostname": "host",
	"category": "category", "event_category": "category",
	"action": "action", "event_action": "action",
	"outcome": "outcome", "event_outcome": "outcome",
	"severity": "severity",
	"user": "user", "user_name": "user", "username": "user",
	"targetusername": "user", "subjectusername": "user", "accountname": "user",
	"process": "process", "process_name": "process", "image": "process", "processname": "process",
	"src_ip": "src_ip", "source_ip": "src_ip", "sourceaddress": "src_ip", "ipaddress": "src_ip",
	"dst_ip": "dst_ip", "destination_ip": "dst_ip", "targetip": "dst_ip", "destinationaddress": "dst_ip",
	"dst_port": "dst_port", "destination_port": "dst_port", "port": "dst_port",
	"src_port": "src_port", "source_port": "src_port",
	"message": "message", "msg": "message",
	"agent_id": "agent_id",
	"source": "source", "source_type": "source",
	"code": "code", "event_code": "code", "eventid": "code",
}

func canonicalField(name string) string {
	if name == "" {
		return ""
	}
	key := strings.ToLower(strings.TrimSpace(name))
	if c, ok := fieldAliases[key]; ok {
		return c
	}
	// Unknown field: keep verbatim; resolved from the fields JSONB at eval time.
	return "fields:" + key
}

func fieldValue(ev *models.Event, fields map[string]any, canonical string) string {
	switch canonical {
	case "host":
		return ev.Host
	case "category":
		return ev.Category
	case "action":
		return ev.Action
	case "outcome":
		return ev.Outcome
	case "severity":
		return ev.Severity
	case "user":
		return ev.UserName
	case "user_domain":
		return ev.UserDomain
	case "process":
		return ev.Process
	case "src_ip":
		return ev.SrcIP
	case "dst_ip":
		return ev.DstIP
	case "dst_port":
		if ev.DstPort != nil {
			return strconv.FormatInt(int64(*ev.DstPort), 10)
		}
		return ""
	case "src_port":
		if ev.SrcPort != nil {
			return strconv.FormatInt(int64(*ev.SrcPort), 10)
		}
		return ""
	case "message":
		return ev.Message
	case "agent_id":
		return ev.AgentID
	case "source":
		return ev.SourceType
	case "code":
		if ev.Code != nil {
			return strconv.FormatInt(int64(*ev.Code), 10)
		}
		return ""
	default:
		if strings.HasPrefix(canonical, "fields:") && fields != nil {
			v, ok := fields[strings.TrimPrefix(canonical, "fields:")]
			if ok && v != nil {
				return fmt.Sprint(v)
			}
		}
		return ""
	}
}

// entityLabel turns a canonical group field into a human label for alerts.
func entityLabel(canonical string) string {
	switch canonical {
	case "user":
		return "user"
	case "host":
		return "host"
	case "src_ip":
		return "source ip"
	case "dst_ip":
		return "destination ip"
	case "process":
		return "process"
	default:
		return strings.TrimPrefix(canonical, "fields:")
	}
}

func parseFields(ev *models.Event) map[string]any {
	if len(ev.Fields) == 0 {
		return nil
	}
	m := map[string]any{}
	if err := json.Unmarshal(ev.Fields, &m); err != nil {
		return nil
	}
	return m
}
