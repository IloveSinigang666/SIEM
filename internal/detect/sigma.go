package detect

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// SigmaRule is the parsed YAML document of a Sigma detection rule.
type sigmaDoc struct {
	Title       string `yaml:"title"`
	ID          string `yaml:"id"`
	Status      string `yaml:"status"`
	Description string `yaml:"description"`
	Author      string `yaml:"author"`
	Level       string `yaml:"level"`
	Logsource   struct {
		Product   string `yaml:"product"`
		Service   string `yaml:"service"`
		Category  string `yaml:"category"`
		Definition string `yaml:"definition"`
	} `yaml:"logsource"`
	Detection map[string]any `yaml:"detection"`
	Tags      []string       `yaml:"tags"`
}

// SigmaResult is the outcome of translating a Sigma rule into our storage
// format.
type SigmaResult struct {
	Name        string
	Slug        string
	Description string
	Severity    string
	Tactics     []string
	Techniques  []string
	Platforms   []string
	Definition  []byte
}

var sigmaTacticNames = map[string]string{
	"attack.reconnaissance": "Reconnaissance",
	"attack.resource_development": "Resource Development",
	"attack.initial_access": "Initial Access",
	"attack.execution": "Execution",
	"attack.persistence": "Persistence",
	"attack.privilege_escalation": "Privilege Escalation",
	"attack.defense_evasion": "Defense Evasion",
	"attack.credential_access": "Credential Access",
	"attack.discovery": "Discovery",
	"attack.lateral_movement": "Lateral Movement",
	"attack.collection": "Collection",
	"attack.command_and_control": "Command and Control",
	"attack.c2": "Command and Control",
	"attack.exfiltration": "Exfiltration",
	"attack.impact": "Impact",
}

var sigmaLevels = map[string]string{
	"critical": "critical", "high": "high", "medium": "medium",
	"low": "low", "informational": "info", "info": "info",
}

// ParseSigma translates Sigma YAML into a storable rule definition.
// Supported condition grammar: single selection, "a or b", "1 of x*",
// "all of x*", "selection and not filter". Selection values support wildcards
// and the contains/startswith/endswith/re/all field modifiers.
func ParseSigma(src []byte) (*SigmaResult, error) {
	var doc sigmaDoc
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, fmt.Errorf("sigma: invalid YAML: %w", err)
	}
	if strings.TrimSpace(doc.Title) == "" {
		return nil, fmt.Errorf("sigma: title is required")
	}
	if len(doc.Detection) == 0 {
		return nil, fmt.Errorf("sigma: detection section is required")
	}

	condition, _ := doc.Detection["condition"].(string)
	condition = strings.TrimSpace(condition)
	if condition == "" {
		return nil, fmt.Errorf("sigma: detection.condition is required")
	}

	// selections: name -> OR-branches of AND-cond lists
	selections := map[string][][]CondJSON{}
	names := []string{}
	for key, raw := range doc.Detection {
		if key == "condition" || key == "timeframe" {
			continue
		}
		branches, err := sigmaSelectionBranches(raw)
		if err != nil {
			return nil, fmt.Errorf("sigma: selection %q: %w", key, err)
		}
		selections[strings.ToLower(key)] = branches
		names = append(names, strings.ToLower(key))
	}
	sort.Strings(names)

	md, err := sigmaBuildMatch(condition, selections)
	if err != nil {
		return nil, fmt.Errorf("sigma: condition: %w", err)
	}

	sev := "medium"
	if l, ok := sigmaLevels[strings.ToLower(strings.TrimSpace(doc.Level))]; ok {
		sev = l
	}

	tactics, techniques := sigmaTags(doc.Tags)
	platforms := []string{}
	switch strings.ToLower(doc.Logsource.Product) {
	case "windows":
		platforms = append(platforms, "windows")
	case "linux":
		platforms = append(platforms, "linux")
	case "macos":
		platforms = append(platforms, "macos")
	}

	defJSON, err := json.Marshal(map[string]any{"match": md})
	if err != nil {
		return nil, fmt.Errorf("sigma: encode definition: %w", err)
	}

	slug := Slugify(doc.Title)
	if doc.ID != "" {
		// Prefer the stable Sigma UUID-derived slug when present.
		slug = "sigma-" + Slugify(doc.ID)
	}

	desc := strings.TrimSpace(doc.Description)
	if doc.Author != "" {
		desc = desc + " (author: " + doc.Author + ")"
	}

	return &SigmaResult{
		Name:        strings.TrimSpace(doc.Title),
		Slug:        slug,
		Description: desc,
		Severity:    sev,
		Tactics:     tactics,
		Techniques:  techniques,
		Platforms:   platforms,
		Definition:  defJSON,
	}, nil
}

// sigmaSelectionBranches converts one selection (map or list of maps) into OR
// branches, each a flat AND-condition list.
func sigmaSelectionBranches(raw any) ([][]CondJSON, error) {
	switch v := raw.(type) {
	case map[string]any:
		return sigmaMapBranches(v)
	case []any:
		branches := [][]CondJSON{}
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("list selections must contain maps")
			}
			b, err := sigmaMapBranches(m)
			if err != nil {
				return nil, err
			}
			branches = append(branches, b...)
		}
		return branches, nil
	default:
		return nil, fmt.Errorf("must be a map or a list of maps")
	}
}

// sigmaMapBranches expands a selection map: fields AND together, list values
// OR (via cartesian expansion, capped).
func sigmaMapBranches(m map[string]any) ([][]CondJSON, error) {
	type fieldSpec struct {
		conds   []CondJSON // OR within the field
		require bool       // "all" modifier: values AND instead of OR
	}
	specs := []fieldSpec{}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, full := range keys {
		parts := strings.Split(full, "|")
		base := strings.TrimSpace(parts[0])
		mods := map[string]bool{}
		for _, p := range parts[1:] {
			mods[strings.ToLower(strings.TrimSpace(p))] = true
		}
		for mod := range mods {
			switch mod {
			case "contains", "startswith", "endswith", "re", "all":
			default:
				return nil, fmt.Errorf("unsupported field modifier %q on %q", mod, base)
			}
		}

		op := "equals"
		switch {
		case mods["contains"]:
			op = "contains"
		case mods["startswith"]:
			op = "startswith"
		case mods["endswith"]:
			op = "endswith"
		case mods["re"]:
			op = "regex"
		}

		vals := []any{}
		switch v := m[full].(type) {
		case []any:
			vals = v
		case nil:
			return nil, fmt.Errorf("field %q: null values are not supported yet", base)
		default:
			vals = []any{v}
		}

		conds := []CondJSON{}
		var requireAll bool
		for _, v := range vals {
			s, ok := scalarString(v)
			if !ok {
				return nil, fmt.Errorf("field %q: unsupported value type %T", base, v)
			}
			useOp := op
			if op == "equals" {
				useOp = wildcardOp(s)
				s = stripWildcards(s, useOp)
			}
			conds = append(conds, CondJSON{Field: base, Op: useOp, Value: s})
		}
		if len(conds) == 0 {
			return nil, fmt.Errorf("field %q: no values", base)
		}
		if mods["all"] {
			requireAll = true
		}
		specs = append(specs, fieldSpec{conds: conds, require: requireAll})
	}

	// Cartesian expansion of OR-fields into branches (capped).
	branches := [][]CondJSON{{}}
	for _, sp := range specs {
		next := [][]CondJSON{}
		for _, branch := range branches {
			if sp.require {
				b := append(append([]CondJSON{}, branch...), sp.conds...)
				next = append(next, b)
				continue
			}
			for _, c := range sp.conds {
				if len(next) >= 32 {
					break
				}
				b := append(append([]CondJSON{}, branch...), c)
				next = append(next, b)
			}
		}
		branches = next
		if len(branches) >= 32 {
			branches = branches[:32]
		}
	}
	return branches, nil
}

// sigmaBuildMatch interprets the condition string and assembles the matchDef.
func sigmaBuildMatch(condition string, selections map[string][][]CondJSON) (*MatchDefJSON, error) {
	cond := strings.ToLower(strings.TrimSpace(condition))
	md := &MatchDefJSON{}

	posPart, negPart := cond, ""
	if idx := strings.Index(cond, " and not "); idx >= 0 {
		posPart = strings.TrimSpace(cond[:idx])
		negPart = strings.TrimSpace(cond[idx+len(" and not "):])
	}

	posGroups, allMode, err := sigmaPositiveSelectors(posPart, selections)
	if err != nil {
		return nil, err
	}
	if len(posGroups) == 0 {
		return nil, fmt.Errorf("no selection matched condition %q", condition)
	}

	if allMode {
		// "all of x*": every matched selection must hold. Flatten the first
		// branch of each selection into the AND list (documented limitation).
		for _, sel := range posGroups {
			if len(sel) == 0 || len(sel[0]) == 0 {
				continue
			}
			md.All = append(md.All, sel[0]...)
		}
	} else if len(posGroups) == 1 {
		// Single selection: if it has one branch, its conds are pure AND;
		// multiple branches become OR groups.
		branches := posGroups[0]
		if len(branches) == 1 {
			md.All = append(md.All, branches[0]...)
		} else {
			md.Any = append(md.Any, mergeBranches(branches)...)
		}
	} else {
		// Several selections OR'd: each contributes its first branch.
		for _, sel := range posGroups {
			if len(sel) > 0 {
				md.Any = append(md.Any, sel[0]...)
			}
		}
	}

	if negPart != "" {
		negSel, _, err := sigmaPositiveSelectors(negPart, selections)
		if err != nil {
			return nil, fmt.Errorf("negative part: %w", err)
		}
		// Exclusion semantics: the event is dropped when ALL conditions of
		// the merged negative selections match. First branch of each
		// selection is used (documented limitation for multi-branch filters).
		for _, sel := range negSel {
			if len(sel) > 0 {
				md.Not = append(md.Not, sel[0]...)
			}
		}
	}
	return md, nil
}

// sigmaPositiveSelectors resolves a selector expression ("sel1", "1 of x*",
// "all of them") into a list of selection branch-sets. The bool result marks
// "all of" semantics.
func sigmaPositiveSelectors(expr string, selections map[string][][]CondJSON) ([][][]CondJSON, bool, error) {
	expr = strings.TrimSpace(expr)
	parts := strings.Split(expr, " or ")
	groups := [][][]CondJSON{}
	allMode := false

	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		lower := strings.ToLower(p)
		switch {
		case lower == "all of them" || lower == "all of selection*":
			for _, name := range sortedKeys(selections) {
				groups = append(groups, selections[name])
			}
			allMode = true
		case strings.HasPrefix(lower, "all of "):
			pat := strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(lower, "all of ")), "*")
			for _, name := range sortedKeys(selections) {
				if strings.Contains(name, pat) {
					groups = append(groups, selections[name])
				}
			}
			allMode = true
		case strings.HasPrefix(lower, "1 of them") || strings.HasPrefix(lower, "any of them"):
			for _, name := range sortedKeys(selections) {
				groups = append(groups, selections[name])
			}
		case strings.HasPrefix(lower, "1 of ") || strings.HasPrefix(lower, "any of "):
			raw := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(lower, "1 of "), "any of "), "x of ")
			pat := strings.TrimSuffix(raw, "*")
			for _, name := range sortedKeys(selections) {
				if strings.Contains(name, pat) {
					groups = append(groups, selections[name])
				}
			}
		default:
			sel, ok := selections[p]
			if !ok {
				// Tolerate "sel and sel" (AND across selections) by treating
				// the whole tail as one name lookup per token.
				toks := strings.Split(p, " and ")
				found := true
				for _, t := range toks {
					s2, ok2 := selections[strings.TrimSpace(t)]
					if !ok2 {
						found = false
						break
					}
					groups = append(groups, s2)
				}
				if !found {
					return nil, false, fmt.Errorf("unknown selection %q", p)
				}
				allMode = true // AND across selections
				continue
			}
			groups = append(groups, sel)
		}
	}
	return groups, allMode, nil
}

func mergeBranches(branches [][]CondJSON) []CondJSON {
	out := []CondJSON{}
	for _, b := range branches {
		out = append(out, b...)
	}
	return out
}

func sigmaTags(tags []string) (tactics, techniques []string) {
	tmap := map[string]bool{}
	techMap := map[string]bool{}
	for _, t := range tags {
		lt := strings.ToLower(strings.TrimSpace(t))
		if name, ok := sigmaTacticNames[lt]; ok {
			tmap[name] = true
			continue
		}
		if strings.HasPrefix(lt, "attack.t") {
			code := strings.ToUpper(strings.TrimPrefix(lt, "attack."))
			if regexp.MustCompile(`^T\d{4}(\.\d{3})?$`).MatchString(code) {
				techMap[code] = true
			}
		}
	}
	for k := range tmap {
		tactics = append(tactics, k)
	}
	for k := range techMap {
		techniques = append(techniques, k)
	}
	sort.Strings(tactics)
	sort.Strings(techniques)
	return tactics, techniques
}

func wildcardOp(s string) string {
	if !strings.Contains(s, "*") && !strings.Contains(s, "?") {
		return "equals"
	}
	hasLead := strings.HasPrefix(s, "*")
	hasTrail := strings.HasSuffix(s, "*")
	inner := strings.TrimSuffix(strings.TrimPrefix(s, "*"), "*")
	if !strings.Contains(inner, "*") {
		switch {
		case hasLead && hasTrail:
			return "contains"
		case hasLead:
			return "endswith"
		case hasTrail:
			return "startswith"
		}
	}
	return "regex"
}

func stripWildcards(s string, op string) string {
	if op != "regex" {
		return strings.ReplaceAll(s, "*", "")
	}
	// Build a regex: escape everything except * and ? wildcards.
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(s[i])))
		}
	}
	return "^" + b.String() + "$"
}

func scalarString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case int:
		return fmt.Sprint(x), true
	case float64:
		return fmt.Sprint(x), true
	case bool:
		return fmt.Sprint(x), true
	default:
		return "", false
	}
}

// Slugify converts a rule title into a URL-safe slug.
func Slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := true
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

func sortedKeys(m map[string][][]CondJSON) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
