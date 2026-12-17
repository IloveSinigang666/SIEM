package api

import (
	"net/http"

	"aegis/internal/attack"
)

type techniqueCoverage struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Covered bool   `json:"covered"`
	Active  int    `json:"active"`
}

type tacticCoverage struct {
	Key        string              `json:"key"`
	Name       string              `json:"name"`
	Techniques []techniqueCoverage `json:"techniques"`
}

type attackCoverage struct {
	Tactics          []tacticCoverage `json:"tactics"`
	Covered          int              `json:"covered"`
	Total            int              `json:"total"`
	ActiveTechniques int              `json:"active_techniques"`
	UnmappedRules    int              `json:"unmapped_rules"`
}

// handleAttackCoverage computes MITRE ATT&CK coverage: which catalog
// techniques have enabled rules ("covered") and which have open alerts
// ("active").
func (s *Server) handleAttackCoverage(w http.ResponseWriter, r *http.Request) {
	covered, err := s.st.EnabledTechniqueSet(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "coverage failed")
		return
	}
	active, err := s.st.ActiveTechniqueCounts(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "coverage failed")
		return
	}

	out := attackCoverage{Tactics: []tacticCoverage{}}
	seen := map[string]bool{}

	for _, key := range attack.TacticKeys {
		tc := tacticCoverage{Key: key, Name: attack.TacticNames[key], Techniques: []techniqueCoverage{}}
		for _, tech := range attack.Catalog {
			if tech.Tactic != key {
				continue
			}
			cell := techniqueCoverage{
				ID:      tech.ID,
				Name:    tech.Name,
				Covered: covered[tech.ID],
				Active:  active[tech.ID],
			}
			tc.Techniques = append(tc.Techniques, cell)
			seen[tech.ID] = true
			if cell.Covered {
				out.Covered++
			}
			if cell.Active > 0 {
				out.ActiveTechniques++
			}
		}
		out.Total += len(tc.Techniques)
		out.Tactics = append(out.Tactics, tc)
	}

	// Techniques referenced by rules but absent from the catalog.
	for id := range covered {
		if !seen[id] {
			out.UnmappedRules++
		}
	}

	writeJSON(w, http.StatusOK, out)
}
