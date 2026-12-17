package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"aegis/internal/detect"
	"aegis/internal/detect/sigmapack"
	"aegis/internal/models"
)

type ruleRequest struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Type        string          `json:"type"`
	Severity    string          `json:"severity"`
	Definition  json.RawMessage `json:"definition"`
	Tactics     []string        `json:"attack_tactics"`
	Techniques  []string        `json:"attack_techniques"`
	Platforms   []string        `json:"platform"`
	Status      string          `json:"status"`
}

func (s *Server) reloadEngine() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.engine.ReloadNow(ctx)
}

// handleListRules returns all rules.
func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.st.ListRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

// handleCreateRule stores a custom match/threshold rule.
func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	var req ruleRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.Type != "match" && req.Type != "threshold" {
		writeErr(w, http.StatusBadRequest, "type must be match or threshold (use sigma import for Sigma rules)")
		return
	}
	if !models.ValidSeverity(req.Severity) {
		writeErr(w, http.StatusBadRequest, "severity must be critical, high, medium, low or info")
		return
	}
	if len(req.Definition) == 0 {
		writeErr(w, http.StatusBadRequest, "definition is required")
		return
	}
	if _, _, err := detect.CompileDefinition(req.Type, req.Definition); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	p := principalFrom(r.Context())
	slug := req.Name
	createdBy := p.UserID
	rule, err := s.st.CreateRule(r.Context(), strings.TrimSpace(req.Name), detect.Slugify(slug),
		req.Description, req.Type, req.Severity, req.Definition,
		req.Tactics, req.Techniques, req.Platforms, &createdBy)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "rule storage failed")
		return
	}
	s.st.WriteAudit(r.Context(), p.Email, "rule.create", rule.Name, clientIP(r), "ok",
		map[string]any{"type": rule.Type, "severity": rule.Severity})
	s.reloadEngine()
	writeJSON(w, http.StatusCreated, rule)
}

// handlePatchRule toggles status or updates severity.
func (s *Server) handlePatchRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Status   *string `json:"status"`
		Severity *string `json:"severity"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Status != nil {
		st := strings.ToLower(*req.Status)
		if st != "enabled" && st != "disabled" {
			writeErr(w, http.StatusBadRequest, "status must be enabled or disabled")
			return
		}
		ok, err := s.st.UpdateRuleStatus(r.Context(), id, st)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "update failed")
			return
		}
		if !ok {
			writeErr(w, http.StatusNotFound, "rule not found")
			return
		}
		p := principalFrom(r.Context())
		s.st.WriteAudit(r.Context(), p.Email, "rule.status", id, clientIP(r), "ok", map[string]any{"status": st})
	}
	s.reloadEngine()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleDeleteRule removes a rule (admin only).
func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ok, err := s.st.DeleteRule(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "delete failed")
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "rule not found")
		return
	}
	p := principalFrom(r.Context())
	s.st.WriteAudit(r.Context(), p.Email, "rule.delete", id, clientIP(r), "ok", nil)
	s.reloadEngine()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleSigmaImport parses Sigma YAML and stores it as a rule.
func (s *Server) handleSigmaImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		YAML string `json:"yaml"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(req.YAML) == "" {
		writeErr(w, http.StatusBadRequest, "yaml field is required")
		return
	}
	res, err := detect.ParseSigma([]byte(req.YAML))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p := principalFrom(r.Context())
	createdBy := p.UserID
	rule, err := s.st.CreateRule(r.Context(), res.Name, res.Slug, res.Description,
		"sigma", res.Severity, res.Definition, res.Tactics, res.Techniques, res.Platforms, &createdBy)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "rule storage failed")
		return
	}
	s.st.WriteAudit(r.Context(), p.Email, "rule.sigma_import", rule.Name, clientIP(r), "ok", nil)
	s.reloadEngine()
	writeJSON(w, http.StatusCreated, rule)
}

// handleSigmaImportPack imports the bundled starter Sigma pack in one call,
// skipping rules whose slugs already exist.
func (s *Server) handleSigmaImportPack(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	createdBy := p.UserID

	imported, skipped := 0, 0
	errors := []map[string]string{}
	for _, name := range sigmapack.Names() {
		src, err := sigmapack.Read(name)
		if err != nil {
			errors = append(errors, map[string]string{"file": name, "error": err.Error()})
			continue
		}
		res, err := detect.ParseSigma(src)
		if err != nil {
			errors = append(errors, map[string]string{"file": name, "error": err.Error()})
			continue
		}
		// Skip when this pack rule was already imported.
		var exists bool
		if err := s.st.RuleSlugExists(r.Context(), res.Slug, &exists); err == nil && exists {
			skipped++
			continue
		}
		if _, err := s.st.CreateRule(r.Context(), res.Name, res.Slug, res.Description,
			"sigma", res.Severity, res.Definition, res.Tactics, res.Techniques, res.Platforms, &createdBy); err != nil {
			errors = append(errors, map[string]string{"file": name, "error": err.Error()})
			continue
		}
		s.st.WriteAudit(r.Context(), p.Email, "rule.sigma_import", res.Name, clientIP(r), "ok", nil)
		imported++
	}

	s.reloadEngine()
	writeJSON(w, http.StatusOK, map[string]any{"imported": imported, "skipped": skipped, "errors": errors})
}
