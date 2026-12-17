package api

import (
	"net/http"
	"strings"

	"aegis/internal/store"
)

type createIncidentRequest struct {
	Title       string   `json:"title"`
	Summary     string   `json:"summary"`
	Severity    string   `json:"severity"`
	AlertID     string   `json:"alert_id"` // optional: escalate an alert on creation
	Techniques  []string `json:"attack_techniques"`
}

// handleCreateIncident creates an incident, optionally escalating an alert.
func (s *Server) handleCreateIncident(w http.ResponseWriter, r *http.Request) {
	var req createIncidentRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	severity := req.Severity
	if req.AlertID != "" {
		// Inherit title/severity from the escalated alert when not provided.
		alert, err := s.st.GetAlertByID(r.Context(), req.AlertID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "alert lookup failed")
			return
		}
		if alert == nil {
			writeErr(w, http.StatusNotFound, "alert not found")
			return
		}
		if severity == "" {
			severity = alert.Severity
		}
		if strings.TrimSpace(req.Title) == "" {
			req.Title = alert.Title
		}
		if len(req.Techniques) == 0 {
			req.Techniques = alert.Techniques
		}
	}
	if strings.TrimSpace(req.Title) == "" {
		writeErr(w, http.StatusBadRequest, "title is required")
		return
	}
	if severity == "" {
		severity = "medium"
	}

	p := principalFrom(r.Context())
	inc, err := s.st.CreateIncident(r.Context(), strings.TrimSpace(req.Title), req.Summary, severity, p.UserID, req.Techniques)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "incident storage failed")
		return
	}

	if req.AlertID != "" {
		alert, err := s.st.LinkAlert(r.Context(), inc.ID, req.AlertID, p.Email)
		if err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		if alert != nil {
			s.hub.Broadcast(map[string]any{"type": "alert.updated", "alert": alert})
		}
	}

	s.st.WriteAudit(r.Context(), p.Email, "incident.create", inc.Ref, clientIP(r), "ok", nil)
	s.hub.Broadcast(map[string]any{"type": "incident.new", "incident": inc})
	writeJSON(w, http.StatusCreated, inc)
}

// handleListIncidents returns the incident register.
func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	incidents, total, err := s.st.ListIncidents(r.Context(), r.URL.Query().Get("status"), 0)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "incidents": incidents})
}

// handleGetIncident returns the detail bundle: incident + alerts + timeline.
func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inc, err := s.st.GetIncident(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "lookup failed")
		return
	}
	if inc == nil {
		writeErr(w, http.StatusNotFound, "incident not found")
		return
	}
	alerts, _ := s.st.GetIncidentAlerts(r.Context(), id)
	timeline, _ := s.st.GetIncidentTimeline(r.Context(), id)
	writeJSON(w, http.StatusOK, map[string]any{
		"incident": inc, "alerts": alerts, "timeline": timeline,
	})
}

// handlePatchIncident changes workflow status or the summary.
func (s *Server) handlePatchIncident(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Status  *string `json:"status"`
		Summary *string `json:"summary"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	p := principalFrom(r.Context())
	if req.Summary != nil {
		if err := s.st.UpdateIncidentSummary(r.Context(), id, *req.Summary); err != nil {
			writeErr(w, http.StatusInternalServerError, "update failed")
			return
		}
	}
	if req.Status != nil {
		if !store.ValidIncidentStatus(*req.Status) {
			writeErr(w, http.StatusBadRequest, "status must be open, investigating, contained or closed")
			return
		}
		inc, err := s.st.UpdateIncidentStatus(r.Context(), id, *req.Status, p.Email)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "update failed")
			return
		}
		if inc == nil {
			writeErr(w, http.StatusNotFound, "incident not found")
			return
		}
		s.st.WriteAudit(r.Context(), p.Email, "incident.status_update", inc.Ref, clientIP(r), "ok",
			map[string]any{"status": *req.Status})
		s.hub.Broadcast(map[string]any{"type": "incident.updated", "incident": inc})
	}

	inc, err := s.st.GetIncident(r.Context(), id)
	if err != nil || inc == nil {
		writeErr(w, http.StatusNotFound, "incident not found")
		return
	}
	writeJSON(w, http.StatusOK, inc)
}

// handleAddIncidentNote appends an analyst note.
func (s *Server) handleAddIncidentNote(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Body string `json:"body"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(req.Body) == "" {
		writeErr(w, http.StatusBadRequest, "body is required")
		return
	}
	p := principalFrom(r.Context())
	note, err := s.st.AddIncidentNote(r.Context(), id, p.Email, strings.TrimSpace(req.Body))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "note storage failed")
		return
	}
	s.hub.Broadcast(map[string]any{"type": "incident.updated", "id": id})
	writeJSON(w, http.StatusCreated, note)
}

// handleLinkAlertToIncident attaches an existing alert.
func (s *Server) handleLinkAlertToIncident(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		AlertID string `json:"alert_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.AlertID == "" {
		writeErr(w, http.StatusBadRequest, "alert_id is required")
		return
	}
	p := principalFrom(r.Context())
	alert, err := s.st.LinkAlert(r.Context(), id, req.AlertID, p.Email)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if alert == nil {
		writeErr(w, http.StatusNotFound, "alert not found")
		return
	}
	s.st.WriteAudit(r.Context(), p.Email, "incident.link_alert", id, clientIP(r), "ok",
		map[string]any{"alert_id": req.AlertID})
	s.hub.Broadcast(map[string]any{"type": "alert.updated", "alert": alert})
	writeJSON(w, http.StatusOK, alert)
}
