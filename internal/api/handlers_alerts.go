package api

import (
	"net/http"
	"strconv"
)

var validAlertStatuses = map[string]bool{"new": true, "acknowledged": true, "resolved": true, "closed": true}

// handleListAlerts is the triage list.
func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, offset := 0, 0
	var err error
	if v := q.Get("limit"); v != "" {
		limit, err = strconv.Atoi(v)
		if err != nil || limit < 1 {
			writeErr(w, http.StatusBadRequest, "limit: must be a positive integer")
			return
		}
	}
	if v := q.Get("offset"); v != "" {
		offset, err = strconv.Atoi(v)
		if err != nil || offset < 0 {
			writeErr(w, http.StatusBadRequest, "offset: must be a non-negative integer")
			return
		}
	}
	alerts, total, err := s.st.ListAlerts(r.Context(), q.Get("status"), q.Get("severity"), limit, offset)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "alerts": alerts})
}

// handlePatchAlert updates triage status (and records it in the audit log).
func (s *Server) handlePatchAlert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Status string `json:"status"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	status := req.Status
	if !validAlertStatuses[status] {
		writeErr(w, http.StatusBadRequest, "status must be new, acknowledged, resolved or closed")
		return
	}
	alert, err := s.st.UpdateAlertStatus(r.Context(), id, status)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	if alert == nil {
		writeErr(w, http.StatusNotFound, "alert not found")
		return
	}
	p := principalFrom(r.Context())
	s.st.WriteAudit(r.Context(), p.Email, "alert.status_update", alert.ID, clientIP(r), "ok",
		map[string]any{"status": status})
	s.hub.Broadcast(map[string]any{"type": "alert.updated", "alert": alert})
	writeJSON(w, http.StatusOK, alert)
}

// handleAlertEvidence returns the raw events backing an alert.
func (s *Server) handleAlertEvidence(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	events, err := s.st.GetAlertEvidence(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

// handleDeleteAllAlerts deletes all alerts (admin only).
func (s *Server) handleDeleteAllAlerts(w http.ResponseWriter, r *http.Request) {
	if err := s.st.DeleteAllAlerts(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to delete alerts")
		return
	}
	s.st.WriteAudit(r.Context(), principalFrom(r.Context()).Email, "alert.delete_all", "all", clientIP(r), "ok", nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
