package api

import (
	"net/http"
	"strconv"
	"time"

	"aegis/internal/store"
)

// handleListEvents implements the Event Explorer query endpoint.
// Query params: from, to, host, category, user, severity, outcome, q, limit, offset
func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	f := store.EventFilter{}
	q := r.URL.Query()

	var err error
	if v := q.Get("from"); v != "" {
		f.From, err = time.Parse(time.RFC3339, v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "from: must be RFC3339")
			return
		}
	}
	if v := q.Get("to"); v != "" {
		f.To, err = time.Parse(time.RFC3339, v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "to: must be RFC3339")
			return
		}
	}

	f.Host = q.Get("host")
	f.Category = q.Get("category")
	f.User = q.Get("user")
	f.Severity = q.Get("severity")
	f.Outcome = q.Get("outcome")
	f.Q = q.Get("q")

	if v := q.Get("limit"); v != "" {
		f.Limit, err = strconv.Atoi(v)
		if err != nil || f.Limit < 1 {
			writeErr(w, http.StatusBadRequest, "limit: must be a positive integer")
			return
		}
	}
	if v := q.Get("offset"); v != "" {
		f.Offset, err = strconv.Atoi(v)
		if err != nil || f.Offset < 0 {
			writeErr(w, http.StatusBadRequest, "offset: must be a non-negative integer")
			return
		}
	}

	events, total, err := s.st.QueryEvents(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "events": events})
}

// handleDeleteAllEvents deletes all events (admin only).
func (s *Server) handleDeleteAllEvents(w http.ResponseWriter, r *http.Request) {
	if err := s.st.DeleteAllEvents(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to delete events")
		return
	}
	s.st.WriteAudit(r.Context(), principalFrom(r.Context()).Email, "events.delete_all", "all", clientIP(r), "ok", nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleGetEvent returns one event including its raw payload.
func (s *Server) handleGetEvent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "id: must be an integer")
		return
	}
	e, err := s.st.GetEvent(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "lookup failed")
		return
	}
	if e == nil {
		writeErr(w, http.StatusNotFound, "event not found")
		return
	}
	writeJSON(w, http.StatusOK, e)
}

// handleStats returns the dashboard summary aggregates.
func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.st.Summary(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "stats failed")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// handleTimeseries returns bucketed event/alert counts for the volume chart.
// Query param: range=24h (default) | 7d | 30d
func (s *Server) handleTimeseries(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	switch rng {
	case "7d", "30d":
	default:
		rng = "24h"
	}
	points, err := s.st.Timeseries(r.Context(), rng)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "timeseries failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"points": points})
}

// handleAudit returns the recent audit trail (admin only).
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	entries, err := s.st.ListAudit(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// handleListAgents returns registered collection agents.
func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	agents, err := s.st.ListAgents(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": agents})
}
