package api

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"aegis/internal/ingest"
	"aegis/internal/models"
)

type ingestRequest struct {
	Events []ingest.IngestEvent `json:"events"`
}

type ingestError struct {
	Index  int    `json:"index"`
	Reason string `json:"reason"`
}

type ingestResponse struct {
	Accepted int           `json:"accepted"`
	Rejected int           `json:"rejected"`
	Errors   []ingestError `json:"errors,omitempty"`
}

// handleIngest accepts a batch of events from agents, syslog collectors or
// any API client. Unknown fields in each event are ignored so clients can
// ship richer payloads than the schema.
func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > 32<<20 { // 32 MB hard cap per request
		writeErr(w, http.StatusRequestEntityTooLarge, "request too large")
		return
	}

	var req ingestRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.Events) == 0 {
		writeErr(w, http.StatusBadRequest, "events array is empty")
		return
	}
	if len(req.Events) > s.cfg.Ingest.MaxBatch {
		writeErr(w, http.StatusRequestEntityTooLarge, "batch exceeds max_batch")
		return
	}

	now := time.Now()
	evs := make([]models.Event, 0, len(req.Events))
	errs := []ingestError{}
	agents := map[string]string{} // agent id -> hostname

	for i := range req.Events {
		m, err := ingest.Normalize(&req.Events[i], now)
		if err != nil {
			errs = append(errs, ingestError{Index: i, Reason: err.Error()})
			continue
		}
		evs = append(evs, m)
		if m.AgentID != "" && m.SourceType == "agent" {
			agents[m.AgentID] = m.Host
		}
	}

	var n int
	if len(evs) > 0 {
		var err error
		n, err = s.st.InsertEvents(r.Context(), evs)
		if err != nil {
			log.Printf("[ingest] store failed: %v", err)
			writeErr(w, http.StatusInternalServerError, "failed to store events")
			return
		}
	}

	// Best-effort agent registration/refresh.
	for id, host := range agents {
		s.st.UpsertAgent(r.Context(), id, host, "", "")
	}

	// Hand stored events to the detection engine (async, non-blocking).
	if s.engine != nil {
		for i := range evs {
			s.engine.Submit(&evs[i])
		}
	}

	writeJSON(w, http.StatusOK, ingestResponse{Accepted: n, Rejected: len(errs), Errors: errs})
}
