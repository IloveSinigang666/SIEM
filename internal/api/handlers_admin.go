package api

import (
	"net/http"

	"aegis/internal/auth"
	"aegis/internal/models"
)

type createKeyRequest struct {
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"`
}

type createKeyResponse struct {
	Key    models.APIKey `json:"key"`
	Secret string        `json:"secret"` // shown exactly once
}

// handleCreateAPIKey mints a new ingest key. Admin-only.
func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var req createKeyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}

	p := principalFrom(r.Context())
	secret, prefix, hash, err := auth.NewAPIKey()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "key generation failed")
		return
	}
	scopes := auth.NormalizeScopes(req.Scopes)
	createdBy := p.UserID

	k, err := s.st.CreateAPIKey(r.Context(), req.Name, prefix, hash, scopes, &createdBy)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "key storage failed")
		return
	}

	s.st.WriteAudit(r.Context(), p.Email, "apikey.create", k.Name, clientIP(r), "ok",
		map[string]any{"prefix": k.Prefix, "scopes": scopes})

	writeJSON(w, http.StatusCreated, createKeyResponse{Key: *k, Secret: secret})
}

// handleListAPIKeys returns key metadata (never secrets).
func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.st.ListAPIKeys(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}
