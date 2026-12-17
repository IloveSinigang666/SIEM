package api

import (
	"net/http"
	"strings"

	"aegis/internal/auth"
)

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginResponse struct {
	Token     string         `json:"token"`
	ExpiresAt string         `json:"expires_at"`
	User      map[string]any `json:"user"`
}

// handleLogin authenticates a console user and issues a JWT session.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	email := strings.TrimSpace(req.Email)
	if email == "" || req.Password == "" {
		writeErr(w, http.StatusBadRequest, "email and password are required")
		return
	}

	cred, err := s.st.GetUserByEmail(r.Context(), email)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "login failed")
		return
	}
	if cred == nil || !auth.VerifyPassword(cred.PasswordHash, req.Password) {
		s.st.WriteAudit(r.Context(), email, "auth.login", email, clientIP(r), "denied", nil)
		writeErr(w, http.StatusUnauthorized, "invalid email or password")
		return
	}

	token, exp, err := auth.IssueJWT(s.cfg.Auth.JWTSecret, cred.ID, cred.Email, cred.Role, s.cfg.Auth.TokenTTL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "login failed")
		return
	}

	s.st.TouchUserLogin(r.Context(), cred.ID)
	s.st.WriteAudit(r.Context(), cred.Email, "auth.login", cred.Email, clientIP(r), "ok", nil)

	writeJSON(w, http.StatusOK, loginResponse{
		Token:     token,
		ExpiresAt: exp.UTC().Format("2006-01-02T15:04:05Z07:00"),
		User: map[string]any{
			"id": cred.ID, "email": cred.Email, "name": cred.Name, "role": cred.Role,
		},
	})
}

// handleHealth is a liveness probe (no auth).
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := s.st.Pool.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "degraded", "database": "down"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "database": "ok"})
}
