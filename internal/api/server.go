// Package api wires the HTTP surface of the Aegis server.
package api

import (
	"bufio"
	"context"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"aegis/internal/auth"
	"aegis/internal/config"
	"aegis/internal/detect"
	"aegis/internal/store"
	"aegis/internal/ws"
)

// Server carries shared dependencies for all handlers.
type Server struct {
	cfg    *config.Config
	st     *store.Store
	hub    *ws.Hub
	engine *detect.Engine
	mux    *http.ServeMux
}

func New(cfg *config.Config, st *store.Store, hub *ws.Hub, engine *detect.Engine) *Server {
	return &Server{cfg: cfg, st: st, hub: hub, engine: engine}
}

// MountStatic serves the embedded React console with SPA fallback.
// Call after Routes() and before the server starts accepting requests.
// Registered only when the console was built (web/dist/index.html exists).
func (s *Server) MountStatic(dist fs.FS) {
	if s.mux != nil {
		s.mux.Handle("GET /", spaHandler(dist))
	}
}

func spaHandler(dist fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(dist, p); err != nil {
			// SPA fallback: unknown paths render the console.
			index, err := fs.ReadFile(dist, "index.html")
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(index)
			return
		}
		http.FileServerFS(dist).ServeHTTP(w, r)
	}
}

// authenticated request identity (JWT user or API key).
type Principal struct {
	Kind     string // "user" | "apikey"
	UserID   string
	Email    string
	Role     string
	KeyID    string
	KeyScopes []string
}

type ctxKey struct{}

func principalFrom(ctx context.Context) *Principal {
	p, _ := ctx.Value(ctxKey{}).(*Principal)
	return p
}

// Routes builds the handler tree with middleware applied.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	s.mux = mux

	mux.HandleFunc("GET /api/health", s.handleHealth)

	// console auth
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)

	// ingestion (API key with ingest:write)
	mux.Handle("POST /api/v1/ingest/events", s.requireAPIKey("ingest:write", http.HandlerFunc(s.handleIngest)))

	// read APIs (JWT session or API key with events:read)
	mux.Handle("GET /api/v1/events", s.requireReader(http.HandlerFunc(s.handleListEvents)))
	mux.Handle("GET /api/v1/events/{id}", s.requireReader(http.HandlerFunc(s.handleGetEvent)))
	mux.Handle("DELETE /api/v1/events", s.requireAdmin(http.HandlerFunc(s.handleDeleteAllEvents)))
	mux.Handle("GET /api/v1/stats/summary", s.requireReader(http.HandlerFunc(s.handleStats)))
	mux.Handle("GET /api/v1/stats/timeseries", s.requireReader(http.HandlerFunc(s.handleTimeseries)))
	mux.Handle("GET /api/v1/agents", s.requireReader(http.HandlerFunc(s.handleListAgents)))

	// detection: rules
	mux.Handle("GET /api/v1/rules", s.requireReader(http.HandlerFunc(s.handleListRules)))
	mux.Handle("POST /api/v1/rules", s.requireRole("analyst", http.HandlerFunc(s.handleCreateRule)))
	mux.Handle("PATCH /api/v1/rules/{id}", s.requireRole("analyst", http.HandlerFunc(s.handlePatchRule)))
	mux.Handle("DELETE /api/v1/rules/{id}", s.requireAdmin(http.HandlerFunc(s.handleDeleteRule)))
	mux.Handle("POST /api/v1/rules/sigma/import", s.requireRole("analyst", http.HandlerFunc(s.handleSigmaImport)))
	mux.Handle("POST /api/v1/rules/sigma/import-pack", s.requireRole("analyst", http.HandlerFunc(s.handleSigmaImportPack)))

	// detection: alerts (triage)
	mux.Handle("GET /api/v1/alerts", s.requireReader(http.HandlerFunc(s.handleListAlerts)))
	mux.Handle("PATCH /api/v1/alerts/{id}", s.requireRole("analyst", http.HandlerFunc(s.handlePatchAlert)))
	mux.Handle("GET /api/v1/alerts/{id}/events", s.requireReader(http.HandlerFunc(s.handleAlertEvidence)))
	mux.Handle("DELETE /api/v1/alerts", s.requireAdmin(http.HandlerFunc(s.handleDeleteAllAlerts)))

	// MITRE ATT&CK
	mux.Handle("GET /api/v1/attack/coverage", s.requireReader(http.HandlerFunc(s.handleAttackCoverage)))

	// incidents
	mux.Handle("GET /api/v1/incidents", s.requireReader(http.HandlerFunc(s.handleListIncidents)))
	mux.Handle("POST /api/v1/incidents", s.requireRole("analyst", http.HandlerFunc(s.handleCreateIncident)))
	mux.Handle("GET /api/v1/incidents/{id}", s.requireReader(http.HandlerFunc(s.handleGetIncident)))
	mux.Handle("PATCH /api/v1/incidents/{id}", s.requireRole("analyst", http.HandlerFunc(s.handlePatchIncident)))
	mux.Handle("POST /api/v1/incidents/{id}/notes", s.requireRole("analyst", http.HandlerFunc(s.handleAddIncidentNote)))
	mux.Handle("POST /api/v1/incidents/{id}/alerts", s.requireRole("analyst", http.HandlerFunc(s.handleLinkAlertToIncident)))

	// live push
	mux.HandleFunc("GET /api/v1/ws", s.handleWS)

	// administration (JWT, admin role)
	mux.Handle("POST /api/v1/admin/api-keys", s.requireAdmin(http.HandlerFunc(s.handleCreateAPIKey)))
	mux.Handle("GET /api/v1/admin/api-keys", s.requireAdmin(http.HandlerFunc(s.handleListAPIKeys)))
	mux.Handle("GET /api/v1/admin/audit", s.requireAdmin(http.HandlerFunc(s.handleAudit)))

	return s.withRecovery(s.withLogging(s.withCORS(mux)))
}

// ---- middleware ----

func (s *Server) withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		log.Printf("%s %s -> %d (%s)", r.Method, r.URL.Path, sw.status, time.Since(start).Round(time.Millisecond))
	})
}

func (s *Server) withRecovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[panic] %s %s: %v", r.Method, r.URL.Path, rec)
				writeErr(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (sw *statusWriter) WriteHeader(code int) {
	sw.status = code
	sw.ResponseWriter.WriteHeader(code)
}

// WriteHeader deferred default handling: record implicit 200s too.
func (sw *statusWriter) Write(b []byte) (int, error) {
	if sw.status == 0 {
		sw.status = http.StatusOK
	}
	return sw.ResponseWriter.Write(b)
}

// Flush lets streaming handlers flush through the wrapper.
func (sw *statusWriter) Flush() {
	if f, ok := sw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack passes through to the underlying writer so WebSocket upgrades work
// through the logging middleware.
func (sw *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := sw.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("response writer does not support hijacking")
	}
	sw.status = http.StatusSwitchingProtocols
	return h.Hijack()
}

// ---- auth middleware ----

// openPrincipal is the synthetic identity granted to unauthenticated console
// requests when the server runs in open (lab) mode (auth.console_open, the
// default). Agents never get this fallback: ingest always requires an API key.
func (s *Server) openPrincipal() *Principal {
	return &Principal{Kind: "user", Email: "local-admin", Role: "admin"}
}

// requireAPIKey authenticates an API key and enforces one scope.
func (s *Server) requireAPIKey(scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secret := bearerToken(r)
		if secret == "" {
			secret = r.Header.Get("X-API-Key")
		}
		if secret == "" {
			writeErr(w, http.StatusUnauthorized, "missing API key")
			return
		}
		cred, err := s.st.GetAPIKeyByHash(r.Context(), auth.HashAPIKey(secret))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "key lookup failed")
			return
		}
		if cred == nil || cred.Revoked {
			s.st.WriteAudit(r.Context(), "unknown", "apikey.auth", "ingest", clientIP(r), "denied", nil)
			writeErr(w, http.StatusUnauthorized, "invalid API key")
			return
		}
		has := false
		for _, sc := range cred.Scopes {
			if sc == scope {
				has = true
				break
			}
		}
		if !has {
			writeErr(w, http.StatusForbidden, "key lacks scope "+scope)
			return
		}
		go s.st.TouchAPIKey(context.Background(), cred.ID)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, &Principal{
			Kind: "apikey", KeyID: cred.ID, KeyScopes: cred.Scopes,
		})))
	})
}

// requireReader accepts either a JWT session or an API key with events:read.
func (s *Server) requireReader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tok := bearerToken(r); tok != "" {
			claims, err := auth.ParseJWT(s.cfg.Auth.JWTSecret, tok)
			if err == nil {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, &Principal{
					Kind: "user", UserID: claims.UserID, Email: claims.Email, Role: claims.Role,
				})))
				return
			}
		}
		if secret := bearerToken(r); secret != "" {
			cred, err := s.st.GetAPIKeyByHash(r.Context(), auth.HashAPIKey(secret))
			if err == nil && cred != nil && !cred.Revoked {
				for _, sc := range cred.Scopes {
					if sc == "events:read" {
						next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, &Principal{
							Kind: "apikey", KeyID: cred.ID, KeyScopes: cred.Scopes,
						})))
						return
					}
				}
			}
		}
		if s.cfg.OpenConsole() {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, s.openPrincipal())))
			return
		}
		writeErr(w, http.StatusUnauthorized, "authentication required")
	})
}

// requireAdmin accepts only JWT sessions with the admin role.
func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := bearerToken(r)
		if s.cfg.OpenConsole() && tok == "" {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, s.openPrincipal())))
			return
		}
		if tok == "" {
			writeErr(w, http.StatusUnauthorized, "authentication required")
			return
		}
		claims, err := auth.ParseJWT(s.cfg.Auth.JWTSecret, tok)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "invalid or expired session")
			return
		}
		if claims.Role != "admin" {
			writeErr(w, http.StatusForbidden, "admin role required")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, &Principal{
			Kind: "user", UserID: claims.UserID, Email: claims.Email, Role: claims.Role,
		})))
	})
}

var roleRank = map[string]int{"viewer": 0, "analyst": 1, "admin": 2}

// requireRole accepts JWT sessions whose role rank is at least minRole
// (viewer < analyst < admin). API keys cannot perform mutations.
func (s *Server) requireRole(minRole string, next http.Handler) http.Handler {
	min := roleRank[minRole]
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := bearerToken(r)
		if s.cfg.OpenConsole() && tok == "" {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, s.openPrincipal())))
			return
		}
		if tok == "" {
			writeErr(w, http.StatusUnauthorized, "authentication required")
			return
		}
		claims, err := auth.ParseJWT(s.cfg.Auth.JWTSecret, tok)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "invalid or expired session")
			return
		}
		if roleRank[claims.Role] < min {
			writeErr(w, http.StatusForbidden, "insufficient role")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, &Principal{
			Kind: "user", UserID: claims.UserID, Email: claims.Email, Role: claims.Role,
		})))
	})
}

// handleWS upgrades an authenticated console session to the live alert stream.
// Browsers cannot set headers on WebSocket handshakes, so the JWT arrives as
// the `token` query parameter.
func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	claims, err := auth.ParseJWT(s.cfg.Auth.JWTSecret, r.URL.Query().Get("token"))
	if err != nil {
		if !s.cfg.OpenConsole() {
			writeErr(w, http.StatusUnauthorized, "invalid or expired session token")
			return
		}
		claims = nil // open mode: anonymous console sessions may watch the stream
	}
	_ = claims
	c, err := s.hub.Upgrade(w, r)
	if err != nil {
		return
	}
	s.hub.AttachReadLoop(c) // blocks until the client disconnects
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const p = "Bearer "
	if len(h) > len(p) && h[:len(p)] == p {
		return h[len(p):]
	}
	return ""
}

func clientIP(r *http.Request) string {
	host := r.RemoteAddr
	if i := len(host) - 1; i > 0 {
		if idx := lastIndexByte(host, ':'); idx > 0 {
			host = host[:idx]
		}
	}
	return host
}

func lastIndexByte(s string, b byte) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == b {
			return i
		}
	}
	return -1
}
