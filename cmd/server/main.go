// Command server runs the Aegis SIEM API server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"aegis/internal/api"
	"aegis/internal/auth"
	"aegis/internal/config"
	"aegis/internal/detect"
	"aegis/internal/store"
	"aegis/internal/ws"
	webfs "aegis/web"
)

// mustSub returns a sub-filesystem, exiting on failure (embedding guarantees it).
func mustSub(fsys fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		log.Fatalf("embed: %v", err)
	}
	return sub
}

func main() {
	configPath := flag.String("config", "config.yaml", "path to YAML config file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Printf("[aegis] connecting to database...")
	st, err := store.New(ctx, cfg.Database.URL)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()

	// Bootstrap the first admin account if none exists.
	hash, err := auth.HashPassword(cfg.Auth.BootstrapPassword)
	if err != nil {
		log.Fatalf("bootstrap: %v", err)
	}
	created, err := st.BootstrapAdmin(ctx, cfg.Auth.BootstrapEmail, hash)
	if err != nil {
		log.Fatalf("bootstrap admin: %v", err)
	}
	if created {
		log.Printf("[aegis] created bootstrap admin %s (password from config; change it after first login)", cfg.Auth.BootstrapEmail)
	}

	// Seed the starter detection pack on first boot.
	if err := st.SeedRulesIfEmpty(ctx); err != nil {
		log.Fatalf("seed rules: %v", err)
	}

	// Live alert push + detection engine.
	hub := ws.NewHub()
	alerter := detect.NewAlerter(st, hub)
	engine := detect.NewEngine(st, alerter)
	go alerter.Run(ctx)
	go engine.Run(ctx)

	srv := api.New(cfg, st, hub, engine)
	handler := srv.Routes()

	// Serve the embedded React console when it has been built (npm run build).
	// Must be mounted AFTER Routes(): the static handler registers on the mux
	// that Routes() creates.
	if _, err := webfs.Dist.ReadFile("dist/index.html"); err == nil {
		srv.MountStatic(mustSub(webfs.Dist, "dist"))
		log.Printf("[aegis] embedded console available at /")
	} else {
		log.Printf("[aegis] console not embedded yet; run `npm run build` inside web/ to enable it")
	}
	httpServer := &http.Server{
		Addr:              cfg.Server.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[aegis] listening on %s", cfg.Server.Addr)
		log.Printf("[aegis] console login: POST /api/v1/auth/login | ingest: POST /api/v1/ingest/events | health: GET /api/health")
		errCh <- httpServer.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server: %v", err)
		}
	case <-ctx.Done():
		log.Printf("[aegis] shutting down...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}
	fmt.Println("[aegis] goodbye")
}
