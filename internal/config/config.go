// Package config loads the Aegis server configuration from YAML with
// environment-variable overrides (AEGIS_SECTION_FIELD, e.g. AEGIS_DATABASE_URL).
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server struct {
		Addr string `yaml:"addr"`
	} `yaml:"server"`

	Database struct {
		URL string `yaml:"url"`
	} `yaml:"database"`

	Auth struct {
		JWTSecret          string        `yaml:"jwt_secret"`
		TokenTTL           time.Duration `yaml:"-"`
		TokenTTLRaw        string        `yaml:"token_ttl"`
		BootstrapEmail     string        `yaml:"bootstrap_email"`
		BootstrapPassword  string        `yaml:"bootstrap_password"`
		ConsoleOpen        *bool         `yaml:"console_open"`
	} `yaml:"auth"`

	Ingest struct {
		MaxBatch int `yaml:"max_batch"`
	} `yaml:"ingest"`

	Log struct {
		Level string `yaml:"level"`
	} `yaml:"log"`
}

// Load reads the YAML file at path, applies defaults, then env overrides.
func Load(path string) (*Config, error) {
	cfg := &Config{}

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config %s: %w", path, err)
		}
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
	}

	cfg.applyDefaults()
	if err := cfg.applyEnv(); err != nil {
		return nil, err
	}

	ttl, err := time.ParseDuration(cfg.Auth.TokenTTLRaw)
	if err != nil {
		return nil, fmt.Errorf("auth.token_ttl: %w", err)
	}
	cfg.Auth.TokenTTL = ttl

	if cfg.Database.URL == "" {
		return nil, fmt.Errorf("database.url is required")
	}
	if cfg.Auth.JWTSecret == "" || cfg.Auth.JWTSecret == "dev-only-secret-change-me-in-production" {
		fmt.Println("[warn] auth.jwt_secret is unset or the development default; do not use in production")
	}
	return cfg, nil
}

// OpenConsole reports whether the web console runs in open (lab) mode:
// unauthenticated console requests are treated as a local admin. Agents
// always authenticate with API keys regardless. Defaults to true.
func (c *Config) OpenConsole() bool {
	return c.Auth.ConsoleOpen == nil || *c.Auth.ConsoleOpen
}

func (c *Config) applyDefaults() {
	if c.Server.Addr == "" {
		c.Server.Addr = ":8080"
	}
	if c.Auth.TokenTTLRaw == "" {
		c.Auth.TokenTTLRaw = "12h"
	}
	if c.Auth.BootstrapEmail == "" {
		c.Auth.BootstrapEmail = "admin@aegis.local"
	}
	if c.Auth.BootstrapPassword == "" {
		c.Auth.BootstrapPassword = "ChangeMe!123"
	}
	if c.Ingest.MaxBatch == 0 {
		c.Ingest.MaxBatch = 5000
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
}

func (c *Config) applyEnv() error {
	// Flat overrides for the values that matter operationally.
	if v := os.Getenv("AEGIS_SERVER_ADDR"); v != "" {
		c.Server.Addr = v
	}
	if v := os.Getenv("AEGIS_DATABASE_URL"); v != "" {
		c.Database.URL = v
	}
	if v := os.Getenv("AEGIS_AUTH_JWT_SECRET"); v != "" {
		c.Auth.JWTSecret = v
	}
	if v := os.Getenv("AEGIS_AUTH_BOOTSTRAP_EMAIL"); v != "" {
		c.Auth.BootstrapEmail = v
	}
	if v := os.Getenv("AEGIS_AUTH_BOOTSTRAP_PASSWORD"); v != "" {
		c.Auth.BootstrapPassword = v
	}
	if v := os.Getenv("AEGIS_AUTH_CONSOLE_OPEN"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("AEGIS_AUTH_CONSOLE_OPEN: %w", err)
		}
		c.Auth.ConsoleOpen = &b
	}
	if v := os.Getenv("AEGIS_INGEST_MAX_BATCH"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("AEGIS_INGEST_MAX_BATCH: %w", err)
		}
		c.Ingest.MaxBatch = n
	}
	_ = strings.TrimSpace // keep strings import stable if overrides change
	return nil
}
