// Command agent is the Aegis log collection agent for Linux.
// It tails log files and ships them to the ingest API.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"aegis/internal/ingest"
)

type config struct {
	serverURL  string
	apiKey     string
	hostname   string
	configPath string
	install    bool
	run        bool
}

type logSource struct {
	path     string
	category string
	follow   bool
}

type ingestClient struct {
	url    string
	key    string
	client *http.Client
}

func main() {
	cfg := parseFlags()
	if cfg.install {
		if err := installService(cfg); err != nil {
			log.Fatalf("install: %v", err)
		}
		return
	}
	if !cfg.run {
		flag.Usage()
		return
	}

	if cfg.serverURL == "" || cfg.apiKey == "" {
		log.Fatal("server URL and API key are required (or use --install)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client := newIngestClient(cfg.serverURL, cfg.apiKey)
	hostname, _ := os.Hostname()
	if cfg.hostname != "" {
		hostname = cfg.hostname
	}

	sources := defaultSources()
	log.Printf("[agent] starting on %s, shipping to %s", hostname, cfg.serverURL)
	log.Printf("[agent] sources: %+v", sources)

	// Ship a startup event
	if err := client.send(ctx, ingest.IngestEvent{
		TS:       time.Now().UTC().Format(time.RFC3339Nano),
		Source:   "agent",
		AgentID:  "agent-" + strings.ToLower(hostname)[:8],
		Host:     hostname,
		Category: "agent",
		Action:   "startup",
		Outcome:  "success",
		Message:  "Aegis agent started",
	}); err != nil {
		log.Printf("[agent] startup send failed: %v", err)
	}

	// Tail each source
	errCh := make(chan error, len(sources)+1)
	for _, src := range sources {
		go func(s logSource) {
			if err := tailFile(ctx, s, hostname, client); err != nil {
				select {
				case errCh <- err:
				case <-ctx.Done():
				}
			}
		}(src)
	}

	select {
	case <-ctx.Done():
		log.Printf("[agent] shutdown signal received")
	case err := <-errCh:
		if err != nil {
			log.Printf("[agent] source error: %v", err)
		}
	}

	_ = client.send(ctx, ingest.IngestEvent{
		TS:       time.Now().UTC().Format(time.RFC3339Nano),
		Source:   "agent",
		AgentID:  "agent-" + strings.ToLower(hostname)[:8],
		Host:     hostname,
		Category: "agent",
		Action:   "shutdown",
		Outcome:  "success",
		Message:  "Aegis agent stopped",
	})
	log.Printf("[agent] stopped")
}

func parseFlags() config {
	cfg := config{}
	flag.StringVar(&cfg.serverURL, "server", "", "Aegis server base URL")
	flag.StringVar(&cfg.apiKey, "key", "", "API key with ingest:write scope")
	flag.StringVar(&cfg.hostname, "hostname", "", "Override hostname")
	flag.StringVar(&cfg.configPath, "config", "/etc/aegis-agent/config.yaml", "Config file path")
	flag.BoolVar(&cfg.install, "install", false, "Install as systemd service")
	flag.BoolVar(&cfg.run, "run", false, "Run the agent")
	flag.Parse()
	return cfg
}

func defaultSources() []logSource {
	return []logSource{
		{path: "/var/log/auth.log", category: "authentication", follow: true},
		{path: "/var/log/syslog", category: "system", follow: true},
		{path: "/var/log/kern.log", category: "kernel", follow: true},
	}
}

func newIngestClient(url, key string) *ingestClient {
	return &ingestClient{
		url: url + "/api/v1/ingest/events",
		key: key,
		client: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

func (c *ingestClient) send(ctx context.Context, ev ingest.IngestEvent) error {
	body, _ := json.Marshal(map[string]any{"events": []ingest.IngestEvent{ev}})
	req, _ := http.NewRequestWithContext(ctx, "POST", c.url, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.key)

	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("ingest %d", resp.StatusCode)
	}
	return nil
}

func tailFile(ctx context.Context, src logSource, hostname string, client *ingestClient) error {
	log.Printf("[agent] starting to tail %s", src.path)

	f, err := os.Open(src.path)
	if err != nil {
		if os.IsNotExist(err) {
			log.Printf("[agent] log not found (skipping): %s", src.path)
			return nil
		}
		return err
	}
	defer f.Close()

	// Seek to end for follow mode
	if _, err := f.Seek(0, 2); err != nil {
		return err
	}

	scanner := bufio.NewScanner(f)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			ev := parseSyslogLine(line, src.category)
			ev.TS = time.Now().UTC().Format(time.RFC3339Nano)
			ev.Source = "agent"
			ev.AgentID = "agent-" + strings.ToLower(hostname)[:8]
			ev.Host = hostname
			if err := client.send(context.Background(), ev); err != nil {
				log.Printf("[agent] send failed: %v", err)
			} else {
				msg := ev.Message
				if len(msg) > 60 {
					msg = msg[:60]
				}
				log.Printf("[agent] sent: %s -> %s/%s :: %s", ev.Host, ev.Category, ev.Action, msg)
			}
		} else {
			if err := scanner.Err(); err != nil {
				log.Printf("[agent] scanner error for %s: %v", src.path, err)
				time.Sleep(1 * time.Second)
				scanner = bufio.NewScanner(f)
				scanner.Buffer(buf, 1024*1024)
				continue
			}
			// Recreate scanner to reset EOF flag so we can read new data
			scanner = bufio.NewScanner(f)
			scanner.Buffer(buf, 1024*1024)
			time.Sleep(500 * time.Millisecond)
		}
	}
}

func parseSyslogLine(line, defaultCategory string) ingest.IngestEvent {
	ev := ingest.IngestEvent{
		Category: defaultCategory,
		Message:  line,
		Outcome:  "unknown",
	}

	// Parse systemd journal format: TIMESTAMP HOSTNAME PROCESS[PID]: MESSAGE
	// Format: 2026-11-29T08:01:20.778964+00:00 kyoserver kyo: Agent test...
	message := line

	if len(line) > 30 && line[4] == '-' && line[7] == '-' && line[10] == 'T' && line[13] == ':' && line[16] == ':' {
		parts := strings.Fields(line)
		if len(parts) >= 3 {
			remaining := parts[2:]
			if len(remaining) > 0 {
				if idx := strings.Index(remaining[0], ": "); idx > 0 && idx < 50 {
					message = remaining[0][idx+2:]
					if len(remaining) > 1 {
						message += " " + strings.Join(remaining[1:], " ")
					}
				} else {
					message = strings.Join(remaining, " ")
				}
			}
		}
	}

	ev.Message = message

	msgLower := strings.ToLower(message)

	ev.Severity = "info"

	if strings.Contains(msgLower, "failed password") || strings.Contains(msgLower, "authentication failure") {
		ev.Category = "authentication"
		ev.Action = "logon-failure"
		ev.Outcome = "failure"
		ev.Severity = "critical"
		code := int32(4625)
		ev.Code = &code
	} else if strings.Contains(msgLower, "accepted password") || strings.Contains(msgLower, "accepted publickey") {
		ev.Category = "authentication"
		ev.Action = "logon-success"
		ev.Outcome = "success"
		ev.Severity = "low"
		code := int32(4624)
		ev.Code = &code
	} else if strings.Contains(msgLower, "sudo:") || strings.Contains(msgLower, "sudoers") {
		ev.Category = "iam"
		ev.Action = "sudo"
		ev.Severity = "medium"
	} else if strings.Contains(msgLower, "agent test") || strings.Contains(msgLower, "agent auth test") {
		ev.Category = "authentication"
		ev.Action = "test"
		ev.Outcome = "success"
		ev.Severity = "low"
	} else if strings.Contains(msgLower, "ssh") && strings.Contains(msgLower, "accepted") {
		ev.Category = "authentication"
		ev.Action = "ssh-login"
		ev.Outcome = "success"
		ev.Severity = "low"
	} else if strings.Contains(msgLower, "ssh") && strings.Contains(msgLower, "failed") {
		ev.Category = "authentication"
		ev.Action = "ssh-failure"
		ev.Outcome = "failure"
		ev.Severity = "medium"
	}

	return ev
}

func installService(cfg config) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("install requires root (sudo)")
	}
	binPath, _ := os.Executable()
	svc := fmt.Sprintf(`[Unit]
Description=Aegis Log Agent
After=network.target

[Service]
Type=simple
ExecStart=%s run --server %s --key %s --hostname %s
Restart=always
RestartSec=5
User=root
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
`, binPath, cfg.serverURL, cfg.apiKey, cfg.hostname)

	svcPath := "/etc/systemd/system/aegis-agent.service"
	if err := os.WriteFile(svcPath, []byte(svc), 0644); err != nil {
		return fmt.Errorf("write service: %w", err)
	}
	os.MkdirAll("/etc/aegis-agent", 0755)
	configYaml := fmt.Sprintf(`server: "%s"
api_key: "%s"
hostname: "%s"
`, cfg.serverURL, cfg.apiKey, cfg.hostname)
	os.WriteFile("/etc/aegis-agent/config.yaml", []byte(configYaml), 0644)

	if err := runCmd("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := runCmd("systemctl", "enable", "--now", "aegis-agent"); err != nil {
		return err
	}
	fmt.Println("✅ aegis-agent installed and started as systemd service")
	fmt.Println("   Logs: journalctl -u aegis-agent -f")
	return nil
}

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}