// Command generate ships realistic sample traffic to a running Aegis server:
// normal background noise plus an scripted attack chain (brute force on the
// domain controller, LSASS access, encoded PowerShell, port scan) so the
// dashboard, alerts and ATT&CK views have something to show.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"time"
)

type event map[string]any

type client struct {
	http   *http.Client
	server string
	key    string
}

func (c *client) send(events []event) error {
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.server+"/api/v1/ingest/events", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.key)

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return fmt.Errorf("ingest %d: %s", resp.StatusCode, buf.String())
	}
	var out struct {
		Accepted int `json:"accepted"`
		Rejected int `json:"rejected"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}
	if out.Rejected > 0 {
		log.Printf("  server rejected %d events", out.Rejected)
	}
	return nil
}

var (
	hosts = []string{"srv-dc-01", "srv-web-02", "db-prod-01", "ws-finance-04", "ws-eng-12", "ws-eng-07"}
	users = []string{"a.walker", "m.chen", "j.park", "d.kim", "svc_app", "svc_backup"}
	extIP = "185.220.101.7"
)

func rndHost() string { return hosts[rand.Intn(len(hosts))] }
func rndUser() string { return users[rand.Intn(len(users))] }

func normalEvent(ts time.Time) event {
	switch rand.Intn(5) {
	case 0: // successful logons
		return event{
			"ts": ts.UTC().Format(time.RFC3339Nano), "source": "agent", "agent_id": "agt-" + rndHost()[:3],
			"host": rndHost(), "category": "authentication", "action": "logon-success",
			"outcome": "success", "code": 4624, "severity": "info",
			"user": map[string]any{"name": rndUser(), "domain": "BLUE"},
			"message": "Successful logon, type 7 (Unlock)",
		}
	case 1: // web traffic
		return event{
			"ts": ts.UTC().Format(time.RFC3339Nano), "source": "agent", "host": rndHost(),
			"category": "network", "action": "tls-connection", "outcome": "success", "severity": "info",
			"user": map[string]any{"name": rndUser()},
			"dst": map[string]any{"ip": fmt.Sprintf("151.101.%d.%d", rand.Intn(255), rand.Intn(255)), "port": 443},
			"message": "TLS session established",
		}
	case 2: // benign processes
		procs := []string{"chrome.exe", "explorer.exe", "svchost.exe", "teams.exe", "outlook.exe", "bash", "systemd"}
		return event{
			"ts": ts.UTC().Format(time.RFC3339Nano), "source": "agent", "host": rndHost(),
			"category": "process", "action": "process-start", "outcome": "success", "severity": "info",
			"user": map[string]any{"name": rndUser()},
			"process": map[string]any{"name": procs[rand.Intn(len(procs))], "pid": rand.Intn(8000) + 1000},
			"message": "Process started",
		}
	case 3: // internal db sessions
		return event{
			"ts": ts.UTC().Format(time.RFC3339Nano), "source": "agent", "host": "db-prod-01",
			"category": "database", "action": "session-open", "outcome": "success", "severity": "info",
			"user": map[string]any{"name": "svc_app"},
			"src":  map[string]any{"ip": "10.0.2.21"},
			"message": "PostgreSQL session opened from srv-web-02",
		}
	default: // occasional failed logon (background noise)
		return event{
			"ts": ts.UTC().Format(time.RFC3339Nano), "source": "agent", "host": rndHost(),
			"category": "authentication", "action": "logon-failure",
			"outcome": "failure", "code": 4625, "severity": "low",
			"user": map[string]any{"name": rndUser(), "domain": "BLUE"},
			"src":  map[string]any{"ip": fmt.Sprintf("10.0.%d.%d", rand.Intn(30), rand.Intn(255))},
			"message": "Failed logon, wrong password (noise)",
		}
	}
}

// attackEvents builds the scripted intrusion, timestamped relative to `start`.
func attackEvents(start time.Time) []event {
	evs := []event{}
	stamp := func(offsetSecs int) time.Time { return start.Add(time.Duration(offsetSecs) * time.Second) }

	// 09:14 equivalent: port scan from the attacker IP, blocked by the firewall
	for i := 0; i < 60; i++ {
		evs = append(evs, event{
			"ts": stamp(i).UTC().Format(time.RFC3339Nano), "source": "syslog", "host": "fw-edge-01",
			"category": "network", "action": "port-scan-deny", "outcome": "failure", "severity": "medium",
			"src": map[string]any{"ip": extIP},
			"dst": map[string]any{"ip": fmt.Sprintf("10.0.4.%d", rand.Intn(255)), "port": rand.Intn(9999) + 1},
			"message": "DENY tcp inbound scan probe",
			"fields":  map[string]any{"scan": true},
		})
	}

	// 09:22 equivalent: LSASS access on the DC
	evs = append(evs, event{
		"ts": stamp(480).UTC().Format(time.RFC3339Nano), "source": "agent", "agent_id": "agt-srv",
		"host": "srv-dc-01", "category": "process", "action": "lsass-access",
		"outcome": "success", "code": 10, "severity": "high",
		"user":    map[string]any{"name": "system"},
		"process": map[string]any{"name": "unknown.exe", "pid": 4812},
		"message": "Handle to lsass.exe requested by unknown.exe",
		"fields":  map[string]any{"target_image": "lsass.exe", "granted_access": "0x1010"},
	})

	// 09:38 equivalent: encoded PowerShell download cradle on a finance workstation
	evs = append(evs, event{
		"ts": stamp(1440).UTC().Format(time.RFC3339Nano), "source": "agent", "agent_id": "agt-fin",
		"host": "ws-finance-04", "category": "process", "action": "encoded-command",
		"outcome": "success", "severity": "critical",
		"user":    map[string]any{"name": "a.walker", "domain": "BLUE"},
		"process": map[string]any{"name": "powershell.exe", "pid": 7212},
		"dst":     map[string]any{"ip": "45.61.136.217", "port": 80},
		"message": "powershell.exe -enc SQBFAFgA... (download cradle)",
		"fields":  map[string]any{"parent_image": "explorer.exe", "script": "update.vbs"},
	})

	// Brute force: 47 failures (2s apart) then one successful remote logon
	failStart := 1680 // 09:12 equivalent
	for i := 0; i < 47; i++ {
		evs = append(evs, event{
			"ts": stamp(failStart + i*2).UTC().Format(time.RFC3339Nano), "source": "agent", "agent_id": "agt-srv",
			"host": "srv-dc-01", "category": "authentication", "action": "logon-failure",
			"outcome": "failure", "code": 4625, "severity": "medium",
			"user":    map[string]any{"name": "svc_backup", "domain": "BLUE"},
			"src":     map[string]any{"ip": extIP, "port": rand.Intn(25536) + 40000},
			"message": fmt.Sprintf("Failed logon, wrong password, attempt %d", i+1),
		})
	}
	evs = append(evs, event{
		"ts": stamp(failStart+47*2+22).UTC().Format(time.RFC3339Nano), "source": "agent", "agent_id": "agt-srv",
		"host": "srv-dc-01", "category": "authentication", "action": "logon-success",
		"outcome": "success", "code": 4624, "severity": "high",
		"user":    map[string]any{"name": "svc_backup", "domain": "BLUE"},
		"src":     map[string]any{"ip": extIP, "port": 51344},
		"message": "Successful logon, type 10 (RemoteInteractive) after repeated failures",
		"fields":  map[string]any{"logon.type": 10, "auth_package": "NTLM"},
	})
	return evs
}

func main() {
	server := flag.String("server", "http://localhost:8080", "Aegis server base URL")
	key := flag.String("key", "", "API key with ingest:write scope (required)")
	normal := flag.Int("normal", 3000, "number of normal background events")
	skipAttack := flag.Bool("no-attack", false, "skip the scripted attack scenario")
	batchSize := flag.Int("batch", 200, "events per request")
	flag.Parse()

	if *key == "" {
		log.Fatal("-key is required (create one: POST /api/v1/admin/api-keys)")
	}

	c := &client{http: &http.Client{Timeout: 30 * time.Second}, server: *server, key: *key}
	now := time.Now()

	// Background noise spread over the last 4 hours.
	log.Printf("generating %d normal events...", *normal)
	batch := make([]event, 0, *batchSize)
	sent := 0
	for i := 0; i < *normal; i++ {
		ts := now.Add(-time.Duration(rand.Intn(4*3600)) * time.Second)
		batch = append(batch, normalEvent(ts))
		if len(batch) >= *batchSize {
			if err := c.send(batch); err != nil {
				log.Fatalf("send: %v", err)
			}
			sent += len(batch)
			batch = batch[:0]
		}
	}
	if len(batch) > 0 {
		if err := c.send(batch); err != nil {
			log.Fatalf("send: %v", err)
		}
		sent += len(batch)
	}
	log.Printf("normal traffic done: %d events", sent)

	if !*skipAttack {
		atk := attackEvents(now.Add(-30 * time.Minute))
		log.Printf("generating attack chain: %d events...", len(atk))
		batch = batch[:0]
		for i, e := range atk {
			batch = append(batch, e)
			if len(batch) >= *batchSize || i == len(atk)-1 {
				if err := c.send(batch); err != nil {
					log.Fatalf("send: %v", err)
				}
				batch = batch[:0]
			}
		}
		log.Printf("attack chain done: brute force + LSASS + PowerShell + port scan")
	}

	log.Printf("all events ingested. Open the dashboard and look at srv-dc-01 / %s", extIP)
}
