// Command wsclient connects to the Aegis live alert stream and prints
// incoming WebSocket messages. Useful for demos and integration checks.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"

	"github.com/gorilla/websocket"
)

func main() {
	server := flag.String("server", "ws://localhost:8080", "Aegis server ws base URL")
	token := flag.String("token", "", "JWT session token (required)")
	flag.Parse()
	if *token == "" {
		log.Fatal("-token is required (login first: POST /api/v1/auth/login)")
	}

	url := *server + "/api/v1/ws?token=" + *token
	conn, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		log.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	fmt.Println("connected to live alert stream (Ctrl+C to quit)")

	for {
		// No read deadline: sit quietly until a live message arrives. The
		// gorilla default ping handler keeps the connection alive.
		_, msg, err := conn.ReadMessage()
		if err != nil {
			log.Fatalf("read: %v", err)
		}
		var m struct {
			Type  string `json:"type"`
			Alert struct {
				Title      string   `json:"title"`
				Severity   string   `json:"severity"`
				RiskScore  int      `json:"risk_score"`
				RuleName   string   `json:"rule_name"`
				EventCount int      `json:"event_count"`
				Entity     *struct {
					Type  string `json:"type"`
					Value string `json:"value"`
					Host  string `json:"host"`
				} `json:"entity"`
				Techniques []string `json:"attack_techniques"`
			} `json:"alert"`
		}
		if err := json.Unmarshal(msg, &m); err != nil {
			fmt.Printf("  (raw) %s\n", msg)
			continue
		}
		switch m.Type {
		case "alert.new", "alert.updated":
			verb := "NEW"
			if m.Type == "alert.updated" {
				verb = "UPD"
			}
			entity := ""
			if m.Alert.Entity != nil {
				entity = fmt.Sprintf(" %s=%s", m.Alert.Entity.Type, m.Alert.Entity.Value)
			}
			fmt.Printf("[%s] %-8s risk=%3d (%d events) %s%s %v\n",
				verb, m.Alert.Severity, m.Alert.RiskScore, m.Alert.EventCount,
				m.Alert.Title, entity, m.Alert.Techniques)
		default:
			fmt.Printf("  (event) %s\n", m.Type)
		}
	}
}
