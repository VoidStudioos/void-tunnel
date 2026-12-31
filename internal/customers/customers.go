// Package customers implements multi-tenant customer tunnel selling & quota management
// (data volume GB limit, speed Mbps limit, expiry date, auto-suspend, and customer join kits).
package customers

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Plan represents one customer tunnel rental account on the Iran server.
type Plan struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Note           string   `json:"note,omitempty"`
	TunnelID       string   `json:"tunnel_id"`
	ModeID         string   `json:"mode_id"`
	ControlPort    int      `json:"control_port"`
	Ports          []string `json:"ports"`
	Token          string   `json:"token"`
	TrafficLimitGB float64  `json:"traffic_limit_gb"` // 0 = unlimited
	UsedBytes      uint64   `json:"used_bytes"`
	BaseBytes      uint64   `json:"base_bytes"` // accumulated across tunnel restarts
	SpeedLimitMbps float64  `json:"speed_limit_mbps"` // 0 = unlimited
	Days           int      `json:"days"`
	ExpiresAt      string   `json:"expires_at,omitempty"`
	Enabled        bool     `json:"enabled"`
	Status         string   `json:"status"` // "active", "quota_exceeded", "expired", "paused"
	JoinKit        string   `json:"join_kit"`
	CreatedAt      string   `json:"created_at"`
}

// Store persists customer accounts and evaluates quota/expiry rules.
type Store struct {
	path  string
	mu    sync.Mutex
	plans []Plan
}

// Open loads or creates the persistent customer store (0o600).
func Open(path string) *Store {
	if path == "" {
		path = filepath.Join("data", "customers.json")
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	s := &Store{path: path}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &s.plans)
	}
	return s
}

func randTok(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Store) saveLocked() {
	b, err := json.MarshalIndent(s.plans, "", "  ")
	if err == nil {
		_ = os.WriteFile(s.path, b, 0o600)
	}
}

func buildJoinKit(hubIP string, p Plan) string {
	if strings.TrimSpace(hubIP) == "" {
		hubIP = "IRAN_SERVER_IP"
	}
	kit := map[string]any{
		"v":            1,
		"customer":     p.Name,
		"hub_ip":       hubIP,
		"tunnel_id":    p.TunnelID,
		"mode_id":      p.ModeID,
		"control_port": p.ControlPort,
		"ports":        p.Ports,
		"token":        p.Token,
	}
	b, _ := json.Marshal(kit)
	return "vtk1_" + base64.RawURLEncoding.EncodeToString(b)
}

// List returns all customer plans.
func (s *Store) List() []Plan {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Plan, len(s.plans))
	copy(out, s.plans)
	return out
}

// Create registers a new customer tunnel quota plan and generates its vtk1_ join kit.
func (s *Store) Create(hubIP string, in Plan) (Plan, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return Plan{}, errors.New("customer name is required")
	}
	if in.ControlPort <= 0 || in.ControlPort > 65535 {
		return Plan{}, errors.New("valid control_port is required")
	}
	if len(in.Ports) == 0 {
		return Plan{}, errors.New("at least one forwarded port is required")
	}
	if in.ID == "" {
		in.ID = "cust-" + randTok(4)
	}
	if in.TunnelID == "" {
		in.TunnelID = "hsell-" + in.ID
	}
	if in.ModeID == "" {
		in.ModeID = "bm-rev-tcpmux"
	}
	if in.Token == "" {
		in.Token = randTok(16)
	}
	now := time.Now().UTC()
	in.CreatedAt = now.Format(time.RFC3339)
	if in.Days > 0 {
		in.ExpiresAt = now.Add(time.Duration(in.Days) * 24 * time.Hour).Format(time.RFC3339)
	}
	in.Enabled = true
	in.Status = "active"
	in.JoinKit = buildJoinKit(hubIP, in)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.plans = append(s.plans, in)
	s.saveLocked()
	return in, nil
}

// Delete removes a customer plan and returns its TunnelID so the caller can stop the tunnel.
func (s *Store) Delete(id string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.plans {
		if p.ID == id {
			tid := p.TunnelID
			s.plans = append(s.plans[:i], s.plans[i+1:]...)
			s.saveLocked()
			return tid, true
		}
	}
	return "", false
}

// Action performs "pause", "resume", "reset_usage", or "renew" (+extraDays, +extraGB).
func (s *Store) Action(id, action string, extraDays int, extraGB float64) (Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.plans {
		if s.plans[i].ID != id {
			continue
		}
		p := &s.plans[i]
		switch action {
		case "pause":
			p.Enabled = false
			p.Status = "paused"
		case "resume":
			p.Enabled = true
			p.Status = "active"
		case "reset_usage":
			p.UsedBytes = 0
			p.BaseBytes = 0
			if p.Enabled {
				p.Status = "active"
			}
		case "renew":
			if extraDays > 0 {
				base := time.Now().UTC()
				if t, err := time.Parse(time.RFC3339, p.ExpiresAt); err == nil && t.After(base) {
					base = t
				}
				p.ExpiresAt = base.Add(time.Duration(extraDays) * 24 * time.Hour).Format(time.RFC3339)
			}
			if extraGB > 0 {
				p.TrafficLimitGB += extraGB
			}
			p.Enabled = true
			p.Status = "active"
		default:
			return Plan{}, errors.New("unknown customer action")
		}
		s.saveLocked()
		return *p, nil
	}
	return Plan{}, errors.New("customer not found")
}

// Enforce checks live tunnel byte counters & expiry timestamps, returning TunnelIDs that must be suspended immediately.
func (s *Store) Enforce(liveBytesByTunnel map[string]uint64, now time.Time) (toStop []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for i := range s.plans {
		p := &s.plans[i]
		if live, ok := liveBytesByTunnel[p.TunnelID]; ok {
			if p.BaseBytes+live != p.UsedBytes {
				p.UsedBytes = p.BaseBytes + live
				changed = true
			}
		}
		if !p.Enabled {
			continue
		}
		if p.ExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339, p.ExpiresAt); err == nil && now.After(exp) {
				p.Enabled = false
				p.Status = "expired"
				toStop = append(toStop, p.TunnelID)
				changed = true
				continue
			}
		}
		if p.TrafficLimitGB > 0 {
			limitBytes := uint64(p.TrafficLimitGB * 1e9)
			if p.UsedBytes >= limitBytes {
				p.Enabled = false
				p.Status = "quota_exceeded"
				toStop = append(toStop, p.TunnelID)
				changed = true
				continue
			}
		}
	}
	if changed {
		s.saveLocked()
	}
	return toStop
}
