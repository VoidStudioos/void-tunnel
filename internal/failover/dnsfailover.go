// Package failover implements automatic multi-provider DNS & traffic failover
// supporting ArvanCloud CDN v4.0 (reachable inside Iran NIN blackouts), Cloudflare v4,
// and custom Webhooks with anti-flap hysteresis.
package failover

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Rule defines one monitored entry server + automatic DNS failover record.
type Rule struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Provider      string `json:"provider"`    // "arvancloud", "cloudflare", "webhook"
	ZoneOrDomain  string `json:"zone_domain"` // Cloudflare ZoneID or ArvanCloud domain (e.g. example.com)
	RecordID      string `json:"record_id"`   // DNS record ID (or webhook URL when provider=="webhook")
	RecordName    string `json:"record_name"` // e.g. "ir1.example.com"
	APIToken      string `json:"api_token,omitempty"`
	PrimaryIP     string `json:"primary_ip"`
	BackupIP      string `json:"backup_ip"`
	CheckAddr     string `json:"check_addr"` // e.g. "87.107.206.174:443"
	Proxied       bool   `json:"proxied"`
	Enabled       bool   `json:"enabled"`
	CurrentIP     string `json:"current_ip"`
	State         string `json:"state"` // "primary", "failover_backup", "degraded"
	FailStreak    int    `json:"fail_streak"`
	RecoverStreak int    `json:"recover_streak"`
	LastCheckAt   string `json:"last_check_at,omitempty"`
	LastSwitchAt  string `json:"last_switch_at,omitempty"`
	LastError     string `json:"last_error,omitempty"`
}

// Masked returns a copy of Rule with APIToken masked for safe UI/API responses.
func (r Rule) Masked() Rule {
	if len(r.APIToken) > 4 {
		r.APIToken = "***" + r.APIToken[len(r.APIToken)-4:]
	} else if r.APIToken != "" {
		r.APIToken = "***"
	}
	return r
}

// Manager persists DNS failover rules and evaluates health with hysteresis.
type Manager struct {
	path           string
	mu             sync.Mutex
	rules          []Rule
	probeFn        func(addr string, timeout time.Duration) bool
	cfBaseURL      string
	arvanBaseURL   string
	httpClient     *http.Client
}

// Open loads or initializes a persistent DNS failover store (0o600).
func Open(path string) *Manager {
	if path == "" {
		path = filepath.Join("data", "dns_failover.json")
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	m := &Manager{
		path:         path,
		probeFn:      defaultTCPProbe,
		cfBaseURL:    "https://api.cloudflare.com/client/v4",
		arvanBaseURL: "https://napi.arvancloud.ir/cdn/4.0",
		httpClient:   &http.Client{Timeout: 10 * time.Second},
	}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &m.rules)
	}
	return m
}

func defaultTCPProbe(addr string, timeout time.Duration) bool {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func (m *Manager) saveLocked() {
	b, err := json.MarshalIndent(m.rules, "", "  ")
	if err == nil {
		_ = os.WriteFile(m.path, b, 0o600)
	}
}

// List returns all rules with API tokens masked.
func (m *Manager) List() []Rule {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Rule, len(m.rules))
	for i, r := range m.rules {
		out[i] = r.Masked()
	}
	return out
}

// Upsert creates or updates a failover rule.
func (m *Manager) Upsert(in Rule) (Rule, error) {
	in.Provider = strings.ToLower(strings.TrimSpace(in.Provider))
	if in.Provider != "arvancloud" && in.Provider != "cloudflare" && in.Provider != "webhook" {
		return Rule{}, errors.New("provider must be arvancloud, cloudflare, or webhook")
	}
	if net.ParseIP(strings.TrimSpace(in.PrimaryIP)) == nil || net.ParseIP(strings.TrimSpace(in.BackupIP)) == nil {
		return Rule{}, errors.New("valid primary_ip and backup_ip are required")
	}
	if strings.TrimSpace(in.CheckAddr) == "" {
		in.CheckAddr = net.JoinHostPort(strings.TrimSpace(in.PrimaryIP), "443")
	}
	if in.ID == "" {
		in.ID = fmt.Sprintf("dns-%d", time.Now().Unix())
	}
	if in.CurrentIP == "" {
		in.CurrentIP = strings.TrimSpace(in.PrimaryIP)
		in.State = "primary"
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	replaced := false
	for i := range m.rules {
		if m.rules[i].ID == in.ID {
			if strings.HasPrefix(in.APIToken, "***") || in.APIToken == "" {
				in.APIToken = m.rules[i].APIToken
			}
			m.rules[i] = in
			replaced = true
			break
		}
	}
	if !replaced {
		m.rules = append(m.rules, in)
	}
	m.saveLocked()
	return in.Masked(), nil
}

// Delete removes a rule by ID.
func (m *Manager) Delete(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.rules {
		if m.rules[i].ID == id {
			m.rules = append(m.rules[:i], m.rules[i+1:]...)
			m.saveLocked()
			return true
		}
	}
	return false
}

// EvaluateAll checks every enabled rule once, switching to BackupIP after 2 consecutive probe failures
// and failing back to PrimaryIP after 3 consecutive healthy probes (hysteresis prevents DNS flapping).
func (m *Manager) EvaluateAll() []Rule {
	m.mu.Lock()
	snapshot := make([]Rule, len(m.rules))
	copy(snapshot, m.rules)
	m.mu.Unlock()

	for i := range snapshot {
		r := &snapshot[i]
		if !r.Enabled {
			continue
		}
		ok := m.probeFn(r.CheckAddr, 2500*time.Millisecond)
		r.LastCheckAt = time.Now().UTC().Format(time.RFC3339)
		if ok {
			r.FailStreak = 0
			r.RecoverStreak++
			// Failback to PrimaryIP after 3 consecutive healthy checks
			if r.CurrentIP != r.PrimaryIP && r.RecoverStreak >= 3 {
				if err := m.pushDNSRecord(*r, r.PrimaryIP); err != nil {
					r.LastError = err.Error()
				} else {
					r.CurrentIP = r.PrimaryIP
					r.State = "primary"
					r.LastSwitchAt = r.LastCheckAt
					r.LastError = ""
				}
			}
		} else {
			r.RecoverStreak = 0
			r.FailStreak++
			// Failover to BackupIP after 2 consecutive failed checks
			if r.CurrentIP != r.BackupIP && r.FailStreak >= 2 {
				if err := m.pushDNSRecord(*r, r.BackupIP); err != nil {
					r.LastError = err.Error()
					r.State = "degraded"
				} else {
					r.CurrentIP = r.BackupIP
					r.State = "failover_backup"
					r.LastSwitchAt = r.LastCheckAt
					r.LastError = ""
				}
			}
		}
	}

	m.mu.Lock()
	m.rules = snapshot
	m.saveLocked()
	out := make([]Rule, len(m.rules))
	for i, r := range m.rules {
		out[i] = r.Masked()
	}
	m.mu.Unlock()
	return out
}

func (m *Manager) pushDNSRecord(r Rule, newIP string) error {
	recType := "A"
	if ip := net.ParseIP(newIP); ip != nil && ip.To4() == nil {
		recType = "AAAA"
	}
	switch r.Provider {
	case "cloudflare":
		url := fmt.Sprintf("%s/zones/%s/dns_records/%s", m.cfBaseURL, r.ZoneOrDomain, r.RecordID)
		body, _ := json.Marshal(map[string]any{
			"type":    recType,
			"name":    r.RecordName,
			"content": newIP,
			"ttl":     60,
			"proxied": r.Proxied,
		})
		req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+r.APIToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := m.httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fmt.Errorf("cloudflare HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
		}
		return nil

	case "arvancloud":
		// ArvanCloud CDN 4.0 API (reachable inside Iran even during international NIN blackouts!)
		url := fmt.Sprintf("%s/domains/%s/dns-records/%s", m.arvanBaseURL, r.ZoneOrDomain, r.RecordID)
		body, _ := json.Marshal(map[string]any{
			"type":          strings.ToLower(recType),
			"name":          r.RecordName,
			"value":         []map[string]any{{"ip": newIP, "port": nil, "weight": 100, "country": nil}},
			"ttl":           120,
			"cloud":         r.Proxied,
			"upstream_https": "default",
		})
		req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		tok := r.APIToken
		if !strings.HasPrefix(strings.ToLower(tok), "apikey ") {
			tok = "Apikey " + tok
		}
		req.Header.Set("Authorization", tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := m.httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fmt.Errorf("arvancloud HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
		}
		return nil

	case "webhook":
		body, _ := json.Marshal(map[string]any{
			"rule_id":     r.ID,
			"record_name": r.RecordName,
			"old_ip":      r.CurrentIP,
			"new_ip":      newIP,
			"timestamp":   time.Now().UTC().Format(time.RFC3339),
		})
		req, err := http.NewRequest(http.MethodPost, r.RecordID, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if r.APIToken != "" {
			req.Header.Set("Authorization", "Bearer "+r.APIToken)
		}
		resp, err := m.httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("webhook HTTP %d", resp.StatusCode)
		}
		return nil
	}
	return errors.New("unsupported provider")
}
