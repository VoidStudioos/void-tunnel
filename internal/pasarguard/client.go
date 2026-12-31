// Package pasarguard implements a safe, direct REST API connector to PasarGuard panels
// for fetching node/system health and updating Host endpoints during failover or XHTTP split setup
// without manually editing live Xray Core Config files.
package pasarguard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Config stores connection credentials for a PasarGuard panel (saved 0o600 on disk, masked in GET).
type Config struct {
	BaseURL  string `json:"base_url"` // e.g. "https://panel.example.com" or "http://127.0.0.1:8000"
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	APIToken string `json:"api_token,omitempty"`
}

// Masked hides secrets for UI responses.
func (c Config) Masked() Config {
	if c.Password != "" {
		c.Password = "***"
	}
	if len(c.APIToken) > 4 {
		c.APIToken = "***" + c.APIToken[len(c.APIToken)-4:]
	} else if c.APIToken != "" {
		c.APIToken = "***"
	}
	return c
}

// StatusSummary holds live PasarGuard panel & node status.
type StatusSummary struct {
	Connected   bool             `json:"connected"`
	BaseURL     string           `json:"base_url"`
	Version     string           `json:"version,omitempty"`
	UsersTotal  int              `json:"users_total"`
	UsersActive int              `json:"users_active"`
	Nodes       []map[string]any `json:"nodes,omitempty"`
}

// Connector manages PasarGuard REST API calls and token acquisition.
type Connector struct {
	path       string
	mu         sync.Mutex
	cfg        Config
	httpClient *http.Client
}

// Open loads or initializes a PasarGuard connector config (0o600).
func Open(path string) *Connector {
	if path == "" {
		path = filepath.Join("data", "pasarguard.json")
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	c := &Connector{
		path:       path,
		httpClient: &http.Client{Timeout: 12 * time.Second},
	}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &c.cfg)
	}
	return c
}

// GetMaskedConfig returns the stored config with secrets masked.
func (c *Connector) GetMaskedConfig() Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.Masked()
}

// SaveConfig validates and stores PasarGuard connection credentials.
func (c *Connector) SaveConfig(in Config) (Config, error) {
	in.BaseURL = strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	if in.BaseURL == "" {
		return Config{}, errors.New("base_url is required")
	}
	u, err := url.Parse(in.BaseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return Config{}, errors.New("base_url must be a valid http:// or https:// URL")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if in.Password == "***" || in.Password == "" {
		in.Password = c.cfg.Password
	}
	if strings.HasPrefix(in.APIToken, "***") || (in.APIToken == "" && in.Username == "") {
		in.APIToken = c.cfg.APIToken
	}
	c.cfg = in
	if b, err := json.MarshalIndent(c.cfg, "", "  "); err == nil {
		_ = os.WriteFile(c.path, b, 0o600)
	}
	return c.cfg.Masked(), nil
}

func (c *Connector) ensureBearerToken(cfg Config) (string, error) {
	if cfg.APIToken != "" && !strings.HasPrefix(cfg.APIToken, "***") {
		return cfg.APIToken, nil
	}
	if cfg.Username == "" || cfg.Password == "" {
		return "", errors.New("either api_token or username+password is required")
	}
	form := url.Values{}
	form.Set("username", cfg.Username)
	form.Set("password", cfg.Password)
	form.Set("grant_type", "password")

	req, err := http.NewRequest(http.MethodPost, cfg.BaseURL+"/api/admin/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("admin token login HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.AccessToken == "" {
		return "", errors.New("empty access_token in PasarGuard response")
	}
	return out.AccessToken, nil
}

// FetchStatus authenticates and queries /api/system and /api/nodes on the PasarGuard panel.
func (c *Connector) FetchStatus() (StatusSummary, error) {
	c.mu.Lock()
	cfg := c.cfg
	c.mu.Unlock()
	if cfg.BaseURL == "" {
		return StatusSummary{Connected: false}, errors.New("PasarGuard base_url not configured")
	}
	tok, err := c.ensureBearerToken(cfg)
	if err != nil {
		return StatusSummary{Connected: false, BaseURL: cfg.BaseURL}, err
	}
	sum := StatusSummary{Connected: true, BaseURL: cfg.BaseURL}

	if sysMap, err := c.getJSONMap(cfg.BaseURL+"/api/system", tok); err == nil {
		if v, ok := sysMap["version"].(string); ok {
			sum.Version = v
		}
		if v, ok := sysMap["total_user"].(float64); ok {
			sum.UsersTotal = int(v)
		}
		if v, ok := sysMap["users_active"].(float64); ok {
			sum.UsersActive = int(v)
		}
	}
	if nodesReq, err := http.NewRequest(http.MethodGet, cfg.BaseURL+"/api/nodes", nil); err == nil {
		nodesReq.Header.Set("Authorization", "Bearer "+tok)
		if resp, err := c.httpClient.Do(nodesReq); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var list []map[string]any
				var wrapped struct {
					Nodes []map[string]any `json:"nodes"`
				}
				raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
				if json.Unmarshal(raw, &list) == nil {
					sum.Nodes = list
				} else if json.Unmarshal(raw, &wrapped) == nil {
					sum.Nodes = wrapped.Nodes
				}
			}
		}
	}
	return sum, nil
}

func (c *Connector) getJSONMap(endpoint, tok string) (map[string]any, error) {
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

// UpdateInboundHost updates the address & port of a Host entry inside PasarGuard's /api/hosts
// cleanly via REST API without touching Xray Core Config JSON directly.
func (c *Connector) UpdateInboundHost(inboundTag, remarkFilter, newAddress string, newPort int) (int, error) {
	if strings.TrimSpace(inboundTag) == "" || strings.TrimSpace(newAddress) == "" {
		return 0, errors.New("inbound_tag and new_address are required")
	}
	c.mu.Lock()
	cfg := c.cfg
	c.mu.Unlock()
	tok, err := c.ensureBearerToken(cfg)
	if err != nil {
		return 0, err
	}

	hostsMap, err := c.getJSONMap(cfg.BaseURL+"/api/hosts", tok)
	if err != nil {
		return 0, fmt.Errorf("fetch /api/hosts: %w", err)
	}
	arr, ok := hostsMap[inboundTag].([]any)
	if !ok {
		return 0, fmt.Errorf("inbound tag %q not found in /api/hosts", inboundTag)
	}
	updated := 0
	for _, item := range arr {
		hm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		rem, _ := hm["remark"].(string)
		if remarkFilter == "" || strings.Contains(strings.ToLower(rem), strings.ToLower(remarkFilter)) {
			hm["address"] = newAddress
			if newPort > 0 {
				hm["port"] = newPort
			}
			updated++
		}
	}
	if updated == 0 {
		return 0, errors.New("no matching host remark found under inbound_tag")
	}

	body, _ := json.Marshal(hostsMap)
	putReq, err := http.NewRequest(http.MethodPut, cfg.BaseURL+"/api/hosts", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	putReq.Header.Set("Authorization", "Bearer "+tok)
	putReq.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(putReq)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, fmt.Errorf("PUT /api/hosts HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return updated, nil
}
