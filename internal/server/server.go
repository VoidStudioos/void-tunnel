package server

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/backup"
	"github.com/VoidStudioos/bridgemesh/internal/benchmark"
	"github.com/VoidStudioos/bridgemesh/internal/bundle"
	"github.com/VoidStudioos/bridgemesh/internal/carrier"
	"github.com/VoidStudioos/bridgemesh/internal/cfscan"
	"github.com/VoidStudioos/bridgemesh/internal/cluster"
	"github.com/VoidStudioos/bridgemesh/internal/config"
	"github.com/VoidStudioos/bridgemesh/internal/customers"
	"github.com/VoidStudioos/bridgemesh/internal/dataplane"
	"github.com/VoidStudioos/bridgemesh/internal/discovery"
	"github.com/VoidStudioos/bridgemesh/internal/driver"
	"github.com/VoidStudioos/bridgemesh/internal/extrunner"
	"github.com/VoidStudioos/bridgemesh/internal/failover"
	"github.com/VoidStudioos/bridgemesh/internal/ipv6"
	"github.com/VoidStudioos/bridgemesh/internal/modes"
	"github.com/VoidStudioos/bridgemesh/internal/outbound"
	"github.com/VoidStudioos/bridgemesh/internal/pasarguard"
	"github.com/VoidStudioos/bridgemesh/internal/peerbench"
	"github.com/VoidStudioos/bridgemesh/internal/preset"
	"github.com/VoidStudioos/bridgemesh/internal/sarab"
	"github.com/VoidStudioos/bridgemesh/internal/systemd"
	"github.com/VoidStudioos/bridgemesh/internal/telemetry"
	"github.com/VoidStudioos/bridgemesh/internal/watchdog"
)

//go:embed web/*
var webFS embed.FS

// Server exposes the BridgeMesh v1.0 REST API, live native engine, peer benchmark, and embedded dashboard.
type Server struct {
	store     *config.Store
	secret    string
	authToken string
	wd        *watchdog.Watchdog
	cluster   *cluster.Registry
	runner      *dataplane.Runner
	benchMgr    *peerbench.Manager
	extRunner   *extrunner.Manager
	dnsFailover *failover.Manager
	customers   *customers.Store
	pgConn      *pasarguard.Connector
	logs        logRing
	mux         *http.ServeMux
}

// New creates a new HTTP server backed by store.
func New(store *config.Store, secret string) *Server {
	return NewWithOptions(store, secret, "", watchdog.New(store, 30*time.Second, 2*time.Second))
}

// NewWithOptions creates a server with optional bearer auth token and shared watchdog.
func NewWithOptions(store *config.Store, secret, authToken string, wd *watchdog.Watchdog) *Server {
	s := &Server{
		store:     store,
		secret:    secret,
		authToken: authToken,
		wd:        wd,
		cluster:   cluster.OpenRegistry("data/cluster.json"),
		runner:      dataplane.NewRunner(),
		benchMgr:    peerbench.NewManager(),
		extRunner:   extrunner.NewManager("data/engines"),
		dnsFailover: failover.Open("data/dns_failover.json"),
		customers:   customers.Open("data/customers.json"),
		pgConn:      pasarguard.Open("data/pasarguard.json"),
		mux:         http.NewServeMux(),
	}
	s.routes()
	s.startBackgroundMaintenance()
	s.addLog("INFO", "", "VoidPanel • Void Tunnel v2.3.0 Unified Suite started")
	return s
}

// AutoStartEnabledNative starts any tunnels configured with NativeLive=true on server boot.
func (s *Server) AutoStartEnabledNative() {
	cfg := s.store.Get()
	for _, t := range cfg.Tunnels {
		if t.Enabled && t.NativeLive {
			_ = s.startNativeTunnel(cfg.Role, t)
		}
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/peer/") {
		peerToken := s.store.Get().PeerToken
		if peerToken != "" {
			got := r.Header.Get("X-Peer-Token")
			if subtle.ConstantTimeCompare([]byte(got), []byte(peerToken)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid peer token"})
				return
			}
		}
	} else if s.authToken != "" && strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/api/auth/") {
		if !s.validSession(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	// Core & Telemetry
	s.mux.HandleFunc("/api/status", s.handleStatus)
	s.mux.HandleFunc("/api/telemetry", s.handleTelemetry)
	s.mux.HandleFunc("/api/settings", s.handleSettings)
	s.mux.HandleFunc("/api/discovery", s.handleDiscovery)

	// Modes & Drivers Catalog (48 Reverse/Direct/L3/Kernel modes + 15 Drivers)
	s.mux.HandleFunc("/api/modes", s.handleModes)
	s.mux.HandleFunc("/api/presets", s.handlePresets)
	s.mux.HandleFunc("/api/drivers", s.handleDrivers)
	s.mux.HandleFunc("/api/outbounds", s.handleOutbounds)

	// Live Native Tunnels CRUD + Start/Stop + Deploy
	s.mux.HandleFunc("/api/tunnels", s.handleTunnels)
	s.mux.HandleFunc("/api/tunnels/", s.handleTunnelItem)

	// Real Peer-to-Peer Sequential Priority Benchmark & Route Scanner
	s.mux.HandleFunc("/api/scan/start", s.handleScanStart)
	s.mux.HandleFunc("/api/scan/status", s.handleScanStatus)
	s.mux.HandleFunc("/api/scan/stop", s.handleScanStop)
	s.mux.HandleFunc("/api/peer/bench-listen", s.handlePeerBenchListen)
	s.mux.HandleFunc("/api/peer/bench-dial", s.handlePeerBenchDial)

	// Auth, Logs & Backup Restore
	s.mux.HandleFunc("/api/auth/check", s.handleAuthCheck)
	s.mux.HandleFunc("/api/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("/api/auth/logout", s.handleAuthLogout)
	s.mux.HandleFunc("/api/logs", s.handleLogs)
	s.mux.HandleFunc("/api/backup/restore", s.handleBackupRestore)

	// Iran Blackout / NIN Diagnostics, Domestic Recursive DNS Resolver Audit & Survival Profiles
	s.mux.HandleFunc("/api/blackout/check", s.handleBlackoutCheck)
	s.mux.HandleFunc("/api/blackout/resolvers", s.handleBlackoutResolvers)
	s.mux.HandleFunc("/api/blackout/profiles", s.handleBlackoutProfiles)
	s.mux.HandleFunc("/api/blackout/apply", s.handleBlackoutApply)
	s.mux.HandleFunc("/api/xhttp-split/build", s.handleXHTTPSplitBuild)

	// v2.2.0: 1-Click External Engines + GRE, Arvan/Cloudflare DNS Failover, Customers Quota, PasarGuard API
	s.mux.HandleFunc("/api/engines", s.handleExternalEngines)
	s.mux.HandleFunc("/api/gre/live", s.handleGRELive)
	s.mux.HandleFunc("/api/dns-failover", s.handleDNSFailover)
	s.mux.HandleFunc("/api/customers", s.handleCustomers)
	s.mux.HandleFunc("/api/pasarguard", s.handlePasarGuard)

	// v2.3.0: VoidPanel Ecosystem Bus + Native Void Pro-Config & 1-Click Auto-Pipeline
	s.mux.HandleFunc("/api/void/manifest", s.handleVoidManifest)
	s.mux.HandleFunc("/api/pro-config/generate", s.handleProConfigGenerate)
	s.mux.HandleFunc("/api/pro-config/autopipeline", s.handleProConfigAutoPipeline)

	// Legacy & Utility Endpoints
	s.mux.HandleFunc("/api/probe", s.handleProbe)
	s.mux.HandleFunc("/api/watchdog/history", s.handleHistory)
	s.mux.HandleFunc("/api/watchdog/rollback", s.handleRollback)
	s.mux.HandleFunc("/api/sysctl", s.handleSysctl)
	s.mux.HandleFunc("/api/bundle", s.handleBundle)
	s.mux.HandleFunc("/api/carriers", s.handleCarrier)
	s.mux.HandleFunc("/api/benchmark", s.handleBenchmark)
	s.mux.HandleFunc("/api/benchmark/all", s.handleBenchmarkAll)
	s.mux.HandleFunc("/api/backup", s.handleBackup)
	s.mux.HandleFunc("/api/cluster/nodes", s.handleClusterNodes)
	s.mux.HandleFunc("/api/sarab/check", s.handleSarabCheck)
	s.mux.HandleFunc("/api/ipv6/status", s.handleIPv6Status)

	// Cloudflare Clean IPv4/IPv6/Neighbor, Anti-DPI SNI Finder, REALITY A-F Grader, Data Spoofing
	s.mux.HandleFunc("/api/scan/v4", s.handleCFScanV4)
	s.mux.HandleFunc("/api/scan/v6", s.handleCFScanV6)
	s.mux.HandleFunc("/api/scan/neighbors", s.handleCFScanNeighbors)
	s.mux.HandleFunc("/api/scan/sni", s.handleCFScanSNI)
	s.mux.HandleFunc("/api/scan/snis", s.handleCFScanSNIs)
	s.mux.HandleFunc("/api/reality/score", s.handleRealityScore)
	s.mux.HandleFunc("/api/reality/snippet", s.handleRealitySnippet)
	s.mux.HandleFunc("/api/spoof/profiles", s.handleSpoofProfiles)
	s.mux.HandleFunc("/api/spoof/preview", s.handleSpoofPreview)

	sub, _ := fs.Sub(webFS, "web")
	s.mux.Handle("/", http.FileServer(http.FS(sub)))
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	cfg := s.store.Get()
	type tunnelView struct {
		config.Tunnel
		LiveStats dataplane.Stats `json:"live_stats"`
	}
	views := make([]tunnelView, 0, len(cfg.Tunnels))
	for _, t := range cfg.Tunnels {
		views = append(views, tunnelView{
			Tunnel:    t,
			LiveStats: s.runner.GetStats(t.ID),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_name":        cfg.NodeName,
		"role":             cfg.Role,
		"listen_addr":      cfg.ListenAddr,
		"public_addr":      cfg.PublicAddr,
		"peer_addr":        cfg.PeerAddr,
		"active_tunnel_id": cfg.ActiveTunnelID,
		"auto_failover":    cfg.AutoFailover,
		"tunnels":          views,
		"outbounds":        cfg.Outbounds,
	})
}

func (s *Server) handleTelemetry(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, telemetry.Collect())
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		cfg := s.store.Get()
		writeJSON(w, http.StatusOK, map[string]any{
			"node_name":     cfg.NodeName,
			"role":          cfg.Role,
			"public_addr":   cfg.PublicAddr,
			"peer_addr":     cfg.PeerAddr,
			"auto_failover": cfg.AutoFailover,
		})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		NodeName     *string      `json:"node_name"`
		Role         *config.Role `json:"role"`
		PublicAddr   *string      `json:"public_addr"`
		PeerAddr     *string      `json:"peer_addr"`
		PeerToken    *string      `json:"peer_token"`
		AutoFailover *bool        `json:"auto_failover"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	_ = s.store.Update(func(c *config.Config) {
		if req.NodeName != nil {
			c.NodeName = strings.TrimSpace(*req.NodeName)
		}
		if req.Role != nil && (*req.Role == config.RoleHub || *req.Role == config.RoleSpoke) {
			c.Role = *req.Role
		}
		if req.PublicAddr != nil {
			c.PublicAddr = strings.TrimSpace(*req.PublicAddr)
		}
		if req.PeerAddr != nil {
			c.PeerAddr = strings.TrimSpace(*req.PeerAddr)
		}
		if req.PeerToken != nil {
			c.PeerToken = strings.TrimSpace(*req.PeerToken)
		}
		if req.AutoFailover != nil {
			c.AutoFailover = *req.AutoFailover
		}
	})
	writeJSON(w, http.StatusOK, s.store.Get())
}

func (s *Server) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, discovery.ScanHost())
}

func (s *Server) handleModes(w http.ResponseWriter, r *http.Request) {
	dir := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("direction")))
	eng := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("engine")))
	all := modes.All()
	out := make([]modes.ModeSpec, 0, len(all))
	for _, m := range all {
		if dir != "" && dir != "all" && m.Direction != dir {
			continue
		}
		if eng != "" && eng != "all" && m.Engine != eng {
			continue
		}
		out = append(out, m)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDrivers(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, driver.Catalog())
}

func (s *Server) handleOutbounds(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"templates": outbound.Templates(),
			"active":    s.store.Get().Outbounds,
		})
	case http.MethodPost:
		var o config.OutboundProfile
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if o.ID == "" {
			o.ID = "out-" + time.Now().Format("150405")
		}
		if err := s.store.Update(func(c *config.Config) {
			c.Outbounds = append(c.Outbounds, o)
		}); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, o)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleTunnels(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.store.Get().Tunnels)
	case http.MethodPost:
		var t config.Tunnel
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if t.ModeID != "" {
			if m, ok := modes.Find(t.ModeID); ok {
				if t.Name == "" {
					t.Name = m.Name
				}
				t.Driver = m.Engine
				t.Direction = m.Direction
				t.Transport = m.Transport
				t.Cover = m.Cover
				t.NativeLive = m.NativeRunnable
			}
		}
		if t.Driver == "" || t.ControlPort <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "driver/mode_id and control_port are required"})
			return
		}
		if t.ID == "" {
			t.ID = t.Driver + "-" + time.Now().Format("150405")
		}
		if t.Token == "" {
			if tok, err := bundle.GenerateToken(16); err == nil {
				t.Token = tok
			}
		}
		if t.Preset == "" {
			t.Preset = "balance"
		}
		if pr, ok := preset.Find(t.Preset); ok {
			if t.PoolSize <= 0 {
				t.PoolSize = pr.PoolSize
			}
			if t.Extra == nil {
				t.Extra = make(map[string]string)
			}
			t.Extra["preset"] = pr.ID
			t.Extra["mux_con"] = strconv.Itoa(pr.MuxCon)
			t.Extra["channel_size"] = strconv.Itoa(pr.ChannelSize)
			t.Extra["so_rcvbuf"] = strconv.Itoa(pr.SORcvBuf)
			t.Extra["so_sndbuf"] = strconv.Itoa(pr.SOSndBuf)
			t.Extra["heartbeat"] = strconv.Itoa(pr.HeartbeatSec)
		}
		if t.PoolSize <= 0 {
			t.PoolSize = 6
		}
		if t.Priority <= 0 {
			t.Priority = len(s.store.Get().Tunnels) + 1
		}
		t.Enabled = true
		t.UpdatedAt = time.Now()
		if err := s.store.Update(func(c *config.Config) {
			c.Tunnels = append(c.Tunnels, t)
		}); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if t.NativeLive {
			if err := s.startNativeTunnel(s.store.Get().Role, t); err != nil {
				writeJSON(w, http.StatusCreated, map[string]any{"tunnel": t, "start_error": err.Error()})
				return
			}
		}
		writeJSON(w, http.StatusCreated, t)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) startNativeTunnel(role config.Role, t config.Tunnel) error {
	wire := dataplane.WireTCP
	dir := dataplane.DirectionReverse
	if m, ok := modes.Find(t.ModeID); ok && m.NativeRunnable {
		wire = m.NativeWire
		dir = m.NativeDirection
	} else {
		switch strings.ToLower(t.Cover) {
		case "stealth":
			wire = dataplane.WireStealth
		case "chameleon":
			wire = dataplane.WireChameleon
		case "ledger":
			wire = dataplane.WireLedger
		default:
			switch strings.ToLower(t.Transport) {
			case "wss":
				wire = dataplane.WireWSS
			case "ws":
				wire = dataplane.WireWS
			case "tls":
				wire = dataplane.WireTLS
			case "stealth":
				wire = dataplane.WireStealth
			}
		}
		if strings.ToLower(t.Direction) == "direct" {
			dir = dataplane.DirectionDirect
		}
	}
	spec := dataplane.TunnelSpec{
		ID:          t.ID,
		Role:        string(role),
		Direction:   dir,
		Wire:        wire,
		BindAddr:    "0.0.0.0",
		RemoteAddr:  t.RemoteAddr,
		ControlPort: t.ControlPort,
		PoolSize:    t.PoolSize,
		Token:       t.Token,
		Ports:       dataplane.ParsePortMaps(t.ForwardPorts),
	}
	return s.runner.Start(spec)
}

func (s *Server) handleTunnelItem(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/tunnels/")
	cfg := s.store.Get()

	if strings.HasSuffix(path, "/start") && r.Method == http.MethodPost {
		id := strings.TrimSuffix(path, "/start")
		for _, t := range cfg.Tunnels {
			if t.ID == id {
				if err := s.startNativeTunnel(cfg.Role, t); err != nil {
					s.addLog("ERROR", id, "Start failed: "+err.Error())
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				s.addLog("INFO", id, "Tunnel started: "+t.Name)
				writeJSON(w, http.StatusOK, s.runner.GetStats(id))
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}

	if strings.HasSuffix(path, "/stop") && r.Method == http.MethodPost {
		id := strings.TrimSuffix(path, "/stop")
		s.runner.Stop(id)
		s.addLog("INFO", id, "Tunnel stopped")
		writeJSON(w, http.StatusOK, s.runner.GetStats(id))
		return
	}

	if strings.HasSuffix(path, "/restart") && r.Method == http.MethodPost {
		id := strings.TrimSuffix(path, "/restart")
		for _, t := range cfg.Tunnels {
			if t.ID == id {
				s.runner.Stop(id)
				time.Sleep(150 * time.Millisecond)
				if err := s.startNativeTunnel(cfg.Role, t); err != nil {
					s.addLog("ERROR", id, "Restart failed: "+err.Error())
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				s.addLog("INFO", id, "Tunnel restarted: "+t.Name)
				writeJSON(w, http.StatusOK, s.runner.GetStats(id))
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}

	if strings.HasSuffix(path, "/pair-cmd") {
		id := strings.TrimSuffix(path, "/pair-cmd")
		for _, t := range cfg.Tunnels {
			if t.ID == id {
				s.handleTunnelPairCmd(w, cfg, t)
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}

	if r.Method == http.MethodPut {
		id := path
		var patch struct {
			Name         string   `json:"name"`
			RemoteAddr   string   `json:"remote_addr"`
			ControlPort  int      `json:"control_port"`
			PoolSize     int      `json:"pool_size"`
			Preset       string   `json:"preset"`
			ForwardPorts []string `json:"forward_ports"`
			Enabled      *bool    `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		var updated config.Tunnel
		found := false
		_ = s.store.Update(func(c *config.Config) {
			for i := range c.Tunnels {
				if c.Tunnels[i].ID == id {
					if strings.TrimSpace(patch.Name) != "" {
						c.Tunnels[i].Name = strings.TrimSpace(patch.Name)
					}
					if strings.TrimSpace(patch.RemoteAddr) != "" {
						c.Tunnels[i].RemoteAddr = strings.TrimSpace(patch.RemoteAddr)
					}
					if patch.ControlPort > 0 && patch.ControlPort <= 65535 {
						c.Tunnels[i].ControlPort = patch.ControlPort
					}
					if patch.PoolSize > 0 {
						c.Tunnels[i].PoolSize = patch.PoolSize
					}
					if strings.TrimSpace(patch.Preset) != "" {
						c.Tunnels[i].Preset = strings.TrimSpace(patch.Preset)
					}
					if len(patch.ForwardPorts) > 0 {
						c.Tunnels[i].ForwardPorts = patch.ForwardPorts
					}
					if patch.Enabled != nil {
						c.Tunnels[i].Enabled = *patch.Enabled
					}
					c.Tunnels[i].UpdatedAt = time.Now().UTC()
					updated = c.Tunnels[i]
					found = true
					break
				}
			}
		})
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
			return
		}
		if updated.NativeLive && updated.Enabled {
			s.runner.Stop(id)
			time.Sleep(150 * time.Millisecond)
			if err := s.startNativeTunnel(cfg.Role, updated); err != nil {
				s.addLog("ERROR", id, "Updated but restart failed: "+err.Error())
				writeJSON(w, http.StatusOK, map[string]any{"tunnel": updated, "start_error": err.Error()})
				return
			}
		} else if !updated.Enabled {
			s.runner.Stop(id)
		}
		s.addLog("INFO", id, "Tunnel updated: "+updated.Name)
		writeJSON(w, http.StatusOK, updated)
		return
	}

	if strings.HasSuffix(path, "/config") {
		id := strings.TrimSuffix(path, "/config")
		// Check mode catalog first, fallback to legacy driver renderer
		if m, ok := modes.Find(id); ok {
			out := modes.RenderExternalConfig(m, string(cfg.Role), cfg.PublicAddr, 3080, "CHANGE_ME_TOKEN", []string{"443", "8443"})
			writeJSON(w, http.StatusOK, map[string]string{"config": out})
			return
		}
		for _, t := range cfg.Tunnels {
			if t.ID == id {
				if m, ok := modes.Find(t.ModeID); ok && m.Engine != "bridgemesh" {
					out := modes.RenderExternalConfig(m, string(cfg.Role), t.RemoteAddr, t.ControlPort, t.Token, t.ForwardPorts)
					writeJSON(w, http.StatusOK, map[string]string{"config": out})
					return
				}
				out, err := driver.RenderConfig(t, cfg.Role)
				if err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				writeJSON(w, http.StatusOK, map[string]string{"config": out})
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}

	if strings.HasSuffix(path, "/systemd") {
		id := strings.TrimSuffix(path, "/systemd")
		for _, t := range cfg.Tunnels {
			if t.ID == id {
				execCmd := "/usr/local/bin/" + t.Driver
				writeJSON(w, http.StatusOK, map[string]string{"unit": systemd.RenderUnit(t, execCmd)})
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}

	if r.Method == http.MethodDelete {
		id := path
		s.runner.Stop(id)
		removed := false
		_ = s.store.Update(func(c *config.Config) {
			next := make([]config.Tunnel, 0, len(c.Tunnels))
			for _, t := range c.Tunnels {
				if t.ID == id {
					removed = true
					continue
				}
				next = append(next, t)
			}
			c.Tunnels = next
			if c.ActiveTunnelID == id {
				c.ActiveTunnelID = ""
			}
		})
		if !removed {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
		return
	}
	http.NotFound(w, r)
}

func (s *Server) handleScanStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		PeerAddr     string   `json:"peer_addr"`
		LocalIP      string   `json:"local_ip"`
		Direction    string   `json:"direction"` // all, reverse, direct
		ModeIDs      []string `json:"mode_ids"`  // optional subset of mode IDs
		PayloadBytes int      `json:"payload_bytes"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	cfg := s.store.Get()
	peer := strings.TrimSpace(req.PeerAddr)
	if peer == "" {
		peer = cfg.PeerAddr
	}
	localIP := strings.TrimSpace(req.LocalIP)
	if localIP == "" {
		localIP = cfg.PublicAddr
	}
	// Persist chosen peer & local IP for convenience
	if peer != "" && peer != cfg.PeerAddr {
		_ = s.store.Update(func(c *config.Config) {
			c.PeerAddr = peer
			if localIP != "" {
				c.PublicAddr = localIP
			}
		})
	}
	if err := s.benchMgr.StartJobWithModes(peer, cfg.PeerToken, localIP, req.Direction, req.ModeIDs, req.PayloadBytes); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, s.benchMgr.Status())
}

func (s *Server) handleScanStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.benchMgr.Status())
}

func (s *Server) handleScanStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	s.benchMgr.Stop()
	writeJSON(w, http.StatusOK, s.benchMgr.Status())
}

func (s *Server) handlePeerBenchListen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req peerbench.ListenReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, peerbench.ListenResp{Error: err.Error()})
		return
	}
	port, _, err := peerbench.StartEphemeralServer("0.0.0.0", req.PortHint, req.Wire, req.Token)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, peerbench.ListenResp{Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, peerbench.ListenResp{Port: port})
}

func (s *Server) handlePeerBenchDial(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req peerbench.DialReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.TargetHost == "" || req.TargetPort <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_host and target_port are required"})
		return
	}
	res := peerbench.ExecuteClientProbe(req.TargetHost, req.TargetPort, req.Wire, req.Token, req.PayloadBytes)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	sample := s.wd.RunOnce()
	writeJSON(w, http.StatusOK, sample)
}

func (s *Server) handleHistory(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.wd.History())
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	target, ok := s.wd.Rollback()
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no previous tunnel recorded"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"active_tunnel_id": target})
}

func (s *Server) handleSysctl(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"sysctl": systemd.SysctlProfile()})
}

func (s *Server) handleBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	cfg := s.store.Get()
	if len(cfg.Tunnels) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ابتدا یک تونل بسازید"})
		return
	}
	t := cfg.Tunnels[0]
	token := t.Token
	if token == "" || token == "change-me" {
		if gen, err := bundle.GenerateToken(16); err == nil {
			token = gen
		}
	}
	b, err := bundle.Encode(bundle.Payload{
		HubAddr:      cfg.PublicAddr,
		Driver:       t.Driver,
		Transport:    t.Transport,
		ControlPort:  t.ControlPort,
		ForwardPorts: t.ForwardPorts,
		Token:        token,
	}, s.secret)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"bundle": b})
}

func (s *Server) handleCarrier(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusOK, []carrier.Kind{carrier.Direct, carrier.WSS, carrier.SixTo4, carrier.FourIn6})
		return
	}
	var spec carrier.Spec
	if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	out, err := carrier.RenderCommands(spec)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"commands": out,
		"l2tp":     carrier.RenderL2TPPassThrough(spec.Name, "10.10.10.2"),
	})
}

func (s *Server) handleBenchmark(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Host    string `json:"host"`
		Port    int    `json:"port"`
		Samples int    `json:"samples"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Host == "" || req.Port <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host and port are required"})
		return
	}
	res := benchmark.RunTCP(req.Host, req.Port, req.Samples, 2*time.Second)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBenchmarkAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	cfg := s.store.Get()
	results := benchmark.RunAll(cfg.Tunnels, 5, 2*time.Second)
	writeJSON(w, http.StatusOK, results)
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		snap, err := backup.Export(s.store.Get(), "1.0.0")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, snap)
	case http.MethodPost:
		var snap backup.Snapshot
		if err := json.NewDecoder(r.Body).Decode(&snap); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := backup.Verify(snap); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := s.store.Update(func(c *config.Config) { *c = snap.Config }); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "restored"})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleClusterNodes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.cluster.List())
	case http.MethodPost:
		var n cluster.Node
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil || n.ID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "node id is required"})
			return
		}
		s.cluster.Upsert(n)
		writeJSON(w, http.StatusCreated, n)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handlePresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, preset.All())
}

func (s *Server) handleIPv6Status(w http.ResponseWriter, _ *http.Request) {
	addrs := ipv6.LocalGlobalIPv6()
	writeJSON(w, http.StatusOK, map[string]any{
		"has_global_ipv6": len(addrs) > 0,
		"addresses":       addrs,
		"dual_stack":      true,
	})
}

func (s *Server) handleSarabCheck(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, sarab.CheckKernel())
}

func parseCFScanOpts(r *http.Request) cfscan.Options {
	q := r.URL.Query()
	port, _ := strconv.Atoi(q.Get("port"))
	threads, _ := strconv.Atoi(q.Get("threads"))
	sni := strings.TrimSpace(q.Get("sni"))
	return cfscan.Options{
		Port:      port,
		Timeout:   2 * time.Second,
		Threads:   threads,
		VerifyTLS: q.Get("tcp_only") != "1",
		SNI:       sni,
		Fragment:  q.Get("fragment") == "1",
		Gentle:    q.Get("gentle") == "1",
	}
}

func (s *Server) handleCFScanV4(w http.ResponseWriter, r *http.Request) {
	count, _ := strconv.Atoi(r.URL.Query().Get("count"))
	if count <= 0 {
		count = 15
	}
	writeJSON(w, http.StatusOK, cfscan.ScanIPv4(count, parseCFScanOpts(r)))
}

func (s *Server) handleCFScanV6(w http.ResponseWriter, r *http.Request) {
	count, _ := strconv.Atoi(r.URL.Query().Get("count"))
	if count <= 0 {
		count = 14
	}
	writeJSON(w, http.StatusOK, cfscan.ScanIPv6(count, parseCFScanOpts(r)))
}

func (s *Server) handleCFScanNeighbors(w http.ResponseWriter, r *http.Request) {
	ip := r.URL.Query().Get("ip")
	count, _ := strconv.Atoi(r.URL.Query().Get("count"))
	res, err := cfscan.ScanNeighbors(ip, count, parseCFScanOpts(r))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCFScanSNI(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	if target == "" {
		target = "1.1.1.1:443"
	}
	writeJSON(w, http.StatusOK, cfscan.FindSNIs(target, parseCFScanOpts(r)))
}

func (s *Server) handleCFScanSNIs(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, cfscan.DefaultSNIs)
}

func (s *Server) handleRealityScore(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	if target == "" {
		target = "1.1.1.1:443"
	}
	probes, _ := strconv.Atoi(r.URL.Query().Get("probes"))
	if probes <= 0 {
		probes = 2
	}
	writeJSON(w, http.StatusOK, cfscan.ScoreSNIs(target, probes, parseCFScanOpts(r)))
}

func (s *Server) handleRealitySnippet(w http.ResponseWriter, r *http.Request) {
	sni := r.URL.Query().Get("sni")
	if sni == "" {
		sni = "www.cloudflare.com"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"show":        false,
		"dest":        sni + ":443",
		"xver":        0,
		"serverNames": []string{sni},
		"privateKey":  "<YOUR_PRIVATE_KEY>",
		"shortIds":    []string{""},
	})
}

func (s *Server) handleSpoofProfiles(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, cfscan.SpoofProfiles)
}

func (s *Server) handleSpoofPreview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	prof := q.Get("profile")
	text := q.Get("text")
	if text == "" {
		text = "void-tunnel-ping"
	}
	sni := q.Get("sni")
	pad, _ := strconv.Atoi(q.Get("pad"))
	writeJSON(w, http.StatusOK, cfscan.PreviewSpoof(prof, text, sni, pad))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
