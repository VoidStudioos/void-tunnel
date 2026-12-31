package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/config"
	"github.com/VoidStudioos/bridgemesh/internal/customers"
	"github.com/VoidStudioos/bridgemesh/internal/dataplane"
	"github.com/VoidStudioos/bridgemesh/internal/extrunner"
	"github.com/VoidStudioos/bridgemesh/internal/failover"
	"github.com/VoidStudioos/bridgemesh/internal/modes"
	"github.com/VoidStudioos/bridgemesh/internal/pasarguard"
)

func (s *Server) startBackgroundMaintenance() {
	go func() {
		dnsTick := time.NewTicker(30 * time.Second)
		quotaTick := time.NewTicker(10 * time.Second)
		defer dnsTick.Stop()
		defer quotaTick.Stop()
		for {
			select {
			case <-dnsTick.C:
				s.dnsFailover.EvaluateAll()
			case <-quotaTick.C:
				s.enforceCustomerQuotas()
			}
		}
	}()
}

func (s *Server) enforceCustomerQuotas() {
	cfg := s.store.Get()
	liveBytes := make(map[string]uint64, len(cfg.Tunnels))
	for _, t := range cfg.Tunnels {
		st := s.runner.GetStats(t.ID)
		liveBytes[t.ID] = st.BytesRX + st.BytesTX
	}
	toStop := s.customers.Enforce(liveBytes, time.Now().UTC())
	for _, tid := range toStop {
		s.runner.Stop(tid)
		s.addLog("WARN", tid, "Customer tunnel auto-suspended (quota exceeded or expired)")
	}
}

// --- 1-Click External Engine Installer & Runner + Linux GRE Executor ---

func (s *Server) handleExternalEngines(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"engines": s.extRunner.Catalog(),
			"jobs":    s.extRunner.ListJobs(),
		})
	case http.MethodPost:
		var req struct {
			Action   string            `json:"action"` // "install", "start", "stop"
			EngineID string            `json:"engine_id"`
			Job      extrunner.JobSpec `json:"job"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		switch req.Action {
		case "install":
			ctx, cancel := context.WithTimeout(r.Context(), 95*time.Second)
			defer cancel()
			sp, err := s.extRunner.Install(ctx, req.EngineID)
			if err != nil {
				s.addLog("ERROR", "", fmt.Sprintf("Install %s failed: %v", req.EngineID, err))
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			s.addLog("INFO", "", fmt.Sprintf("Installed external engine: %s (%s)", sp.Name, sp.BinaryPath))
			writeJSON(w, http.StatusOK, sp)
		case "start":
			st, err := s.extRunner.StartJob(req.Job)
			if err != nil {
				s.addLog("ERROR", req.Job.ID, "External job start failed: "+err.Error())
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			s.addLog("INFO", req.Job.ID, fmt.Sprintf("External engine %s started (PID %d)", req.Job.EngineID, st.PID))
			writeJSON(w, http.StatusOK, st)
		case "stop":
			ok := s.extRunner.StopJob(req.Job.ID)
			s.addLog("INFO", req.Job.ID, "External engine job stopped")
			writeJSON(w, http.StatusOK, map[string]any{"stopped": ok})
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown action"})
		}
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleGRELive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Action string            `json:"action"` // "apply", "remove"
		Spec   extrunner.GRESpec `json:"spec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.Action == "remove" {
		err := extrunner.RemoveGRE(req.Spec.Iface, req.Spec.Mode == "4in6")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.addLog("INFO", "", "Removed GRE interface: "+req.Spec.Iface)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	executed, preview, err := extrunner.ApplyGRE(req.Spec)
	if err != nil {
		s.addLog("ERROR", "", "GRE apply failed: "+err.Error())
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "commands": preview})
		return
	}
	s.addLog("INFO", "", fmt.Sprintf("GRE interface %s (%s) applied (executed=%v)", req.Spec.Iface, req.Spec.Mode, executed))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"executed": executed,
		"commands": preview,
	})
}

// --- Automatic DNS Failover (ArvanCloud + Cloudflare + Webhook) ---

func (s *Server) handleDNSFailover(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.dnsFailover.List())
	case http.MethodPost:
		var req struct {
			Action string        `json:"action"` // "upsert", "evaluate", "delete"
			ID     string        `json:"id"`
			Rule   failover.Rule `json:"rule"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		switch req.Action {
		case "evaluate":
			res := s.dnsFailover.EvaluateAll()
			s.addLog("INFO", "", "Manual DNS failover evaluation completed")
			writeJSON(w, http.StatusOK, res)
		case "delete":
			ok := s.dnsFailover.Delete(req.ID)
			writeJSON(w, http.StatusOK, map[string]any{"deleted": ok})
		default:
			saved, err := s.dnsFailover.Upsert(req.Rule)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			s.addLog("INFO", "", fmt.Sprintf("DNS failover rule saved: %s (%s)", saved.RecordName, saved.Provider))
			writeJSON(w, http.StatusOK, saved)
		}
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

// --- Customer Tunnel Selling & Quota Management ---

func (s *Server) handleCustomers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.enforceCustomerQuotas()
		writeJSON(w, http.StatusOK, s.customers.List())
	case http.MethodPost:
		var req struct {
			Action    string         `json:"action"` // "create", "pause", "resume", "reset_usage", "renew", "delete"
			ID        string         `json:"id"`
			ExtraDays int            `json:"extra_days"`
			ExtraGB   float64        `json:"extra_gb"`
			Plan      customers.Plan `json:"plan"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		cfg := s.store.Get()
		switch req.Action {
		case "delete":
			tid, ok := s.customers.Delete(req.ID)
			if ok {
				s.runner.Stop(tid)
				_ = s.store.Update(func(c *config.Config) {
					next := c.Tunnels[:0]
					for _, t := range c.Tunnels {
						if t.ID != tid {
							next = append(next, t)
						}
					}
					c.Tunnels = next
				})
				s.addLog("INFO", tid, "Customer deleted: "+req.ID)
			}
			writeJSON(w, http.StatusOK, map[string]any{"deleted": ok})

		case "pause", "resume", "reset_usage", "renew":
			updated, err := s.customers.Action(req.ID, req.Action, req.ExtraDays, req.ExtraGB)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			if !updated.Enabled {
				s.runner.Stop(updated.TunnelID)
			} else {
				s.startCustomerTunnel(cfg, updated)
			}
			s.addLog("INFO", updated.TunnelID, fmt.Sprintf("Customer %s action: %s", updated.Name, req.Action))
			writeJSON(w, http.StatusOK, updated)

		default: // create
			created, err := s.customers.Create(cfg.PublicAddr, req.Plan)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			startErr := s.startCustomerTunnel(cfg, created)
			s.addLog("INFO", created.TunnelID, fmt.Sprintf("Customer created: %s (%.1f GB, %.0f Mbps)", created.Name, created.TrafficLimitGB, created.SpeedLimitMbps))
			writeJSON(w, http.StatusCreated, map[string]any{
				"customer":    created,
				"start_error": startErr,
			})
		}
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) startCustomerTunnel(cfg config.Config, p customers.Plan) string {
	m, ok := modes.Find(p.ModeID)
	if !ok {
		m, _ = modes.Find("bm-rev-tcpmux")
	}
	var limitBytes uint64
	if p.TrafficLimitGB > 0 {
		limitBytes = uint64(p.TrafficLimitGB * 1e9)
	}
	t := config.Tunnel{
		ID:           p.TunnelID,
		Name:         "Customer • " + p.Name,
		ModeID:       m.ID,
		Driver:       m.Engine,
		Direction:    m.Direction,
		Transport:    m.Transport,
		Cover:        m.Cover,
		Preset:       "balance",
		NativeLive:   true,
		PoolSize:     4,
		Enabled:      true,
		Priority:     10,
		RemoteAddr:   strings.Split(cfg.PeerAddr, ":")[0],
		ControlPort:  p.ControlPort,
		ForwardPorts: p.Ports,
		Token:        p.Token,
		UpdatedAt:    time.Now().UTC(),
	}
	_ = s.store.Update(func(c *config.Config) {
		for i := range c.Tunnels {
			if c.Tunnels[i].ID == t.ID {
				c.Tunnels[i] = t
				return
			}
		}
		c.Tunnels = append(c.Tunnels, t)
	})
	spec := dataplane.TunnelSpec{
		ID:               t.ID,
		Role:             string(cfg.Role),
		Direction:        m.NativeDirection,
		Wire:             m.NativeWire,
		BindAddr:         "0.0.0.0",
		RemoteAddr:       t.RemoteAddr,
		ControlPort:      t.ControlPort,
		PoolSize:         t.PoolSize,
		Token:            t.Token,
		Ports:            dataplane.ParsePortMaps(t.ForwardPorts),
		MaxBandwidthMbps: p.SpeedLimitMbps,
		MaxTrafficBytes:  limitBytes,
	}
	if err := s.runner.Start(spec); err != nil {
		return err.Error()
	}
	return ""
}

// --- Direct PasarGuard REST API Connector ---

func (s *Server) handlePasarGuard(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := s.pgConn.GetMaskedConfig()
		if cfg.BaseURL == "" {
			writeJSON(w, http.StatusOK, map[string]any{"configured": false, "config": cfg})
			return
		}
		st, err := s.pgConn.FetchStatus()
		errStr := ""
		if err != nil {
			errStr = err.Error()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"configured": true,
			"config":     cfg,
			"status":     st,
			"error":      errStr,
		})
	case http.MethodPost:
		var req struct {
			Action       string            `json:"action"` // "save", "switch_host"
			Config       pasarguard.Config `json:"config"`
			InboundTag   string            `json:"inbound_tag"`
			RemarkFilter string            `json:"remark_filter"`
			NewAddress   string            `json:"new_address"`
			NewPort      int               `json:"new_port"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if req.Action == "switch_host" {
			n, err := s.pgConn.UpdateInboundHost(req.InboundTag, req.RemarkFilter, req.NewAddress, req.NewPort)
			if err != nil {
				s.addLog("ERROR", "", "PasarGuard host switch failed: "+err.Error())
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			s.addLog("INFO", "", fmt.Sprintf("PasarGuard updated %d host(s) under %s -> %s", n, req.InboundTag, req.NewAddress))
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updated_hosts": n})
			return
		}
		saved, err := s.pgConn.SaveConfig(req.Config)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		st, stErr := s.pgConn.FetchStatus()
		errStr := ""
		if stErr != nil {
			errStr = stErr.Error()
		}
		s.addLog("INFO", "", "PasarGuard API connector configured: "+saved.BaseURL)
		writeJSON(w, http.StatusOK, map[string]any{"config": saved, "status": st, "error": errStr})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}
