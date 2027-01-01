package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/blackout"
	"github.com/VoidStudioos/bridgemesh/internal/cfscan"
	"github.com/VoidStudioos/bridgemesh/internal/proconfig"
	"github.com/VoidStudioos/bridgemesh/internal/voideco"
)

// handleVoidManifest exposes the standardized VoidStudio Ecosystem Bus manifest
// so VoidPanel, Void Tunnel, Void Pro-Config, Void SNI Finder, Void SNI Spoofer, and VoidToolBox discover and interoperate.
func (s *Server) handleVoidManifest(w http.ResponseWriter, _ *http.Request) {
	cfg := s.store.Get()
	port := 7788
	if idx := strings.LastIndex(cfg.ListenAddr, ":"); idx >= 0 {
		if p, err := strconv.Atoi(cfg.ListenAddr[idx+1:]); err == nil && p > 0 {
			port = p
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"suite":           "VoidPanel Unified Ecosystem",
		"version":         "2.4.0",
		"node_name":       cfg.NodeName,
		"role":            cfg.Role,
		"public_addr":     cfg.PublicAddr,
		"peer_addr":       cfg.PeerAddr,
		"active_tunnels":  len(cfg.Tunnels),
		"products":        voideco.ProbeEcosystem(port),
		"capabilities":    []string{"void-tunnel", "void-pro-config", "void-sni-finder", "void-snispoofer", "voidtoolbox", "eztunnel-runner", "pasarguard-api", "arvan-dns-failover", "customers-quota"},
	})
}

func (s *Server) handleProConfigGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req proconfig.Request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	cfg := s.store.Get()
	if req.Address == "" && cfg.PublicAddr != "" {
		req.Address = cfg.PublicAddr
	}
	if req.Port <= 0 && len(cfg.Tunnels) > 0 && len(cfg.Tunnels[0].ForwardPorts) > 0 {
		fp := strings.Split(cfg.Tunnels[0].ForwardPorts[0], "=")[0]
		if p, err := strconv.Atoi(strings.TrimPrefix(strings.TrimPrefix(fp, "tcp:"), "udp:")); err == nil && p > 0 {
			req.Port = p
		}
	}
	res := proconfig.Generate(req)
	s.addLog("INFO", "", fmt.Sprintf("Void Pro-Config generated %d URIs (mode=%s)", len(res.URIs), res.Mode))
	writeJSON(w, http.StatusOK, res)
}

// handleProConfigAutoPipeline connects ALL Void products in 1 click:
// 1. Runs Void SNI Finder (REALITY A-F grader with Anti-DPI fragmentation) + Clean Cloudflare IPv4 scan.
// 2. Runs Blackout Domestic Recursive DNS Resolver audit (finds live RECURSIVE_OK Iranian resolvers).
// 3. Reads active Void Tunnel entry IP & forwarded port.
// 4. Feeds winning SNIs + Clean IPs + Healthy Resolvers + Tunnel Port directly into Void Pro-Config!
func (s *Server) handleProConfigAutoPipeline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Mode      string `json:"mode"`       // "national" or "all"
		CDNHost   string `json:"cdn_host"`
		PublicKey string `json:"pbk"`
		ShortID   string `json:"sid"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "national"
	}

	cfg := s.store.Get()
	entryAddr := cfg.PublicAddr
	if entryAddr == "" {
		entryAddr = "127.0.0.1"
	}
	entryPort := 443
	if len(cfg.Tunnels) > 0 && len(cfg.Tunnels[0].ForwardPorts) > 0 {
		fp := strings.Split(cfg.Tunnels[0].ForwardPorts[0], "=")[0]
		if p, err := strconv.Atoi(strings.TrimPrefix(strings.TrimPrefix(fp, "tcp:"), "udp:")); err == nil && p > 0 {
			entryPort = p
		}
	}

	// Step 1: Audit live recursive resolvers
	resAudit := blackout.ScanResolvers(nil, 1500*time.Millisecond)
	var liveResolvers []string
	for _, rv := range resAudit {
		if rv.TunnelReady && rv.Domestic {
			liveResolvers = append(liveResolvers, rv.IP)
		}
	}

	// Step 2: Run Void SNI Finder + Clean IPv4 probe (when international mode or "all")
	var liveSNIs []string
	var liveCleanIPs []string
	if mode != "national" {
		opts := cfscan.Options{Port: 443, Timeout: 1800 * time.Millisecond, Threads: 10, VerifyTLS: true, Fragment: true}
		scores := cfscan.ScoreSNIs("1.1.1.1:443", 1, opts)
		for _, sc := range scores {
			if sc.Bucket == "USE" && len(liveSNIs) < 4 {
				liveSNIs = append(liveSNIs, sc.SNI)
			}
		}
		v4s := cfscan.ScanIPv4(10, opts)
		for _, ipRes := range v4s {
			if ipRes.OK {
				liveCleanIPs = append(liveCleanIPs, strings.Split(ipRes.Target, ":")[0])
			}
		}
	}

	bundle := proconfig.Generate(proconfig.Request{
		Mode:       mode,
		PanelType:  "pasarguard",
		Address:    entryAddr,
		Port:       entryPort,
		CDNHost:    req.CDNHost,
		SNIs:       liveSNIs,
		Resolvers:  liveResolvers,
		CleanIPs:   liveCleanIPs,
		CleanCount: 6,
		PublicKey:  req.PublicKey,
		ShortID:    req.ShortID,
		Fragment:   true,
	})
	s.addLog("INFO", "", fmt.Sprintf("1-Click Void Auto-Pipeline completed: %d URIs, %d live resolvers", len(bundle.URIs), len(liveResolvers)))
	writeJSON(w, http.StatusOK, map[string]any{
		"pipeline_ok":         true,
		"discovered_snis":     liveSNIs,
		"discovered_clean_ip": liveCleanIPs,
		"live_resolvers":      liveResolvers,
		"tunnel_entry":        fmt.Sprintf("%s:%d", entryAddr, entryPort),
		"bundle":              bundle,
	})
}
