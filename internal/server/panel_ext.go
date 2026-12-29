package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/backup"
	"github.com/VoidStudioos/bridgemesh/internal/blackout"
	"github.com/VoidStudioos/bridgemesh/internal/bundle"
	"github.com/VoidStudioos/bridgemesh/internal/config"
	"github.com/VoidStudioos/bridgemesh/internal/modes"
	"github.com/VoidStudioos/bridgemesh/internal/xhttpsplit"
)

const sessionCookieName = "vt_session"
const maxLogEntries = 200

type logEntry struct {
	Time     string `json:"time"`
	Level    string `json:"level"`
	TunnelID string `json:"tunnel_id,omitempty"`
	Message  string `json:"message"`
}

type logRing struct {
	mu      sync.Mutex
	entries []logEntry
}

func (r *logRing) add(level, tunnelID, msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = append(r.entries, logEntry{
		Time:     time.Now().UTC().Format("15:04:05"),
		Level:    level,
		TunnelID: tunnelID,
		Message:  msg,
	})
	if len(r.entries) > maxLogEntries {
		r.entries = r.entries[len(r.entries)-maxLogEntries:]
	}
}

func (r *logRing) list(tunnelID string) []logEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]logEntry, 0, len(r.entries))
	for i := len(r.entries) - 1; i >= 0; i-- {
		e := r.entries[i]
		if tunnelID == "" || e.TunnelID == tunnelID {
			out = append(out, e)
		}
	}
	return out
}

func (s *Server) addLog(level, tunnelID, msg string) {
	s.logs.add(level, tunnelID, msg)
}

func (s *Server) signSession(exp int64) string {
	key := s.authToken + "|" + s.secret
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(strconv.FormatInt(exp, 10)))
	return fmt.Sprintf("%d.%s", exp, hex.EncodeToString(mac.Sum(nil)))
}

func (s *Server) validSession(r *http.Request) bool {
	if s.authToken == "" {
		return true
	}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.authToken)) == 1 {
		return true
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	expStr, _, ok := strings.Cut(c.Value, ".")
	if !ok {
		return false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	expected := s.signSession(exp)
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(expected)) == 1
}

func (s *Server) handleAuthCheck(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_required": s.authToken != "",
		"authenticated": s.validSession(r),
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s.authToken == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auth_required": false})
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.Token)), []byte(s.authToken)) != 1 {
		s.addLog("WARN", "", "Failed panel login attempt")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid token"})
		return
	}
	exp := time.Now().Add(24 * time.Hour).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.signSession(exp),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
	s.addLog("INFO", "", "Panel login succeeded")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, _ *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	tid := strings.TrimSpace(r.URL.Query().Get("tunnel_id"))
	writeJSON(w, http.StatusOK, s.logs.list(tid))
}

func (s *Server) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var snap backup.Snapshot
	if err := json.NewDecoder(r.Body).Decode(&snap); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	if err := backup.Verify(snap); err != nil {
		s.addLog("ERROR", "", "Backup restore rejected: "+err.Error())
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "checksum verification failed: " + err.Error()})
		return
	}
	if err := s.store.Update(func(c *config.Config) {
		*c = snap.Config
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.addLog("INFO", "", fmt.Sprintf("Backup restored (%d tunnels)", len(snap.Config.Tunnels)))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"tunnels": len(snap.Config.Tunnels),
	})
}

func (s *Server) handleTunnelPairCmd(w http.ResponseWriter, cfg config.Config, t config.Tunnel) {
	localIP := strings.TrimSpace(cfg.PublicAddr)
	if localIP == "" {
		localIP = "LOCAL_SERVER_IP"
	}
	peerHost := strings.TrimSpace(cfg.PeerAddr)
	if peerHost == "" {
		peerHost = "PEER_IP:7788"
	}
	if !strings.Contains(peerHost, ":") {
		peerHost += ":7788"
	}
	payload := map[string]any{
		"id":            t.ID,
		"name":          t.Name,
		"mode_id":       t.ModeID,
		"driver":        t.Driver,
		"direction":     t.Direction,
		"transport":     t.Transport,
		"cover":         t.Cover,
		"preset":        t.Preset,
		"remote_addr":   localIP,
		"control_port":  t.ControlPort,
		"pool_size":     t.PoolSize,
		"forward_ports": t.ForwardPorts,
		"token":         t.Token,
		"enabled":       true,
	}
	b, _ := json.Marshal(payload)
	cmd := fmt.Sprintf("curl -sS -X POST http://%s/api/tunnels -H 'Content-Type: application/json' -d '%s'", peerHost, string(b))
	writeJSON(w, http.StatusOK, map[string]string{
		"command": cmd,
		"json":    string(b),
	})
}

func (s *Server) handleBlackoutCheck(w http.ResponseWriter, _ *http.Request) {
	cfg := s.store.Get()
	rep := blackout.DetectCondition(cfg.PeerAddr)
	s.addLog("INFO", "", fmt.Sprintf("Blackout diagnosis: %s (recursive resolvers=%d)", rep.Condition, rep.RecursiveResolvers))
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleBlackoutResolvers(w http.ResponseWriter, r *http.Request) {
	var custom []string
	if raw := strings.TrimSpace(r.URL.Query().Get("custom")); raw != "" {
		for _, p := range strings.Split(raw, ",") {
			if ip := strings.TrimSpace(p); ip != "" {
				custom = append(custom, ip)
			}
		}
	}
	res := blackout.ScanResolvers(custom, 1800*time.Millisecond)
	cfg := s.store.Get()
	foreignIP := strings.Split(cfg.PeerAddr, ":")[0]
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	writeJSON(w, http.StatusOK, map[string]any{
		"resolvers":         res,
		"dns_tunnel_guide":  blackout.RenderDNSTunnelGuide(foreignIP, domain, res),
	})
}

func (s *Server) handleBlackoutProfiles(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, blackout.Profiles)
}

func (s *Server) handleBlackoutApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		ProfileID   string `json:"profile_id"`
		ControlPort int    `json:"control_port"`
		ForwardPort string `json:"forward_port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	var prof *blackout.SurvivalProfile
	for i := range blackout.Profiles {
		if blackout.Profiles[i].ID == req.ProfileID {
			prof = &blackout.Profiles[i]
			break
		}
	}
	if prof == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown profile_id"})
		return
	}
	cfg := s.store.Get()
	remoteIP := strings.Split(strings.TrimSpace(cfg.PeerAddr), ":")[0]
	if remoteIP == "" {
		remoteIP = "127.0.0.1"
	}
	ctrlPort := req.ControlPort
	if ctrlPort <= 0 || ctrlPort > 65535 {
		ctrlPort = 18443
	}
	fwd := strings.TrimSpace(req.ForwardPort)
	if fwd == "" {
		fwd = "18080=18080"
	}
	m, ok := modes.Find(prof.ModeID)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mode not found: " + prof.ModeID})
		return
	}
	tok, _ := bundle.GenerateToken(16)
	tunID := "blackout-" + prof.ID
	t := config.Tunnel{
		ID:           tunID,
		Name:         "Blackout • " + m.Name,
		ModeID:       m.ID,
		Driver:       m.Engine,
		Direction:    m.Direction,
		Transport:    m.Transport,
		Cover:        m.Cover,
		Preset:       prof.Preset,
		NativeLive:   m.NativeRunnable,
		PoolSize:     prof.PoolSize,
		Enabled:      true,
		Priority:     1,
		RemoteAddr:   remoteIP,
		ControlPort:  ctrlPort,
		ForwardPorts: []string{fwd},
		Token:        tok,
		UpdatedAt:    time.Now().UTC(),
	}
	s.runner.Stop(tunID)
	_ = s.store.Update(func(c *config.Config) {
		c.AutoFailover = true
		replaced := false
		for i := range c.Tunnels {
			if c.Tunnels[i].ID == tunID {
				t.Token = c.Tunnels[i].Token
				if t.Token == "" {
					t.Token = tok
				}
				c.Tunnels[i] = t
				replaced = true
				break
			}
		}
		if !replaced {
			c.Tunnels = append(c.Tunnels, t)
		}
	})
	// Re-read saved tunnel token in case existing tunnel was updated
	for _, st := range s.store.Get().Tunnels {
		if st.ID == tunID {
			t = st
			break
		}
	}
	var startErr string
	if t.NativeLive {
		if err := s.startNativeTunnel(cfg.Role, t); err != nil {
			startErr = err.Error()
			s.addLog("ERROR", tunID, "Blackout profile start error: "+startErr)
		} else {
			s.addLog("INFO", tunID, "Applied blackout profile: "+prof.ID)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          startErr == "",
		"tunnel":      t,
		"start_error": startErr,
	})
}

func (s *Server) handleXHTTPSplitBuild(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		RawLink string         `json:"raw_link"`
		Spec    xhttpsplit.Spec `json:"spec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	cfg := s.store.Get()
	if req.Spec.IranHost == "" && cfg.PublicAddr != "" {
		req.Spec.IranHost = cfg.PublicAddr
	}
	if req.Spec.ForeignIP == "" && cfg.PeerAddr != "" {
		req.Spec.ForeignIP = strings.Split(cfg.PeerAddr, ":")[0]
	}
	sp := req.Spec
	if strings.TrimSpace(req.RawLink) != "" {
		iranOvr := ""
		if sp.IranHost != "" {
			if sp.IranPort > 0 {
				iranOvr = fmt.Sprintf("%s:%d", sp.IranHost, sp.IranPort)
			} else {
				iranOvr = sp.IranHost
			}
		}
		forOvr := ""
		if sp.ForeignIP != "" {
			if sp.ForeignPort > 0 {
				forOvr = fmt.Sprintf("%s:%d", sp.ForeignIP, sp.ForeignPort)
			} else {
				forOvr = sp.ForeignIP
			}
		}
		parsed, err := xhttpsplit.ParseVLESS(req.RawLink, iranOvr, forOvr)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		sp = parsed
	}
	out, err := xhttpsplit.Build(sp)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.addLog("INFO", "", fmt.Sprintf("Generated XHTTP Upload-Iran/Direct-DL links (%s:%d -> %s:%d)", out.Spec.IranHost, out.Spec.IranPort, out.Spec.ForeignIP, out.Spec.ForeignPort))
	writeJSON(w, http.StatusOK, out)
}
