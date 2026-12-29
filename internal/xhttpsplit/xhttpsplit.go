// Package xhttpsplit implements a clean-room VLESS + XHTTP Split (Upload via Iran / Direct Download from Foreign)
// link converter and Xray-core / PasarGuard configuration generator for Void Tunnel.
package xhttpsplit

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Spec defines the parameters for an asymmetric Upload-Iran / Direct-Download XHTTP setup.
type Spec struct {
	UUID       string `json:"uuid"`
	IranHost   string `json:"iran_host"`
	IranPort   int    `json:"iran_port"`
	ForeignIP  string `json:"foreign_ip"`
	ForeignPort int   `json:"foreign_port"`
	Path       string `json:"path"`
	HostHeader string `json:"host_header,omitempty"`
	Mode       string `json:"mode"`     // auto (default), packet-up, stream-up
	Security   string `json:"security"` // reality (default), tls, none
	SNI        string `json:"sni"`
	PublicKey  string `json:"pbk,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	ShortID    string `json:"sid,omitempty"`
	Fingerprint string `json:"fp"`
	Remark     string `json:"remark"`
}

// Output contains ready-to-use links and server/client JSON blocks.
type Output struct {
	Spec               Spec   `json:"spec"`
	DirectDownloadLink string `json:"direct_download_link"`
	BackupIranLink     string `json:"backup_iran_link"`
	ServerInboundJSON  string `json:"server_inbound_json"`
	ClientOutboundJSON string `json:"client_outbound_json"`
	PasarGuardGuideFA  string `json:"pasarguard_guide_fa"`
}

func randUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Normalize fills sensible defaults without overwriting user inputs.
func (s Spec) Normalize() Spec {
	if strings.TrimSpace(s.UUID) == "" {
		s.UUID = randUUID()
	}
	s.IranHost = strings.TrimSpace(s.IranHost)
	s.ForeignIP = strings.TrimSpace(s.ForeignIP)
	if s.IranPort <= 0 || s.IranPort > 65535 {
		s.IranPort = 11111
	}
	if s.ForeignPort <= 0 || s.ForeignPort > 65535 {
		s.ForeignPort = s.IranPort
	}
	s.Path = strings.TrimSpace(s.Path)
	if s.Path == "" {
		s.Path = "/vt-xhttp"
	}
	if !strings.HasPrefix(s.Path, "/") {
		s.Path = "/" + s.Path
	}
	s.Mode = strings.TrimSpace(strings.ToLower(s.Mode))
	if s.Mode == "" || s.Mode == "stream-one" {
		s.Mode = "auto" // stream-one cannot split upload/download across two IPs
	}
	s.Security = strings.TrimSpace(strings.ToLower(s.Security))
	if s.Security == "" {
		s.Security = "reality"
	}
	if strings.TrimSpace(s.SNI) == "" {
		s.SNI = "www.microsoft.com"
	}
	if strings.TrimSpace(s.Fingerprint) == "" {
		s.Fingerprint = "chrome"
	}
	if s.Security == "reality" && strings.TrimSpace(s.ShortID) == "" {
		s.ShortID = randHex(4)
	}
	if strings.TrimSpace(s.Remark) == "" {
		s.Remark = "VoidTunnel-UploadIR-DirectDL"
	}
	return s
}

// ParseVLESS extracts fields from an existing vless:// share link and overrides IranHost / ForeignIP if provided.
func ParseVLESS(rawURI, iranHostOverride, foreignIPOverride string) (Spec, error) {
	rawURI = strings.TrimSpace(rawURI)
	if !strings.HasPrefix(strings.ToLower(rawURI), "vless://") {
		return Spec{}, fmt.Errorf("uri must start with vless://")
	}
	u, err := url.Parse(rawURI)
	if err != nil {
		return Spec{}, err
	}
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	q := u.Query()
	sec := q.Get("security")
	if sec == "" {
		sec = "none"
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("host")
	}
	sp := Spec{
		UUID:        u.User.Username(),
		IranHost:    host,
		IranPort:    port,
		ForeignIP:   host,
		ForeignPort: port,
		Path:        q.Get("path"),
		HostHeader:  q.Get("host"),
		Mode:        q.Get("mode"),
		Security:    sec,
		SNI:         sni,
		PublicKey:   q.Get("pbk"),
		ShortID:     q.Get("sid"),
		Fingerprint: q.Get("fp"),
		Remark:      u.Fragment,
	}
	if strings.TrimSpace(iranHostOverride) != "" {
		h, p := splitHostPortDefault(iranHostOverride, port)
		sp.IranHost = h
		sp.IranPort = p
	}
	if strings.TrimSpace(foreignIPOverride) != "" {
		h, p := splitHostPortDefault(foreignIPOverride, sp.ForeignPort)
		sp.ForeignIP = h
		sp.ForeignPort = p
	}
	return sp.Normalize(), nil
}

func splitHostPortDefault(in string, defPort int) (string, int) {
	in = strings.TrimSpace(in)
	if h, pStr, err := net.SplitHostPort(in); err == nil {
		if p, err2 := strconv.Atoi(pStr); err2 == nil && p > 0 {
			return h, p
		}
		return h, defPort
	}
	return in, defPort
}

func formatHostForURI(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

// Build generates the Direct-Download VLESS URI, Backup 100%-Iran VLESS URI,
// Foreign Xray Server Inbound JSON, Client Outbound JSON, and PasarGuard 5.3+ guide.
func Build(in Spec) (Output, error) {
	s := in.Normalize()
	if s.IranHost == "" || s.ForeignIP == "" {
		return Output{}, fmt.Errorf("iran_host and foreign_ip are required")
	}

	dlSettings := map[string]any{
		"address":  s.ForeignIP,
		"port":     s.ForeignPort,
		"network":  "xhttp",
		"security": s.Security,
		"xhttpSettings": map[string]any{
			"path": s.Path,
		},
	}
	if s.HostHeader != "" {
		dlSettings["xhttpSettings"].(map[string]any)["host"] = s.HostHeader
	}
	switch s.Security {
	case "reality":
		dlSettings["realitySettings"] = map[string]any{
			"serverName":  s.SNI,
			"fingerprint": s.Fingerprint,
			"publicKey":   s.PublicKey,
			"shortId":     s.ShortID,
			"spiderX":     "/",
		}
	case "tls":
		dlSettings["tlsSettings"] = map[string]any{
			"serverName":  s.SNI,
			"fingerprint": s.Fingerprint,
			"alpn":        []string{"h2", "http/1.1"},
		}
	}

	extraMap := map[string]any{
		"downloadSettings": dlSettings,
	}
	extraBytes, _ := json.Marshal(extraMap)

	baseParams := func() url.Values {
		v := url.Values{}
		v.Set("encryption", "none")
		v.Set("type", "xhttp")
		v.Set("path", s.Path)
		v.Set("mode", s.Mode)
		v.Set("security", s.Security)
		if s.HostHeader != "" {
			v.Set("host", s.HostHeader)
		}
		if s.Security == "reality" {
			v.Set("sni", s.SNI)
			v.Set("fp", s.Fingerprint)
			if s.PublicKey != "" {
				v.Set("pbk", s.PublicKey)
			}
			if s.ShortID != "" {
				v.Set("sid", s.ShortID)
			}
			v.Set("spx", "/")
		} else if s.Security == "tls" {
			v.Set("sni", s.SNI)
			v.Set("fp", s.Fingerprint)
			v.Set("alpn", "h2,http/1.1")
		}
		return v
	}

	qDirect := baseParams()
	qDirect.Set("extra", string(extraBytes))
	directURI := fmt.Sprintf("vless://%s@%s:%d?%s#%s",
		url.PathEscape(s.UUID),
		formatHostForURI(s.IranHost),
		s.IranPort,
		qDirect.Encode(),
		url.PathEscape(s.Remark+" (Direct-DL)"))

	qBackup := baseParams()
	backupURI := fmt.Sprintf("vless://%s@%s:%d?%s#%s",
		url.PathEscape(s.UUID),
		formatHostForURI(s.IranHost),
		s.IranPort,
		qBackup.Encode(),
		url.PathEscape(s.Remark+" (Backup-Full-IR)"))

	// Server Inbound JSON (runs on Foreign server, listens on 0.0.0.0:<ForeignPort>)
	privKey := s.PrivateKey
	if privKey == "" {
		privKey = "<YOUR_XRAY_X25519_PRIVATE_KEY>"
	}
	inStream := map[string]any{
		"network":  "xhttp",
		"security": s.Security,
		"xhttpSettings": map[string]any{
			"path": s.Path,
			"mode": "auto",
		},
	}
	if s.Security == "reality" {
		inStream["realitySettings"] = map[string]any{
			"show":        false,
			"dest":        s.SNI + ":443",
			"xver":        0,
			"serverNames": []string{s.SNI},
			"privateKey":  privKey,
			"shortIds":    []string{s.ShortID},
		}
	}
	serverInbound := map[string]any{
		"tag":      "VT_XHTTP_SPLIT_IN",
		"listen":   "0.0.0.0",
		"port":     s.ForeignPort,
		"protocol": "vless",
		"settings": map[string]any{
			"clients": []map[string]any{
				{"id": s.UUID, "email": "vt-split@void"},
			},
			"decryption": "none",
		},
		"streamSettings": inStream,
	}
	srvBytes, _ := json.MarshalIndent(serverInbound, "", "  ")

	// Client Outbound JSON (works in every Xray-based client)
	outStream := map[string]any{
		"network":  "xhttp",
		"security": s.Security,
		"xhttpSettings": map[string]any{
			"path":             s.Path,
			"mode":             s.Mode,
			"downloadSettings": dlSettings,
		},
	}
	if s.HostHeader != "" {
		outStream["xhttpSettings"].(map[string]any)["host"] = s.HostHeader
	}
	if s.Security == "reality" {
		outStream["realitySettings"] = map[string]any{
			"serverName":  s.SNI,
			"fingerprint": s.Fingerprint,
			"publicKey":   s.PublicKey,
			"shortId":     s.ShortID,
			"spiderX":     "/",
		}
	} else if s.Security == "tls" {
		outStream["tlsSettings"] = map[string]any{
			"serverName":  s.SNI,
			"fingerprint": s.Fingerprint,
			"alpn":        []string{"h2", "http/1.1"},
		}
	}
	clientOutbound := map[string]any{
		"tag":      "proxy",
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []map[string]any{
				{
					"address": s.IranHost,
					"port":    s.IranPort,
					"users": []map[string]any{
						{"id": s.UUID, "encryption": "none"},
					},
				},
			},
		},
		"streamSettings": outStream,
	}
	cliBytes, _ := json.MarshalIndent(clientOutbound, "", "  ")

	guide := fmt.Sprintf(`راهنمای تنظیم در PasarGuard (نسخه 5.3+) یا 3x-ui بدون مصرف ترافیک دانلود شلتر:
1) تانل Void Tunnel پورت %d ایران (%s) را به پورت %d سرور خارج (%s) فوروارد کند.
2) اینباند XHTTP بالا را در Core Config سرور خارج قرار دهید (حتماً listen روی 0.0.0.0 باشد و پورت %d در فایروال خارج باز باشد).
3) در PasarGuard -> Hosts سه هاست روی این اینباند بسازید:
   - هاست ۱ (فقط مقصد دانلود - غیرفعال/Disabled): Address = %s ، Port = %d
   - هاست ۲ (اصلی کاربران - آپلود ایران / دانلود مستقیم): Address = %s ، Port = %d ، در بخش XHTTP گزینه Download Settings را روی «هاست ۱» بگذارید.
   - هاست ۳ (یدک کامل از ایران برای نت‌هایی که IP خارج بسته است): Address = %s ، Port = %d ، بدون Download Settings.`,
		s.IranPort, s.IranHost, s.ForeignPort, s.ForeignIP, s.ForeignPort,
		s.ForeignIP, s.ForeignPort, s.IranHost, s.IranPort, s.IranHost, s.IranPort)

	return Output{
		Spec:               s,
		DirectDownloadLink: directURI,
		BackupIranLink:     backupURI,
		ServerInboundJSON:  string(srvBytes),
		ClientOutboundJSON: string(cliBytes),
		PasarGuardGuideFA:  guide,
	}, nil
}
