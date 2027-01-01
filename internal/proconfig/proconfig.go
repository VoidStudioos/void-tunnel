// Package proconfig implements the native Go engine of VoidStudioos/void-pro-config
// (merged with void-config-gen): 20-free-port collision-free scanner, National-Net (نت ملی)
// ArvanCDN Anycast Clean IPs, Iranian SNI/HTTP Host spoofing, REALITY Vision/XHTTP/gRPC,
// Hysteria2 (UDP), full Xray-core JSON with Fragment + Domestic DNS Resolvers, and Add-Only
// PasarGuard / Rebecca / 3x-ui installer command generation.
package proconfig

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ArvanCleanIPs are the 22 official ArvanCDN Anycast / Edge IPs from void-pro-config/arvan-ips.txt.
var ArvanCleanIPs = []string{
	"185.143.232.10", "185.143.232.120", "185.143.232.200",
	"185.143.233.10", "185.143.233.120", "185.143.233.200",
	"185.143.234.10", "185.143.234.120", "185.143.234.200",
	"185.143.235.10", "185.143.235.120", "185.143.235.200",
	"92.114.16.10", "92.114.16.120",
	"94.101.182.10", "94.101.182.120",
	"37.32.16.10", "37.32.17.10", "37.32.18.10", "37.32.19.10",
	"188.229.116.130", "2.189.255.130",
}

// CloudflareSeedCleanIPs are default Cloudflare Anycast Clean IP seeds (overridden when live scanner results exist).
var CloudflareSeedCleanIPs = []string{
	"104.16.132.229", "104.16.133.229", "104.17.107.69",
	"172.64.155.118", "172.67.73.163", "104.18.2.161",
}

// DefaultIranSNIs are domestic SNI / HTTP Host spoofing targets for NIN / National-Net survival.
var DefaultIranSNIs = []string{
	"www.varzesh3.com",
	"snapp.ir",
	"app.snapp.taxi",
	"www.digikala.com",
	"www.aparat.com",
	"divar.ir",
}

// DefaultIntlSNIs are default international REALITY SNIs (overridden when Void SNI Finder Grade-A results exist).
var DefaultIntlSNIs = []string{
	"www.microsoft.com",
	"workers.dev",
	"dl.google.com",
	"addons.mozilla.org",
}

// DefaultIranResolvers are default domestic resolvers (overridden by live RECURSIVE_OK resolvers from blackout audit).
var DefaultIranResolvers = []string{
	"178.22.122.100",
	"185.51.200.2",
	"217.218.155.155",
	"194.225.62.80",
}

// Request configures Void Pro-Config generation.
type Request struct {
	Mode       string   `json:"mode"`        // "national", "reality", "cdn", "spoof", "hy2", "all"
	PanelType  string   `json:"panel_type"`  // "pasarguard", "rebecca", "3x-ui"
	Address    string   `json:"address"`     // Iran Tunnel IP or Direct Domain
	Port       int      `json:"port"`        // Forwarded tunnel port (e.g. 11111 or 443)
	CDNHost    string   `json:"cdn_host"`    // ArvanCDN or Cloudflare proxied hostname
	UUID       string   `json:"uuid"`
	Path       string   `json:"path"`
	SNIs       []string `json:"snis"`
	Resolvers  []string `json:"resolvers"`
	CleanIPs   []string `json:"clean_ips"`
	CleanCount int      `json:"clean_count"`
	PublicKey  string   `json:"pbk"`
	ShortID    string   `json:"sid"`
	Hy2Pass    string   `json:"hy2_pass"`
	Hy2Obfs    string   `json:"hy2_obfs"`
	Fragment   bool     `json:"fragment"`
}

// Result contains all generated URIs, base64 subscription, Xray JSON profiles, free ports, and Add-Only CLI command.
type Result struct {
	Mode              string           `json:"mode"`
	UUID              string           `json:"uuid"`
	Path              string           `json:"path"`
	SNIs              []string         `json:"snis"`
	Resolvers         []string         `json:"resolvers"`
	URIs              []string         `json:"uris"`
	SubscriptionB64   string           `json:"subscription_b64"`
	XrayClientJSON    string           `json:"xray_client_json"`
	FreePorts         []int            `json:"free_ports"`
	AddOnlyInstallCmd string           `json:"add_only_install_cmd"`
	JSONProfilesCount int              `json:"json_profiles_count"`
	Profiles          []map[string]any `json:"-"`
}

func randUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ScanFreePorts finds up to count collision-free ports (checked on both TCP and UDP!).
func ScanFreePorts(count int) []int {
	if count <= 0 {
		count = 20
	}
	if count > 50 {
		count = 50
	}
	var ports []int
	seen := map[int]bool{}
	for p := 20000; p < 55000 && len(ports) < count; p += 137 {
		if seen[p] {
			continue
		}
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p))
		if err != nil {
			continue
		}
		_ = ln.Close()
		pc, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(p))
		if err != nil {
			continue
		}
		_ = pc.Close()
		seen[p] = true
		ports = append(ports, p)
	}
	return ports
}

func buildVLESSURI(addr string, port int, uid, remark string, params map[string]string) string {
	v := url.Values{}
	for k, val := range params {
		if val != "" {
			v.Set(k, val)
		}
	}
	host := addr
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("vless://%s@%s:%d?%s#%s",
		url.PathEscape(uid), host, port, v.Encode(), url.PathEscape(remark))
}

func buildHy2URI(addr string, port int, pass, sni, remark, obfs string) string {
	v := url.Values{}
	v.Set("sni", sni)
	v.Set("insecure", "0")
	if obfs != "" {
		v.Set("obfs", "salamander")
		v.Set("obfs-password", obfs)
	}
	host := addr
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("hy2://%s@%s:%d/?%s#%s",
		url.PathEscape(pass), host, port, v.Encode(), url.PathEscape(remark))
}

func buildXrayClientJSON(remark string, proxyOutbound map[string]any, resolvers []string, national, fragment bool) map[string]any {
	var dnsServers []any
	if len(resolvers) > 0 {
		dnsServers = append(dnsServers, map[string]any{
			"address": resolvers[0],
			"domains": []string{"geosite:category-ir"},
		})
		for _, r := range resolvers {
			dnsServers = append(dnsServers, r)
		}
	}
	if !national {
		dnsServers = append(dnsServers, "1.1.1.1", "8.8.8.8")
	}
	if len(dnsServers) == 0 {
		dnsServers = []any{"1.1.1.1", "8.8.8.8"}
	}

	outbounds := []any{proxyOutbound}
	if fragment {
		outbounds = append(outbounds, map[string]any{
			"tag":      "fragment",
			"protocol": "freedom",
			"settings": map[string]any{
				"fragment": map[string]any{
					"packets":  "tlshello",
					"length":   "10-30",
					"interval": "5-15",
				},
			},
		})
	}
	outbounds = append(outbounds,
		map[string]any{"tag": "direct", "protocol": "freedom"},
		map[string]any{"tag": "block", "protocol": "blackhole"},
	)

	return map[string]any{
		"remarks": remark,
		"log":     map[string]any{"loglevel": "warning"},
		"dns": map[string]any{
			"servers":       dnsServers,
			"queryStrategy": "UseIPv4",
		},
		"inbounds": []any{
			map[string]any{
				"tag":      "socks-in",
				"listen":   "127.0.0.1",
				"port":     10808,
				"protocol": "socks",
				"settings": map[string]any{"auth": "noauth", "udp": true},
				"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}},
			},
			map[string]any{
				"tag":      "http-in",
				"listen":   "127.0.0.1",
				"port":     10809,
				"protocol": "http",
			},
		},
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "IPIfNonMatch",
			"rules": []any{
				map[string]any{"type": "field", "domain": []string{"geosite:category-ir"}, "outboundTag": "direct"},
				map[string]any{"type": "field", "ip": []string{"geoip:ir", "geoip:private"}, "outboundTag": "direct"},
			},
		},
	}
}

// Generate produces the complete Void Pro-Config bundle (compatible with void-pro-config CLI & PasarGuard/Rebecca/3x-ui).
func Generate(req Request) Result {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "national"
	}
	national := mode == "national"
	panel := strings.ToLower(strings.TrimSpace(req.PanelType))
	if panel == "" {
		panel = "pasarguard"
	}
	uid := strings.TrimSpace(req.UUID)
	if uid == "" {
		uid = randUUID()
	}
	path := strings.TrimSpace(req.Path)
	if path == "" {
		path = "/vp-" + randHex(4)
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	addr := strings.TrimSpace(req.Address)
	cdnHost := strings.TrimSpace(req.CDNHost)
	if addr == "" && cdnHost != "" {
		addr = cdnHost
	}
	if addr == "" {
		addr = "127.0.0.1"
	}
	if cdnHost == "" {
		cdnHost = addr
	}
	port := req.Port
	if port <= 0 || port > 65535 {
		port = 443
	}
	sid := strings.TrimSpace(req.ShortID)
	if sid == "" {
		sid = randHex(4)
	}

	var snis []string
	for _, s := range req.SNIs {
		if t := strings.TrimSpace(s); t != "" {
			snis = append(snis, t)
		}
	}
	if len(snis) == 0 {
		if national {
			snis = append([]string{}, DefaultIranSNIs...)
		} else {
			snis = append([]string{}, DefaultIntlSNIs...)
		}
	}

	var resolvers []string
	for _, r := range req.Resolvers {
		if t := strings.TrimSpace(r); t != "" {
			resolvers = append(resolvers, t)
		}
	}
	if len(resolvers) == 0 {
		if national {
			resolvers = append([]string{}, DefaultIranResolvers...)
		} else {
			resolvers = []string{"1.1.1.1", "8.8.8.8"}
		}
	}

	cleanCount := req.CleanCount
	if cleanCount < 0 {
		cleanCount = 0
	}
	if cleanCount > 22 {
		cleanCount = 22
	}

	var uris []string
	var profiles []map[string]any

	// 1. CDN modes (WS, HTTPUpgrade, XHTTP) + Clean IPs (ArvanCDN for National-Net, Cloudflare for Intl)
	if mode == "national" || mode == "cdn" || mode == "all" {
		prefix := "CF"
		if national {
			prefix = "ArvanCDN"
		}
		for _, item := range []struct{ net, label string }{
			{"ws", "CDN WS"},
			{"httpupgrade", "CDN HTTPUpgrade"},
			{"xhttp", "CDN XHTTP"},
		} {
			rem := fmt.Sprintf("%s %s · %s", prefix, item.label, cdnHost)
			alpn := "http/1.1"
			if item.net == "xhttp" {
				alpn = "h2,http/1.1"
			}
			params := map[string]string{
				"encryption": "none",
				"security":   "tls",
				"type":       item.net,
				"sni":        cdnHost,
				"host":       cdnHost,
				"path":       path,
				"fp":         "chrome",
				"alpn":       alpn,
			}
			if item.net == "xhttp" {
				params["mode"] = "auto"
			}
			uris = append(uris, buildVLESSURI(addr, port, uid, rem, params))

			stream := map[string]any{
				"network":  item.net,
				"security": "tls",
				"tlsSettings": map[string]any{
					"serverName":  cdnHost,
					"fingerprint": "chrome",
					"alpn":        strings.Split(alpn, ","),
				},
			}
			switch item.net {
			case "ws":
				stream["wsSettings"] = map[string]any{"path": path, "headers": map[string]any{"Host": cdnHost}}
			case "httpupgrade":
				stream["httpupgradeSettings"] = map[string]any{"path": path, "host": cdnHost}
			case "xhttp":
				stream["xhttpSettings"] = map[string]any{"path": path, "host": cdnHost, "mode": "auto"}
			}
			if req.Fragment {
				stream["sockopt"] = map[string]any{"dialerProxy": "fragment"}
			}
			proxyOut := map[string]any{
				"tag":      "proxy",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{
						map[string]any{
							"address": addr,
							"port":    port,
							"users":   []any{map[string]any{"id": uid, "encryption": "none"}},
						},
					},
				},
				"streamSettings": stream,
			}
			profiles = append(profiles, buildXrayClientJSON(rem, proxyOut, resolvers, national, req.Fragment))
		}

		if cleanCount > 0 {
			pool := req.CleanIPs
			if len(pool) == 0 {
				if national {
					pool = ArvanCleanIPs
				} else {
					pool = CloudflareSeedCleanIPs
				}
			}
			for i := 0; i < len(pool) && i < cleanCount; i++ {
				ip := strings.TrimSpace(pool[i])
				if ip == "" {
					continue
				}
				rem := fmt.Sprintf("%s Clean %02d · %s", prefix, i+1, ip)
				uris = append(uris, buildVLESSURI(ip, port, uid, rem, map[string]string{
					"encryption": "none", "security": "tls", "type": "ws",
					"sni": cdnHost, "host": cdnHost, "path": path, "fp": "chrome", "alpn": "http/1.1",
				}))
			}
		}
	}

	// 2. HTTP Host Spoofing (for National-Net / NIN domestic tunnel hops)
	if mode == "national" || mode == "spoof" || mode == "all" {
		spPort := port
		if spPort == 443 {
			spPort = 8080
		}
		for i := 0; i < len(snis) && i < 6; i++ {
			dom := snis[i]
			uris = append(uris, buildVLESSURI(addr, spPort, uid, "HTTP Spoof · "+dom, map[string]string{
				"encryption": "none", "security": "none", "type": "tcp",
				"headerType": "http", "host": dom, "path": "/",
			}))
		}
	}

	// 3. REALITY Vision / XHTTP / gRPC
	pbk := strings.TrimSpace(req.PublicKey)
	if (mode == "reality" || mode == "national" || mode == "all") && pbk != "" {
		for i := 0; i < len(snis) && i < 3; i++ {
			dom := snis[i]
			uris = append(uris, buildVLESSURI(addr, port, uid, "REALITY Vision · "+dom, map[string]string{
				"encryption": "none", "flow": "xtls-rprx-vision", "security": "reality",
				"type": "tcp", "sni": dom, "fp": "chrome", "pbk": pbk, "sid": sid,
			}))
			uris = append(uris, buildVLESSURI(addr, port, uid, "REALITY XHTTP · "+dom, map[string]string{
				"encryption": "none", "security": "reality", "type": "xhttp", "mode": "auto",
				"path": path, "sni": dom, "fp": "chrome", "pbk": pbk, "sid": sid,
			}))
			if i == 0 {
				proxyOut := map[string]any{
					"tag":      "proxy",
					"protocol": "vless",
					"settings": map[string]any{
						"vnext": []any{map[string]any{
							"address": addr, "port": port,
							"users": []any{map[string]any{"id": uid, "encryption": "none", "flow": "xtls-rprx-vision"}},
						}},
					},
					"streamSettings": map[string]any{
						"network":  "tcp",
						"security": "reality",
						"realitySettings": map[string]any{
							"serverName": dom, "fingerprint": "chrome", "publicKey": pbk, "shortId": sid,
						},
					},
				}
				profiles = append(profiles, buildXrayClientJSON("REALITY Vision · "+dom, proxyOut, resolvers, national, false))
			}
		}
	}

	// 4. Hysteria2 (carried over Void Tunnel v2.2+ native UDP!)
	if mode == "hy2" || mode == "all" {
		hp := strings.TrimSpace(req.Hy2Pass)
		if hp == "" {
			hp = randHex(12)
		}
		uris = append(uris, buildHy2URI(addr, port, hp, snis[0], "Hysteria2 UDP · "+snis[0], strings.TrimSpace(req.Hy2Obfs)))
	}

	var clientJSON string
	if len(profiles) > 0 {
		b, _ := json.MarshalIndent(profiles[0], "", "  ")
		clientJSON = string(b)
	}

	natFlag := ""
	if national {
		natFlag = " --national"
	}
	installCmd := fmt.Sprintf(
		"bash <(curl -Ls https://raw.githubusercontent.com/VoidStudioos/void-pro-config/main/install.sh) --panel-type %s --yes%s --cdn %s --sni %s --resolver %s --clean %d",
		panel, natFlag, cdnHost, strings.Join(snis, ","), strings.Join(resolvers, ","), cleanCount,
	)

	subB64 := base64.StdEncoding.EncodeToString([]byte(strings.Join(uris, "\n")))
	return Result{
		Mode:              mode,
		UUID:              uid,
		Path:              path,
		SNIs:              snis,
		Resolvers:         resolvers,
		URIs:              uris,
		SubscriptionB64:   subB64,
		XrayClientJSON:    clientJSON,
		FreePorts:         ScanFreePorts(12),
		AddOnlyInstallCmd: installCmd,
		JSONProfilesCount: len(profiles),
		Profiles:          profiles,
	}
}
