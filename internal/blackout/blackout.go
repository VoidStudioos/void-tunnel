// Package blackout implements Iran NIN / internet-blackout diagnostics,
// domestic recursive DNS resolver auditing (true uncached upstream recursion + hijack detection),
// and emergency blackout tunnel survival profiles for Void Tunnel v2.0.
package blackout

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// ResolverSpec defines a known domestic Iranian or international recursive DNS resolver.
type ResolverSpec struct {
	IP       string `json:"ip"`
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Domestic bool   `json:"domestic"`
}

// DefaultResolvers lists major Iranian ISP/TCI/anti-sanction and global recursive resolvers.
var DefaultResolvers = []ResolverSpec{
	{IP: "178.22.122.100", Name: "Shecan Primary", Provider: "Shecan (IR)", Domestic: true},
	{IP: "185.51.200.2", Name: "Shecan Secondary", Provider: "Shecan (IR)", Domestic: true},
	{IP: "78.157.42.100", Name: "Electro Primary", Provider: "Electro (IR)", Domestic: true},
	{IP: "78.157.42.101", Name: "Electro Secondary", Provider: "Electro (IR)", Domestic: true},
	{IP: "10.202.10.10", Name: "RadarGame Primary", Provider: "TCI Radar (IR)", Domestic: true},
	{IP: "10.202.10.11", Name: "RadarGame Secondary", Provider: "TCI Radar (IR)", Domestic: true},
	{IP: "10.202.10.202", Name: "403.online Primary", Provider: "TCI Intra (IR)", Domestic: true},
	{IP: "10.202.10.102", Name: "403.online Secondary", Provider: "TCI Intra (IR)", Domestic: true},
	{IP: "185.55.226.26", Name: "Begzar Primary", Provider: "Begzar (IR)", Domestic: true},
	{IP: "185.55.225.25", Name: "Begzar Secondary", Provider: "Begzar (IR)", Domestic: true},
	{IP: "217.218.127.127", Name: "TIC / TCI Public 1", Provider: "TIC Iran", Domestic: true},
	{IP: "217.218.155.155", Name: "TIC / TCI Public 2", Provider: "TIC Iran", Domestic: true},
	{IP: "85.15.1.14", Name: "Shatel DNS 1", Provider: "Shatel (IR)", Domestic: true},
	{IP: "85.15.1.15", Name: "Shatel DNS 2", Provider: "Shatel (IR)", Domestic: true},
	{IP: "194.225.62.80", Name: "IPM / Academic", Provider: "IPM (IR)", Domestic: true},
	{IP: "91.99.101.12", Name: "ParsOnline DNS", Provider: "ParsOnline (IR)", Domestic: true},
	{IP: "151.232.0.1", Name: "Asiatech DNS", Provider: "Asiatech (IR)", Domestic: true},
	{IP: "5.200.200.200", Name: "Pishgaman DNS", Provider: "Pishgaman (IR)", Domestic: true},
	{IP: "1.1.1.1", Name: "Cloudflare 1.1.1.1", Provider: "Cloudflare (Global)", Domestic: false},
	{IP: "8.8.8.8", Name: "Google 8.8.8.8", Provider: "Google (Global)", Domestic: false},
	{IP: "9.9.9.9", Name: "Quad9 9.9.9.9", Provider: "Quad9 (Global)", Domestic: false},
}

// ResolverResult holds live wire-level audit results for a DNS resolver.
type ResolverResult struct {
	IP             string  `json:"ip"`
	Name           string  `json:"name"`
	Provider       string  `json:"provider"`
	Domestic       bool    `json:"domestic"`
	Status         string  `json:"status"` // RECURSIVE_OK, HIJACKED, CACHE_OR_NIN_ONLY, DEAD
	TunnelReady    bool    `json:"tunnel_ready"`
	RTTMs          float64 `json:"rtt_ms"`
	ResolvedIP     string  `json:"resolved_ip,omitempty"`
	UncachedRcode  int     `json:"uncached_rcode"`
	AuthorityCount int     `json:"authority_count"`
	Note           string  `json:"note"`
}

// SurvivalProfile describes a ready-to-apply Void Tunnel blackout profile.
type SurvivalProfile struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	ScenarioFA    string   `json:"scenario_fa"`
	ModeID        string   `json:"mode_id"`
	FallbackModes []string `json:"fallback_modes"`
	Preset        string   `json:"preset"`
	RecommendedPort int    `json:"recommended_port"`
	PoolSize      int      `json:"pool_size"`
}

// Profiles lists built-in Void Tunnel v2.0 survival profiles for Iran disruptions.
var Profiles = []SurvivalProfile{
	{
		ID:              "blackout-stealth-443",
		Name:            "۱. ضد فیلتر سنگین (Reverse TLS 1.3 + Scrap Decoy)",
		ScenarioFA:      "وقتی ترافیک معمولی و پورت‌های غیراستاندارد ریست می‌شوند ولی IP سرور خارج هنوز روی پورت 443/8443 باز است.",
		ModeID:          "bm-rev-tls",
		FallbackModes:   []string{"bm-rev-stealth", "bm-rev-scrap", "bm-rev-wss"},
		Preset:          "aggressive",
		RecommendedPort: 8443,
		PoolSize:        4,
	},
	{
		ID:              "blackout-dns-shape",
		Name:            "۲. پوشش DNS-over-TCP و کم‌آنتروپی (DNS-Shape + Entropy)",
		ScenarioFA:      "وقتی DPI حساسیت بالا روی الگوهای TLS/WS دارد و فقط جریان‌های شبیه DNS یا بایت‌های کم‌آنتروپی عبور می‌کنند.",
		ModeID:          "bm-rev-dns-shape",
		FallbackModes:   []string{"bm-rev-entropy", "bm-rev-sudoku", "bm-dir-ledger"},
		Preset:          "low-ram",
		RecommendedPort: 853,
		PoolSize:        3,
	},
	{
		ID:              "blackout-sarab-multipath",
		Name:            "۳. چندمسیره سراب (۴ مسیر موازی با سوییچ آنی)",
		ScenarioFA:      "وقتی پکت‌لاس و throttling شدید روی تک‌کانکشن وجود دارد (نیازمند باز بودن مسیر مستقیم IPv4 یا IPv6).",
		ModeID:          "bm-sarab-multipath",
		FallbackModes:   []string{"bm-dir-tcp", "wt-dir-tcp"},
		Preset:          "turbo",
		RecommendedPort: 4433,
		PoolSize:        4,
	},
	{
		ID:              "blackout-dnstt-emergency",
		Name:            "۴. خط اضطراری نت ملی (DNS Tunnel از طریق ریزالورهای ایران)",
		ScenarioFA:      "وقتی تمام IPهای خارج مستقیم بسته شده‌اند (نت ملی / قطعی کامل)، اما برخی ریزالورهای داخلی هنوز Recursion به NS خارج دارند.",
		ModeID:          "bm-rev-dns-shape",
		FallbackModes:   []string{"dnstt-udp-53"},
		Preset:          "low-ram",
		RecommendedPort: 5300,
		PoolSize:        2,
	},
}

// ConditionReport summarizes the 4-layer network state of an Iran node.
type ConditionReport struct {
	CheckedAt          string           `json:"checked_at"`
	Condition          string           `json:"condition"` // NORMAL_FILTERED, SEVERE_THROTTLE, PARTIAL_WHITELIST, NIN_BLACKOUT
	SummaryFA          string           `json:"summary_fa"`
	DomesticReachable  bool             `json:"domestic_reachable"`
	PeerIPv4Reachable  bool             `json:"peer_ipv4_reachable"`
	GlobalIPv4TLS      bool             `json:"global_ipv4_tls"`
	GlobalIPv6Reachable bool            `json:"global_ipv6_reachable"`
	RecursiveResolvers int              `json:"recursive_resolvers"`
	RecommendedProfile string           `json:"recommended_profile"`
	TopResolvers       []ResolverResult `json:"top_resolvers"`
	DNSTunnelGuide     string           `json:"dns_tunnel_guide"`
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// BuildDNSQuery constructs a minimal standard recursive DNS query packet (RD=1).
func BuildDNSQuery(txid uint16, qname string, qtype uint16) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, txid)
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x0100)) // standard query, RD=1
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))      // QDCOUNT=1
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))      // ANCOUNT
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))      // NSCOUNT
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))      // ARCOUNT
	for _, label := range strings.Split(strings.TrimSuffix(qname, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0x00)
	_ = binary.Write(&buf, binary.BigEndian, qtype)
	_ = binary.Write(&buf, binary.BigEndian, uint16(1)) // IN
	return buf.Bytes()
}

type dnsParsed struct {
	txid    uint16
	rcode   int
	ancount int
	nscount int
	firstA  string
}

func skipDNSName(pkt []byte, off int) int {
	for off < len(pkt) {
		l := int(pkt[off])
		if l == 0 {
			return off + 1
		}
		if (l & 0xC0) == 0xC0 {
			if off+2 > len(pkt) {
				return len(pkt)
			}
			return off + 2
		}
		off += 1 + l
	}
	return len(pkt)
}

func parseDNSResponse(pkt []byte) (dnsParsed, bool) {
	if len(pkt) < 12 {
		return dnsParsed{}, false
	}
	txid := binary.BigEndian.Uint16(pkt[0:2])
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if (flags & 0x8000) == 0 { // must be QR=1 response
		return dnsParsed{}, false
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	ns := int(binary.BigEndian.Uint16(pkt[8:10]))
	p := dnsParsed{
		txid:    txid,
		rcode:   int(flags & 0x000F),
		ancount: an,
		nscount: ns,
	}
	off := 12
	for i := 0; i < qd && off < len(pkt); i++ {
		off = skipDNSName(pkt, off)
		off += 4
	}
	for i := 0; i < an && off < len(pkt); i++ {
		off = skipDNSName(pkt, off)
		if off+10 > len(pkt) {
			break
		}
		rtype := binary.BigEndian.Uint16(pkt[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdlen > len(pkt) {
			break
		}
		if rtype == 1 && rdlen == 4 && p.firstA == "" {
			p.firstA = net.IP(pkt[off : off+4]).String()
		}
		off += rdlen
	}
	return p, true
}

// IsHijackedIP detects Iranian DNS filternet sinkholes (10.10.34.*), private, loopback, or unspecified IPs
// when querying a public international domain like cloudflare.com.
func IsHijackedIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return true
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if strings.HasPrefix(ipStr, "10.10.34.") {
		return true
	}
	if v4.IsUnspecified() || v4.IsLoopback() || v4.IsPrivate() {
		return true
	}
	return false
}

func queryUDP(resolverIP, qname string, qtype uint16, timeout time.Duration) (dnsParsed, float64, error) {
	var txB [2]byte
	_, _ = rand.Read(txB[:])
	txid := binary.BigEndian.Uint16(txB[:])
	pkt := BuildDNSQuery(txid, qname, qtype)

	addr := net.JoinHostPort(resolverIP, "53")
	start := time.Now()
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return dnsParsed{}, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return dnsParsed{}, 0, err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return dnsParsed{}, 0, err
	}
	rtt := float64(time.Since(start).Microseconds()) / 1000.0
	parsed, ok := parseDNSResponse(buf[:n])
	if !ok || parsed.txid != txid {
		return dnsParsed{}, rtt, fmt.Errorf("invalid dns reply")
	}
	return parsed, rtt, nil
}

// ProbeResolver performs a two-stage live DNS audit:
// 1. Queries A record for cloudflare.com to detect 10.10.34.* / private sinkhole hijacking.
// 2. Queries TXT for a random uncached subdomain vt-<nonce>.cloudflare.com to prove real upstream international recursion.
func ProbeResolver(spec ResolverSpec, timeout time.Duration) ResolverResult {
	res := ResolverResult{
		IP:            spec.IP,
		Name:          spec.Name,
		Provider:      spec.Provider,
		Domestic:      spec.Domestic,
		UncachedRcode: -1,
	}
	p1, rtt1, err := queryUDP(spec.IP, "cloudflare.com", 1, timeout) // QTYPE A = 1
	if err != nil {
		res.Status = "DEAD"
		res.Note = "بدون پاسخ UDP/53"
		return res
	}
	res.RTTMs = float64(int(rtt1*10)) / 10.0
	res.ResolvedIP = p1.firstA

	if p1.rcode == 0 && p1.firstA != "" && IsHijackedIP(p1.firstA) {
		res.Status = "HIJACKED"
		res.Note = fmt.Sprintf("مسموم / فیلترینگ (%s)", p1.firstA)
		return res
	}

	nonceName := fmt.Sprintf("vt-%s.cloudflare.com", randHex(6))
	p2, rtt2, err2 := queryUDP(spec.IP, nonceName, 16, timeout) // QTYPE TXT = 16
	if err2 != nil {
		res.Status = "CACHE_OR_NIN_ONLY"
		res.Note = "فقط کش داخلی؛ کوئری تصادفی به خارج نرسید"
		return res
	}
	res.RTTMs = float64(int(((rtt1+rtt2)/2)*10)) / 10.0
	res.UncachedRcode = p2.rcode
	res.AuthorityCount = p2.nscount

	// If a random nonexistent subdomain returns an answer record, the resolver uses wildcard hijacking.
	if p2.rcode == 0 && p2.ancount > 0 {
		res.Status = "HIJACKED"
		res.Note = "پاسخ جعلی Wildcard به ساب‌دامنه تصادفی"
		return res
	}
	if p2.rcode == 5 {
		res.Status = "CACHE_OR_NIN_ONLY"
		res.Note = "کوئری تصادفی REFUSED شد (فقط دامنه‌های خاص؛ نامناسب برای dnstt)"
		return res
	}
	// NXDOMAIN (3) OR Cloudflare RFC 4470 DNSSEC White-Lies NODATA (rcode=0, ancount=0, nscount=1..4 SOA)
	// proves the query traversed outside Iran to Cloudflare's authoritative nameserver!
	if (p2.rcode == 3 && p2.nscount >= 1) || (p2.rcode == 0 && p2.ancount == 0 && p2.nscount >= 1 && p2.nscount <= 4) {
		res.Status = "RECURSIVE_OK"
		res.TunnelReady = true
		res.Note = "Recursion واقعی به NS خارج تأیید شد (مناسب تانل DNS / dnstt)"
		return res
	}
	if p2.rcode == 3 {
		res.Status = "RECURSIVE_OK"
		res.TunnelReady = true
		res.Note = "پاسخ NXDOMAIN از بالادست (قابل استفاده)"
		return res
	}
	if p2.rcode == 0 && p2.nscount > 4 {
		res.Status = "CACHE_OR_NIN_ONLY"
		res.Note = fmt.Sprintf("ارجاع NS بدون Recursion کامل (NS=%d)", p2.nscount)
		return res
	}
	res.Status = "CACHE_OR_NIN_ONLY"
	res.Note = fmt.Sprintf("Recursion ناقص (RCODE=%d)", p2.rcode)
	return res
}

// ScanResolvers audits all built-in + custom resolvers in parallel.
func ScanResolvers(customIPs []string, timeout time.Duration) []ResolverResult {
	if timeout < 400*time.Millisecond {
		timeout = 1800 * time.Millisecond
	}
	specs := make([]ResolverSpec, 0, len(DefaultResolvers)+len(customIPs))
	seen := map[string]bool{}
	for _, s := range DefaultResolvers {
		seen[s.IP] = true
		specs = append(specs, s)
	}
	for _, raw := range customIPs {
		ip := strings.TrimSpace(raw)
		if ip == "" || seen[ip] || net.ParseIP(ip) == nil {
			continue
		}
		seen[ip] = true
		specs = append(specs, ResolverSpec{
			IP:       ip,
			Name:     "Custom Resolver",
			Provider: "User Custom",
			Domestic: true,
		})
	}

	out := make([]ResolverResult, len(specs))
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, s ResolverSpec) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[idx] = ProbeResolver(s, timeout)
		}(i, sp)
	}
	wg.Wait()

	rank := func(st string) int {
		switch st {
		case "RECURSIVE_OK":
			return 0
		case "CACHE_OR_NIN_ONLY":
			return 1
		case "HIJACKED":
			return 2
		default:
			return 3
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := rank(out[i].Status), rank(out[j].Status)
		if ri != rj {
			return ri < rj
		}
		if out[i].Domestic != out[j].Domestic {
			return out[i].Domestic // prefer domestic Iranian resolvers for NIN resilience!
		}
		return out[i].RTTMs < out[j].RTTMs
	})
	return out
}

func tcpReachable(addr string, timeout time.Duration) bool {
	if strings.TrimSpace(addr) == "" {
		return false
	}
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// RenderDNSTunnelGuide produces copy-ready emergency DNS tunnel setup commands
// pre-filled with the live healthy domestic resolvers discovered on the host.
func RenderDNSTunnelGuide(foreignIP string, domain string, healthyResolvers []ResolverResult) string {
	if strings.TrimSpace(foreignIP) == "" {
		foreignIP = "FOREIGN_VPS_IP"
	}
	if strings.TrimSpace(domain) == "" {
		domain = "t.example.com"
	}
	resolverIP := "178.22.122.100"
	var list []string
	for _, r := range healthyResolvers {
		if r.TunnelReady && r.Domestic {
			if len(list) == 0 {
				resolverIP = r.IP
			}
			list = append(list, fmt.Sprintf("%s (%s - %.0fms)", r.IP, r.Name, r.RTTMs))
		}
	}
	if len(list) == 0 {
		for _, r := range healthyResolvers {
			if r.TunnelReady {
				resolverIP = r.IP
				list = append(list, fmt.Sprintf("%s (%s)", r.IP, r.Name))
				break
			}
		}
	}
	healthyLine := strings.Join(list, ", ")
	if healthyLine == "" {
		healthyLine = "هیچ ریزالور Recursive سالمی در این لحظه پاسخ نداد"
	}
	return fmt.Sprintf(`# راهنمای خط اضطراری قطعی اینترنت / نت ملی (Emergency DNS Tunnel)
# ریزالورهای داخلی دارای Recursion فعال به خارج در همین لحظه:
# %s

# ۱) تنظیم رکورد DNS دامنه (قبل از قطعی انجام شود):
#   A     ns1.%s   ->  %s
#   NS    %s       ->  ns1.%s

# ۲) روی سرور خارج (%s):
dnstt-server -udp :5300 -privkey-file server.key %s 127.0.0.1:11111
iptables -t nat -A PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 5300

# ۳) روی سرور ایران (یا کلاینت داخل نت ملی) از طریق ریزالور داخلی سالم (%s:53):
dnstt-client -udp %s:53 -pubkey-file server.pub %s 127.0.0.1:7000
# سپس ترافیک اضطراری یا پنل/SSH را روی 127.0.0.1:7000 عبور دهید.`,
		healthyLine, domain, foreignIP, domain, domain, foreignIP, domain, resolverIP, resolverIP, domain)
}

// DetectCondition runs a 4-layer live blackout probe and recommends the optimal survival profile.
func DetectCondition(peerAddr string) ConditionReport {
	timeout := 1600 * time.Millisecond
	resolvers := ScanResolvers(nil, timeout)
	recCount := 0
	domAlive := false
	for _, r := range resolvers {
		if r.Domestic && r.Status != "DEAD" {
			domAlive = true
		}
		if r.TunnelReady {
			recCount++
		}
	}

	peerTarget := strings.TrimSpace(peerAddr)
	if peerTarget != "" && !strings.Contains(peerTarget, ":") {
		peerTarget += ":7788"
	}
	peerOK := tcpReachable(peerTarget, timeout)
	cfV4OK := tcpReachable("1.1.1.1:443", timeout) || tcpReachable("104.16.132.229:443", timeout)
	cfV6OK := tcpReachable("[2606:4700:4700::1111]:443", timeout)

	cond := "NORMAL_FILTERED"
	recProf := "blackout-stealth-443"
	summary := "مسیر مستقیم IPv4 به خارج باز است؛ بهترین حالت: Reverse TLS 1.3 / Stealth با پروفایل Aggressive."

	switch {
	case peerOK && cfV4OK:
		cond = "NORMAL_FILTERED"
		recProf = "blackout-stealth-443"
		summary = "ارتباط مستقیم با سرور خارج و اینترنت بین‌الملل برقرار است. بهترین حالت: Reverse TLS 1.3 یا Sarab Multi-Path."
	case peerOK && !cfV4OK:
		cond = "PARTIAL_WHITELIST"
		recProf = "blackout-stealth-443"
		summary = "اینترنت عمومی محدود/وایت‌لیست شده اما مسیر مستقیم به سرور خارج شما باز است! تانل Reverse TLS 1.3 / DNS-Shape را فعال نگه دارید."
	case !peerOK && cfV4OK:
		cond = "PEER_DOWN_GLOBAL_ALIVE"
		recProf = "blackout-stealth-443"
		summary = "اینترنت بین‌الملل (IPv4/IPv6) از این سرور باز است، اما سرور خارج فعلی (Peer) پاسخ نمی‌دهد؛ وضعیت یا IP سرور خارج را چک کنید."
	case !peerOK && !cfV4OK && cfV6OK:
		cond = "IPV4_CUT_IPV6_ALIVE"
		recProf = "blackout-sarab-multipath"
		summary = "مسیر IPv4 بین‌الملل قطع است ولی IPv6 باز است! ترافیک را روی IPv6 / 6to4 ببرید."
	case !peerOK && !cfV4OK && recCount > 0:
		cond = "NIN_BLACKOUT_DNS_ALIVE"
		recProf = "blackout-dnstt-emergency"
		summary = fmt.Sprintf("قطعی مستقیم بین‌الملل (نت ملی)، اما %d ریزالور هنوز Recursion به خارج دارند! خط اضطراری DNS Tunnel قابل استفاده است.", recCount)
	default:
		cond = "TOTAL_ISOLATION"
		recProf = "blackout-dns-shape"
		summary = "قطعی کامل مسیرهای مستقیم و Recursion عمومی. فقط رلهٔ داخلی دیتاسنترهای وایت‌لیست‌شده کارساز است."
	}

	top := resolvers
	if len(top) > 10 {
		top = top[:10]
	}
	foreignIP := strings.Split(peerTarget, ":")[0]
	return ConditionReport{
		CheckedAt:           time.Now().UTC().Format(time.RFC3339),
		Condition:           cond,
		SummaryFA:           summary,
		DomesticReachable:   domAlive,
		PeerIPv4Reachable:   peerOK,
		GlobalIPv4TLS:       cfV4OK,
		GlobalIPv6Reachable: cfV6OK,
		RecursiveResolvers:  recCount,
		RecommendedProfile:  recProf,
		TopResolvers:        top,
		DNSTunnelGuide:      RenderDNSTunnelGuide(foreignIP, "t.yourdomain.com", resolvers),
	}
}
