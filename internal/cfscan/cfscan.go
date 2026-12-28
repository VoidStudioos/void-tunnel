// Package cfscan provides pure-Go (stdlib-only) Cloudflare Clean IPv4/IPv6 scanning,
// /24 neighbor scanning, Anti-DPI TLS ClientHello fragmentation, REALITY SNI A-F grading,
// and Data Spoofing / Protocol Mimicry previews for the Void Tunnel control plane.
package cfscan

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

type prefixV6 struct {
	a, b uint16
	bits uint8
}

var cfIPv6Prefixes = []prefixV6{
	{0x2400, 0xcb00, 32},
	{0x2606, 0x4700, 32},
	{0x2803, 0xf800, 32},
	{0x2405, 0xb500, 32},
	{0x2405, 0x8100, 32},
	{0x2a06, 0x98c0, 29},
	{0x2c0f, 0xf248, 32},
}

type prefixV4 struct {
	base [4]byte
	bits uint8
}

var cfIPv4Prefixes = []prefixV4{
	{[4]byte{104, 16, 0, 0}, 13},
	{[4]byte{172, 64, 0, 0}, 13},
	{[4]byte{104, 24, 0, 0}, 14},
	{[4]byte{162, 159, 128, 0}, 17},
	{[4]byte{188, 114, 96, 0}, 20},
}

// DefaultSNIs is the curated list of 24 Cloudflare/CDN SNI hostnames.
var DefaultSNIs = []string{
	"www.cloudflare.com",
	"speed.cloudflare.com",
	"workers.dev",
	"cdnjs.cloudflare.com",
	"challenges.cloudflare.com",
	"api.cloudflare.com",
	"one.one.one.one",
	"www.microsoft.com",
	"www.apple.com",
	"www.amazon.com",
	"cdn.jsdelivr.net",
	"ajax.googleapis.com",
	"fonts.googleapis.com",
	"www.gstatic.com",
	"discord.com",
	"chatgpt.com",
	"api.openai.com",
	"chat.deepseek.com",
	"archive.org",
	"askubuntu.com",
	"stackexchange.com",
	"airtable.com",
	"calendly.com",
	"bun.sh",
}

// ScanResult is the JSON output for IP/SNI probes.
type ScanResult struct {
	Target string  `json:"target"`
	OK     bool    `json:"ok"`
	RTTMs  float64 `json:"rtt_ms"`
	Detail string  `json:"detail"`
}

// Options configures a parallel scan.
type Options struct {
	Port      int
	Timeout   time.Duration
	Threads   int
	VerifyTLS bool
	SNI       string
	Fragment  bool
	Gentle    bool
}

func (o Options) normalized() Options {
	if o.Port <= 0 || o.Port > 65535 {
		o.Port = 443
	}
	if o.Threads <= 0 {
		o.Threads = 12
	}
	if o.Gentle {
		if o.Threads > 25 {
			o.Threads = 25
		}
		if o.Timeout < 6*time.Second {
			o.Timeout = 6 * time.Second
		}
	} else {
		if o.Threads > 64 {
			o.Threads = 64
		}
		if o.Timeout < 300*time.Millisecond {
			o.Timeout = 2 * time.Second
		}
	}
	if o.SNI == "" {
		o.SNI = "www.cloudflare.com"
	}
	return o
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// SampleCFIPv6 generates a random IPv6 inside Cloudflare's official prefixes.
func SampleCFIPv6(idx int) net.IP {
	p := cfIPv6Prefixes[idx%len(cfIPv6Prefixes)]
	r := randBytes(12)
	b := make([]byte, 16)
	binary.BigEndian.PutUint16(b[0:2], p.a)
	if p.bits == 29 {
		binary.BigEndian.PutUint16(b[2:4], (p.b&0xFFF8)|(uint16(r[0])&0x0007))
	} else {
		binary.BigEndian.PutUint16(b[2:4], p.b)
	}
	copy(b[4:16], r)
	return net.IP(b)
}

// SampleCFIPv4 generates a random IPv4 inside Cloudflare's official prefixes.
func SampleCFIPv4(idx int) net.IP {
	p := cfIPv4Prefixes[idx%len(cfIPv4Prefixes)]
	base := binary.BigEndian.Uint32(p.base[:])
	hostMask := uint32(1<<(32-p.bits)) - 1
	r := binary.BigEndian.Uint32(randBytes(4))
	out := (base &^ hostMask) | (r & hostMask)
	ip := make([]byte, 4)
	binary.BigEndian.PutUint32(ip, out)
	return net.IP(ip)
}

// SampleNeighborsV4 returns up to count unique IPv4 neighbors in the same /24 subnet.
func SampleNeighborsV4(seedStr string, count int) ([]string, error) {
	ip := net.ParseIP(strings.TrimSpace(seedStr)).To4()
	if ip == nil {
		return nil, fmt.Errorf("invalid ipv4: %s", seedStr)
	}
	if count > 254 {
		count = 254
	}
	if count <= 0 {
		count = 16
	}
	used := [256]bool{}
	used[0] = true
	used[255] = true
	used[ip[3]] = true
	out := make([]string, 0, count)
	for attempts := 0; len(out) < count && attempts < 1024; attempts++ {
		last := randBytes(1)[0]
		if !used[last] {
			used[last] = true
			out = append(out, fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], last))
		}
	}
	return out, nil
}

// BuildTLSClientHello builds a valid TLS 1.2 ClientHello carrying SNI, ec_point_formats,
// supported_groups, signature_algorithms, and ALPN.
func BuildTLSClientHello(sni string) []byte {
	name := []byte(sni)
	var sniExt bytes.Buffer
	sniExt.Write([]byte{0x00, 0x00})
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(5+len(name)))
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(3+len(name)))
	sniExt.WriteByte(0x00)
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(name)))
	sniExt.Write(name)

	ecFmt := []byte{0x00, 0x0b, 0x00, 0x02, 0x01, 0x00}
	groups := []byte{0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18}
	sigAlgs := []byte{
		0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c,
		0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
	}
	alpn := []byte{
		0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c,
		0x02, 'h', '2',
		0x08, 'h', 't', 't', 'p', '/', '1', '.', '1',
	}

	var exts bytes.Buffer
	exts.Write(sniExt.Bytes())
	exts.Write(ecFmt)
	exts.Write(groups)
	exts.Write(sigAlgs)
	exts.Write(alpn)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	body.Write(randBytes(32))
	body.WriteByte(0x00)
	body.Write([]byte{0x00, 0x0a, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xc0, 0x30})
	body.Write([]byte{0x01, 0x00})
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01)
	bl := body.Len()
	hs.Write([]byte{byte(bl >> 16), byte(bl >> 8), byte(bl)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func writeFragmented(conn net.Conn, data []byte, frag bool) error {
	if !frag {
		_, err := conn.Write(data)
		return err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	lengths := []int{104, 1, 16, 1}
	offset := 0
	for i := 0; offset < len(data); i++ {
		if i >= 12 {
			_, err := conn.Write(data[offset:])
			return err
		}
		seg := lengths[i%len(lengths)]
		end := offset + seg
		if end > len(data) {
			end = len(data)
		}
		if _, err := conn.Write(data[offset:end]); err != nil {
			return err
		}
		offset = end
		if offset < len(data) {
			time.Sleep(time.Millisecond)
		}
	}
	return nil
}

func probeAddr(target, sni string, opts Options, label string) ScanResult {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", target, opts.Timeout)
	if err != nil {
		return ScanResult{Target: label, OK: false, Detail: "tcp-fail"}
	}
	defer conn.Close()
	if !opts.VerifyTLS {
		return ScanResult{Target: label, OK: true, RTTMs: float64(time.Since(start).Microseconds()) / 1000.0, Detail: "tcp-open"}
	}
	_ = conn.SetDeadline(time.Now().Add(opts.Timeout))
	hello := BuildTLSClientHello(sni)
	if err := writeFragmented(conn, hello, opts.Fragment); err != nil {
		return ScanResult{Target: label, OK: false, Detail: "write-err"}
	}
	resp := make([]byte, 7)
	n, err := conn.Read(resp)
	if err != nil {
		return ScanResult{Target: label, OK: false, Detail: "read-err:timeout"}
	}
	if n >= 2 && resp[0] == 0x16 && resp[1] == 0x03 {
		tag := "server-hello"
		if opts.Fragment {
			tag = "server-hello+frag"
		}
		return ScanResult{Target: label, OK: true, RTTMs: float64(time.Since(start).Microseconds()) / 1000.0, Detail: tag}
	}
	if n >= 7 && resp[0] == 0x15 {
		return ScanResult{Target: label, OK: false, Detail: fmt.Sprintf("tls-alert:%d", resp[6])}
	}
	return ScanResult{Target: label, OK: false, Detail: "unexpected"}
}

func sortResults(res []ScanResult) {
	sort.Slice(res, func(i, j int) bool {
		if res[i].OK != res[j].OK {
			return res[i].OK
		}
		return res[i].RTTMs < res[j].RTTMs
	})
}

func runParallel(items []string, opts Options, fn func(string) ScanResult) []ScanResult {
	opts = opts.normalized()
	if len(items) == 0 {
		return []ScanResult{}
	}
	workers := opts.Threads
	if workers > len(items) {
		workers = len(items)
	}
	ch := make(chan string, len(items))
	for _, it := range items {
		ch <- it
	}
	close(ch)
	var mu sync.Mutex
	out := make([]ScanResult, 0, len(items))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range ch {
				r := fn(it)
				mu.Lock()
				out = append(out, r)
				mu.Unlock()
				if opts.Gentle {
					time.Sleep(25 * time.Millisecond)
				}
			}
		}()
	}
	wg.Wait()
	sortResults(out)
	return out
}

func ScanIPv4(count int, opts Options) []ScanResult {
	if count > 200 {
		count = 200
	}
	opts = opts.normalized()
	items := make([]string, count)
	for i := 0; i < count; i++ {
		items[i] = fmt.Sprintf("%s:%d", SampleCFIPv4(i).String(), opts.Port)
	}
	return runParallel(items, opts, func(addr string) ScanResult {
		return probeAddr(addr, opts.SNI, opts, addr)
	})
}

func ScanIPv6(count int, opts Options) []ScanResult {
	if count > 200 {
		count = 200
	}
	opts = opts.normalized()
	items := make([]string, count)
	for i := 0; i < count; i++ {
		items[i] = fmt.Sprintf("[%s]:%d", SampleCFIPv6(i).String(), opts.Port)
	}
	return runParallel(items, opts, func(addr string) ScanResult {
		return probeAddr(addr, opts.SNI, opts, addr)
	})
}

func ScanNeighbors(seedIP string, count int, opts Options) ([]ScanResult, error) {
	opts = opts.normalized()
	ips, err := SampleNeighborsV4(seedIP, count)
	if err != nil {
		return nil, err
	}
	items := make([]string, len(ips))
	for i, ip := range ips {
		items[i] = fmt.Sprintf("%s:%d", ip, opts.Port)
	}
	return runParallel(items, opts, func(addr string) ScanResult {
		return probeAddr(addr, opts.SNI, opts, addr)
	}), nil
}

func FindSNIs(target string, opts Options) []ScanResult {
	opts = opts.normalized()
	opts.VerifyTLS = true
	return runParallel(DefaultSNIs, opts, func(sni string) ScanResult {
		return probeAddr(target, sni, opts, sni)
	})
}

// RealityScore represents an A..F graded SNI candidate.
type RealityScore struct {
	SNI         string  `json:"sni"`
	Eligible    bool    `json:"eligible"`
	Grade       string  `json:"grade"`
	Bucket      string  `json:"bucket"`
	Score       float64 `json:"score"`
	AvgRTTMs    float64 `json:"avg_rtt_ms"`
	JitterMs    float64 `json:"jitter_ms"`
	SuccessRate float64 `json:"success_rate"`
	Reason      string  `json:"reason"`
	Detail      string  `json:"detail"`
}

func EvaluateMetrics(sni string, rtts []float64, total int, lastDetail string) RealityScore {
	if total <= 0 || len(rtts) == 0 {
		return RealityScore{
			SNI:    sni,
			Grade:  "F",
			Bucket: "AVOID",
			Reason: fmt.Sprintf("Unreachable (%s)", lastDetail),
			Detail: lastDetail,
		}
	}
	succ := float64(len(rtts)) / float64(total)
	sum := 0.0
	for _, v := range rtts {
		sum += v
	}
	avg := sum / float64(len(rtts))
	jit := 0.0
	if len(rtts) > 1 {
		for i := 1; i < len(rtts); i++ {
			jit += math.Abs(rtts[i] - rtts[i-1])
		}
		jit /= float64(len(rtts) - 1)
	}
	sLat := clamp01(1.0-avg/900.0) * 30.0
	sJit := clamp01(1.0-jit/200.0) * 20.0
	score := math.Min(100.0, math.Max(0.0, succ*50.0+sLat+sJit))
	grade, bucket, reason := "D", "AVOID", fmt.Sprintf("Slow / jittery • %.0fms RTT • %.1fms jitter", avg, jit)
	if succ < 1.0 {
		if score >= 55 {
			grade, bucket, reason = "C", "MAYBE", fmt.Sprintf("Partial %.0f%% (%.0fms avg)", succ*100, avg)
		} else {
			reason = fmt.Sprintf("Unstable %.0f%% (%s)", succ*100, lastDetail)
		}
	} else if score >= 82 {
		grade, bucket, reason = "A", "USE", fmt.Sprintf("Clean ServerHello • %.0fms RTT • %.1fms jitter", avg, jit)
	} else if score >= 68 {
		grade, bucket, reason = "B", "USE", fmt.Sprintf("Stable ServerHello • %.0fms RTT • %.1fms jitter", avg, jit)
	} else if score >= 55 {
		grade, bucket, reason = "C", "MAYBE", fmt.Sprintf("High latency • %.0fms RTT • %.1fms jitter", avg, jit)
	}
	return RealityScore{
		SNI: sni, Eligible: succ == 1.0, Grade: grade, Bucket: bucket,
		Score: math.Round(score*10) / 10, AvgRTTMs: math.Round(avg*10) / 10,
		JitterMs: math.Round(jit*10) / 10, SuccessRate: succ, Reason: reason, Detail: lastDetail,
	}
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func ScoreSNIs(target string, probes int, opts Options) []RealityScore {
	opts = opts.normalized()
	opts.VerifyTLS = true
	if probes < 1 {
		probes = 1
	}
	if probes > 5 {
		probes = 5
	}
	workers := opts.Threads
	if workers > len(DefaultSNIs) {
		workers = len(DefaultSNIs)
	}
	ch := make(chan string, len(DefaultSNIs))
	for _, s := range DefaultSNIs {
		ch <- s
	}
	close(ch)
	var mu sync.Mutex
	out := make([]RealityScore, 0, len(DefaultSNIs))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sni := range ch {
				var rtts []float64
				last := ""
				for p := 0; p < probes; p++ {
					r := probeAddr(target, sni, opts, sni)
					last = r.Detail
					if r.OK {
						rtts = append(rtts, r.RTTMs)
					}
				}
				sc := EvaluateMetrics(sni, rtts, probes, last)
				mu.Lock()
				out = append(out, sc)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		return out[i].Score > out[j].Score
	})
	return out
}

// SpoofProfileInfo describes a protocol mimicry profile.
type SpoofProfileInfo struct {
	ID            string `json:"id"`
	DescriptionFA string `json:"description_fa"`
}

var SpoofProfiles = []SpoofProfileInfo{
	{"http-post", "پوشش HTTP/1.1 POST با هدرهای واقعی nginx و X-Request-Id"},
	{"dns-tcp", "فریم DNS-over-TCP با هدر ۱۲ بایتی و طول‌دهی استاندارد"},
	{"tls-appdata", "رکورد ظاهری TLS 1.2/1.3 AppData (0x17 0x03 0x03) با پدینگ اختیاری"},
	{"entropy-pad", "تزریق بایت‌های تصادفی برای هموارکردن سایز بسته‌ها"},
	{"sni-decoy-hello", "پیش‌درآمد ClientHello واقعی با SNI دلخواه + فریم TLS AppData"},
}

// SpoofPreview is the response for /api/spoof/preview.
type SpoofPreview struct {
	Profile       string `json:"profile"`
	RawBytes      int    `json:"raw_bytes"`
	WireBytes     int    `json:"wire_bytes"`
	OverheadBytes int    `json:"overhead_bytes"`
	Verified      bool   `json:"verified"`
	HexPreview    string `json:"hex_preview"`
	ASCIIPreview  string `json:"ascii_preview"`
}

func PreviewSpoof(profile, text, sni string, padLen int) SpoofPreview {
	if padLen < 0 {
		padLen = 0
	}
	if padLen > 512 {
		padLen = 512
	}
	if sni == "" {
		sni = "www.cloudflare.com"
	}
	raw := []byte(text)
	var wire []byte
	var back []byte
	switch strings.ToLower(profile) {
	case "http-post", "http":
		profile = "http-post"
		head := fmt.Sprintf("POST /api/v1/sync HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/octet-stream\r\nX-Request-Id: %s\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n", sni, hex.EncodeToString(randBytes(8)), len(raw))
		wire = append([]byte(head), raw...)
		if idx := bytes.Index(wire, []byte("\r\n\r\n")); idx >= 0 {
			back = wire[idx+4:]
		}
	case "dns-tcp", "dns":
		profile = "dns-tcp"
		tx := randBytes(2)
		var body bytes.Buffer
		body.Write([]byte{tx[0], tx[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		_ = binary.Write(&body, binary.BigEndian, uint32(len(raw)))
		body.Write(raw)
		var out bytes.Buffer
		_ = binary.Write(&out, binary.BigEndian, uint16(body.Len()))
		out.Write(body.Bytes())
		wire = out.Bytes()
		if len(wire) >= 18 {
			plen := int(binary.BigEndian.Uint32(wire[14:18]))
			if 18+plen <= len(wire) {
				back = wire[18 : 18+plen]
			}
		}
	case "entropy-pad", "entropy":
		profile = "entropy-pad"
		var out bytes.Buffer
		_ = binary.Write(&out, binary.BigEndian, uint16(len(raw)))
		_ = binary.Write(&out, binary.BigEndian, uint16(padLen))
		out.Write(raw)
		if padLen > 0 {
			out.Write(randBytes(padLen))
		}
		wire = out.Bytes()
		if len(wire) >= 4 {
			plen := int(binary.BigEndian.Uint16(wire[0:2]))
			if 4+plen <= len(wire) {
				back = wire[4 : 4+plen]
			}
		}
	case "sni-decoy-hello", "decoy":
		profile = "sni-decoy-hello"
		hello := BuildTLSClientHello(sni)
		app := wrapTLSApp(raw, padLen)
		wire = append(hello, app...)
		if len(wire) >= 5 {
			hl := int(binary.BigEndian.Uint16(wire[3:5]))
			back = unwrapTLSApp(wire[5+hl:])
		}
	default:
		profile = "tls-appdata"
		wire = wrapTLSApp(raw, padLen)
		back = unwrapTLSApp(wire)
	}
	hexLen := len(wire)
	if hexLen > 64 {
		hexLen = 64
	}
	hexParts := make([]string, hexLen)
	for i := 0; i < hexLen; i++ {
		hexParts[i] = fmt.Sprintf("%02x", wire[i])
	}
	ascLen := len(wire)
	if ascLen > 96 {
		ascLen = 96
	}
	var asc strings.Builder
	for i := 0; i < ascLen; i++ {
		b := wire[i]
		if b >= 0x20 && b <= 0x7e && b != '"' && b != '\\' {
			asc.WriteByte(b)
		} else {
			asc.WriteByte('.')
		}
	}
	return SpoofPreview{
		Profile:       profile,
		RawBytes:      len(raw),
		WireBytes:     len(wire),
		OverheadBytes: len(wire) - len(raw),
		Verified:      bytes.Equal(raw, back),
		HexPreview:    strings.Join(hexParts, " "),
		ASCIIPreview:  asc.String(),
	}
}

func wrapTLSApp(raw []byte, padLen int) []byte {
	var inner bytes.Buffer
	_ = binary.Write(&inner, binary.BigEndian, uint16(len(raw)))
	_ = binary.Write(&inner, binary.BigEndian, uint16(padLen))
	inner.Write(raw)
	if padLen > 0 {
		inner.Write(randBytes(padLen))
	}
	var out bytes.Buffer
	out.Write([]byte{0x17, 0x03, 0x03})
	_ = binary.Write(&out, binary.BigEndian, uint16(inner.Len()))
	out.Write(inner.Bytes())
	return out.Bytes()
}

func unwrapTLSApp(wire []byte) []byte {
	if len(wire) < 9 || wire[0] != 0x17 || wire[1] != 0x03 {
		return nil
	}
	plen := int(binary.BigEndian.Uint16(wire[5:7]))
	if 9+plen > len(wire) {
		return nil
	}
	return wire[9 : 9+plen]
}
