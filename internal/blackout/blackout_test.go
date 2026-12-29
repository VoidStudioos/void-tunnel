package blackout

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func TestBuildAndParseDNSResponse(t *testing.T) {
	q := BuildDNSQuery(0x4242, "cloudflare.com", 1)
	if len(q) < 20 {
		t.Fatalf("query too short: %d", len(q))
	}
	// Craft a minimal valid DNS response: QR=1, RD=1, RA=1, RCODE=0, QD=1, AN=1 -> 104.16.132.229
	resp := make([]byte, len(q)+16)
	copy(resp, q)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
	off := len(q)
	copy(resp[off:], []byte{0xc0, 0x0c}) // pointer to qname
	binary.BigEndian.PutUint16(resp[off+2:off+4], 1)
	binary.BigEndian.PutUint16(resp[off+4:off+6], 1)
	binary.BigEndian.PutUint32(resp[off+6:off+10], 60)
	binary.BigEndian.PutUint16(resp[off+10:off+12], 4)
	copy(resp[off+12:off+16], []byte{104, 16, 132, 229})

	parsed, ok := parseDNSResponse(resp)
	if !ok || parsed.txid != 0x4242 || parsed.rcode != 0 || parsed.firstA != "104.16.132.229" {
		t.Fatalf("unexpected parsed DNS response: ok=%v %+v", ok, parsed)
	}
}

func TestIsHijackedIP(t *testing.T) {
	if !IsHijackedIP("10.10.34.35") {
		t.Fatal("expected 10.10.34.35 to be detected as hijacked")
	}
	if !IsHijackedIP("0.0.0.0") || !IsHijackedIP("127.0.0.1") {
		t.Fatal("expected loopback/unspecified to be detected as hijacked")
	}
	if IsHijackedIP("104.16.132.229") {
		t.Fatal("expected 104.16.132.229 to be clean")
	}
}

func TestProbeResolverMockServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	defer pc.Close()

	// Note: ProbeResolver dials port 53, so here we unit-test RenderDNSTunnelGuide & Profiles directly.
	guide := RenderDNSTunnelGuide("31.77.159.58", "tun.example.com", []ResolverResult{
		{IP: "178.22.122.100", Name: "Shecan", Domestic: true, TunnelReady: true, RTTMs: 8},
	})
	if !strings.Contains(guide, "178.22.122.100:53") || !strings.Contains(guide, "31.77.159.58") {
		t.Fatalf("guide missing expected resolver/IP: %s", guide)
	}
	if len(Profiles) < 4 {
		t.Fatalf("expected >=4 survival profiles, got %d", len(Profiles))
	}
	_ = time.Second
}
