package cfscan

import (
	"bytes"
	"testing"
)

func TestSampleIPsAndNeighbors(t *testing.T) {
	v6 := SampleCFIPv6(0)
	if v6 == nil || v6.To4() != nil {
		t.Fatalf("expected valid IPv6, got %v", v6)
	}
	v4 := SampleCFIPv4(0)
	if v4 == nil || v4.To4() == nil {
		t.Fatalf("expected valid IPv4, got %v", v4)
	}
	ns, err := SampleNeighborsV4("104.17.107.69", 10)
	if err != nil || len(ns) != 10 {
		t.Fatalf("expected 10 neighbors, got %d err=%v", len(ns), err)
	}
}

func TestBuildTLSClientHello(t *testing.T) {
	ch := BuildTLSClientHello("speed.cloudflare.com")
	if ch[0] != 0x16 || ch[5] != 0x01 {
		t.Fatalf("invalid TLS ClientHello header")
	}
	if !bytes.Contains(ch, []byte("speed.cloudflare.com")) {
		t.Fatalf("ClientHello missing SNI")
	}
}

func TestEvaluateMetrics(t *testing.T) {
	a := EvaluateMetrics("workers.dev", []float64{100, 102}, 2, "server-hello+frag")
	if !a.Eligible || a.Grade != "A" || a.Bucket != "USE" {
		t.Fatalf("expected grade A USE, got %+v", a)
	}
	f := EvaluateMetrics("dead.example", nil, 2, "read-err:timeout")
	if f.Eligible || f.Grade != "F" || f.Bucket != "AVOID" {
		t.Fatalf("expected grade F AVOID, got %+v", f)
	}
}

func TestPreviewSpoofAllProfiles(t *testing.T) {
	for _, p := range SpoofProfiles {
		res := PreviewSpoof(p.ID, "void-tunnel-test", "www.cloudflare.com", 16)
		if !res.Verified || res.OverheadBytes <= 0 {
			t.Fatalf("spoof profile %s failed: %+v", p.ID, res)
		}
	}
}
