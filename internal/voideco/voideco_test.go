package voideco

import "testing"

func TestProbeEcosystemCatalog(t *testing.T) {
	list := ProbeEcosystem(7788)
	if len(list) != 6 {
		t.Fatalf("expected 6 VoidStudio products, got %d", len(list))
	}
	want := map[string]bool{
		"void-panel":      true,
		"void-tunnel":     true,
		"void-pro-config": true,
		"void-sni-finder": true,
		"void-snispoofer": true,
		"voidtoolbox":     true,
	}
	for _, p := range list {
		if !want[p.ID] || !p.EmbeddedReady {
			t.Fatalf("unexpected product entry: %+v", p)
		}
	}
}
