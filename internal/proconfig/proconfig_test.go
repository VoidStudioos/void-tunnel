package proconfig

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestGenerateNationalAndRealityAndFreePorts(t *testing.T) {
	res := Generate(Request{
		Mode:       "national",
		PanelType:  "pasarguard",
		Address:    "87.107.206.174",
		Port:       11111,
		CDNHost:    "arvan.example.ir",
		PublicKey:  "TEST_REALITY_PBK_XYZ",
		CleanCount: 4,
		Fragment:   true,
	})
	if len(res.URIs) < 12 {
		t.Fatalf("expected >=12 URIs (CDN + 4 Arvan Clean + 6 Spoof + REALITY), got %d", len(res.URIs))
	}
	rawSub, err := base64.StdEncoding.DecodeString(res.SubscriptionB64)
	if err != nil || !strings.Contains(string(rawSub), "ArvanCDN") || !strings.Contains(string(rawSub), "REALITY") {
		t.Fatalf("subscription missing expected URIs: err=%v sub=%s", err, string(rawSub))
	}
	if !strings.Contains(res.XrayClientJSON, `"tlshello"`) || !strings.Contains(res.XrayClientJSON, `"geosite:category-ir"`) {
		t.Fatalf("XrayClientJSON missing fragment or IR routing: %s", res.XrayClientJSON)
	}
	if len(res.FreePorts) < 5 {
		t.Fatalf("expected collision-free ports, got %v", res.FreePorts)
	}
	if !strings.Contains(res.AddOnlyInstallCmd, "VoidStudioos/void-pro-config") {
		t.Fatalf("unexpected install command: %s", res.AddOnlyInstallCmd)
	}
}
