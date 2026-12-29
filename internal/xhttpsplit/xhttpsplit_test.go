package xhttpsplit

import (
	"net/url"
	"strings"
	"testing"
)

func TestBuildAndParseVLESS(t *testing.T) {
	out, err := Build(Spec{
		UUID:        "b831381d-6324-4d53-ad4f-8cda48b30811",
		IranHost:    "87.107.206.174",
		IranPort:    11111,
		ForeignIP:   "188.119.101.95",
		ForeignPort: 11111,
		Path:        "/vt-split",
		Security:    "reality",
		SNI:         "www.microsoft.com",
		PublicKey:   "TEST_PUB_KEY_123",
		ShortID:     "a1b2c3d4",
	})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if !strings.HasPrefix(out.DirectDownloadLink, "vless://b831381d-6324-4d53-ad4f-8cda48b30811@87.107.206.174:11111?") {
		t.Fatalf("unexpected direct link: %s", out.DirectDownloadLink)
	}
	u, err := url.Parse(out.DirectDownloadLink)
	if err != nil {
		t.Fatalf("parse generated link: %v", err)
	}
	extra := u.Query().Get("extra")
	if !strings.Contains(extra, `"downloadSettings"`) || !strings.Contains(extra, `"188.119.101.95"`) {
		t.Fatalf("extra missing downloadSettings/foreign IP: %s", extra)
	}
	if strings.Contains(out.BackupIranLink, "extra=") {
		t.Fatalf("backup link must not contain extra downloadSettings")
	}

	parsed, err := ParseVLESS(out.BackupIranLink, "87.107.206.174:11111", "188.119.101.95:11111")
	if err != nil {
		t.Fatalf("ParseVLESS failed: %v", err)
	}
	if parsed.UUID != "b831381d-6324-4d53-ad4f-8cda48b30811" || parsed.PublicKey != "TEST_PUB_KEY_123" || parsed.Path != "/vt-split" {
		t.Fatalf("parsed mismatch: %+v", parsed)
	}
}
