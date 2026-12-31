package extrunner

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
)

func TestBuildGRECommandsValidationAndShellSafety(t *testing.T) {
	cmds, err := BuildGRECommands(GRESpec{
		Iface:     "vtgre0",
		Mode:      "direct",
		LocalIP:   "87.107.206.174",
		RemoteIP:  "31.77.159.58",
		InnerCIDR: "10.77.0.1/30",
		MTU:       1380,
	})
	if err != nil || len(cmds) != 4 {
		t.Fatalf("expected 4 GRE commands, got %d err=%v", len(cmds), err)
	}
	if _, err := BuildGRECommands(GRESpec{
		Iface: "bad;rm -rf", LocalIP: "1.1.1.1", RemoteIP: "2.2.2.2", InnerCIDR: "10.0.0.1/30",
	}); err == nil {
		t.Fatal("expected shell-injection interface name to be rejected")
	}
	if _, err := BuildGRECommands(GRESpec{
		Iface: "vt6", Mode: "4in6", LocalIP: "2a10:ed40:9:d::1:8583", RemoteIP: "2a14:7c0:1742:d722::1", InnerCIDR: "10.77.0.1/30",
	}); err != nil {
		t.Fatalf("4in6 valid spec failed: %v", err)
	}
}

func TestExtractBinaryAndVerifySHA256(t *testing.T) {
	payload := []byte("fake-eztunnel-elf-binary")
	var archiveBuf bytes.Buffer
	gz := gzip.NewWriter(&archiveBuf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{
		Name: "eztunnel-v0.18.0/eztunnel",
		Mode: 0o755,
		Size: int64(len(payload)),
	})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gz.Close()

	rawArchive := archiveBuf.Bytes()
	sum := sha256.Sum256(rawArchive)
	sumsTxt := fmt.Sprintf("%s  eztunnel-linux-x86_64.tar.gz\n", hex.EncodeToString(sum[:]))

	if err := verifyChecksumLine(rawArchive, "eztunnel-linux-x86_64.tar.gz", sumsTxt); err != nil {
		t.Fatalf("expected checksum match, got %v", err)
	}
	if err := verifyChecksumLine(rawArchive, "eztunnel-linux-x86_64.tar.gz", "00000000  eztunnel-linux-x86_64.tar.gz\n"); err == nil {
		t.Fatal("expected checksum mismatch error")
	}

	got, err := extractBinaryFromArchive(rawArchive, "tar.gz", "eztunnel")
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("extract tar.gz failed: err=%v got=%q", err, got)
	}
}
