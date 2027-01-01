// Package extrunner implements safe 1-click downloading, SHA-256 verification,
// archive extraction, live process lifecycle management for external tunnel binaries
// (EZTunnel v0.18.0, Backhaul, Rathole, Xray), and shell-free Linux kernel GRE interface execution.
package extrunner

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

var validIdentRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{2,24}$`)

// EngineSpec describes an external tunnel binary that Void Tunnel can install and supervise.
type EngineSpec struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	License     string `json:"license"`
	BinaryName  string `json:"binary_name"`
	SummaryFA   string `json:"summary_fa"`
	Installed   bool   `json:"installed"`
	BinaryPath  string `json:"binary_path,omitempty"`
}

// JobSpec launches and supervises a live external engine process.
type JobSpec struct {
	ID         string   `json:"id"`
	EngineID   string   `json:"engine_id"`
	Args       []string `json:"args"`
	ConfigBody string   `json:"config_body"`
	ConfigExt  string   `json:"config_ext"` // e.g. ".toml", ".json"
}

// JobStatus reports live state of a supervised external engine job.
type JobStatus struct {
	ID        string   `json:"id"`
	EngineID  string   `json:"engine_id"`
	Running   bool     `json:"running"`
	PID       int      `json:"pid"`
	StartedAt string   `json:"started_at,omitempty"`
	ExitError string   `json:"exit_error,omitempty"`
	Logs      []string `json:"logs,omitempty"`
}

// GRESpec defines validated parameters for a Linux kernel GRE / 6to4 / 4in6 interface.
type GRESpec struct {
	Iface     string `json:"iface"`      // e.g. "vtgre0"
	Mode      string `json:"mode"`       // "direct", "6to4", "4in6"
	LocalIP   string `json:"local_ip"`   // public IPv4 or IPv6
	RemoteIP  string `json:"remote_ip"`  // peer public IPv4 or IPv6
	InnerCIDR string `json:"inner_cidr"` // e.g. "10.77.0.1/30"
	MTU       int    `json:"mtu"`        // default 1380
	DryRun    bool   `json:"dry_run"`
}

type runningJob struct {
	spec      JobSpec
	cancel    context.CancelFunc
	pid       int
	running   bool
	startedAt time.Time
	exitErr   string
	mu        sync.Mutex
	logs      []string
}

func (j *runningJob) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, line := range strings.Split(strings.TrimRight(string(p), "\r\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		j.logs = append(j.logs, time.Now().UTC().Format("15:04:05")+" "+line)
		if len(j.logs) > 80 {
			j.logs = j.logs[len(j.logs)-80:]
		}
	}
	return len(p), nil
}

// Manager supervises external binary installations, jobs, and GRE interfaces.
type Manager struct {
	baseDir string
	mu      sync.Mutex
	jobs    map[string]*runningJob
}

// NewManager creates an external engine manager rooted at baseDir (e.g. "data/engines").
func NewManager(baseDir string) *Manager {
	if baseDir == "" {
		baseDir = filepath.Join("data", "engines")
	}
	_ = os.MkdirAll(baseDir, 0o755)
	return &Manager{
		baseDir: baseDir,
		jobs:    make(map[string]*runningJob),
	}
}

func binaryFilename(base string) string {
	if runtime.GOOS == "windows" {
		return base + ".exe"
	}
	return base
}

func (m *Manager) engineBinaryPath(engineID string) string {
	return filepath.Join(m.baseDir, engineID, binaryFilename(engineID))
}

// Catalog returns all supported external binaries and their current installation state on this host.
func (m *Manager) Catalog() []EngineSpec {
	specs := []EngineSpec{
		{
			ID: "eztunnel", Name: "EZTunnel v0.18.0", Version: "v0.18.0", License: "AGPL-3.0 (External Process)",
			BinaryName: binaryFilename("eztunnel"),
			SummaryFA:  "موتور خارجی Rust با ۲۶ ترنسپورت (TCP-PLAIN، RAW-TLS، FEC-UDP، REALITY، XHTTP و UDP خودکار).",
		},
		{
			ID: "backhaul", Name: "Backhaul", Version: "v0.6.5", License: "MIT/Custom (External Process)",
			BinaryName: binaryFilename("backhaul"),
			SummaryFA:  "موتور معکوس/مستقیم با پشتیبانی TCPMux، WebSocket، WSS و انتقال UDP.",
		},
		{
			ID: "rathole", Name: "Rathole", Version: "v0.5.0", License: "Apache-2.0 (External Process)",
			BinaryName: binaryFilename("rathole"),
			SummaryFA:  "موتور سبک و پایدار Rust با پشتیبانی Noise Protocol و TLS.",
		},
		{
			ID: "xray", Name: "Xray-core", Version: "latest", License: "MPL-2.0 (External Process)",
			BinaryName: binaryFilename("xray"),
			SummaryFA:  "هسته رسمی Xray-core برای تانل‌های معکوس REALITY، XHTTP Split و gRPC.",
		},
		{
			ID: "void-snispoofer", Name: "Void SNI Spoofer", Version: "latest", License: "MIT (VoidStudio Pure Rust)",
			BinaryName: binaryFilename("void-snispoofer"),
			SummaryFA:  "پروکسی و فورواردر ضد-DPI سطح ClientHello از خانواده VoidStudio (روی پورت ۱۰۸۰۸ و پنل ۷۸۱۰).",
		},
		{
			ID: "pgclock", Name: "VoidToolBox (pgclock)", Version: "latest", License: "MIT (VoidStudio Pure Rust)",
			BinaryName: binaryFilename("pgclock"),
			SummaryFA:  "ابزار سخت‌سازی سرور، بهینه‌سازی BBR/MTU/DNS، مدیریت SSL و عملیات PasarGuard.",
		},
	}
	for i := range specs {
		p := m.engineBinaryPath(specs[i].ID)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			specs[i].Installed = true
			specs[i].BinaryPath = p
		}
	}
	return specs
}

func downloadURLFor(engineID, goos, goarch string) (archiveURL, sumsURL, archiveFmt, targetBin string, err error) {
	switch engineID {
	case "eztunnel":
		if goos != "linux" {
			return "", "", "", "", errors.New("EZTunnel official release binaries are Linux-only (x86_64 / aarch64)")
		}
		archTag := "x86_64"
		if goarch == "arm64" {
			archTag = "aarch64"
		}
		asset := fmt.Sprintf("eztunnel-linux-%s.tar.gz", archTag)
		base := "https://github.com/B3hnamR/EZTunnel/releases/download/v0.18.0/"
		return base + asset, base + "SHA256SUMS", "tar.gz", "eztunnel", nil

	case "backhaul":
		if goos == "linux" {
			archTag := "amd64"
			if goarch == "arm64" {
				archTag = "arm64"
			}
			return fmt.Sprintf("https://github.com/Musixal/Backhaul/releases/download/v0.6.5/backhaul_linux_%s.tar.gz", archTag), "", "tar.gz", "backhaul", nil
		}
		if goos == "windows" {
			return "https://github.com/Musixal/Backhaul/releases/download/v0.6.5/backhaul_windows_amd64.zip", "", "zip", "backhaul.exe", nil
		}

	case "rathole":
		if goos == "linux" && goarch == "amd64" {
			return "https://github.com/rathole-org/rathole/releases/download/v0.5.0/rathole-x86_64-unknown-linux-musl.zip", "", "zip", "rathole", nil
		}
		if goos == "windows" && goarch == "amd64" {
			return "https://github.com/rathole-org/rathole/releases/download/v0.5.0/rathole-x86_64-pc-windows-msvc.zip", "", "zip", "rathole.exe", nil
		}

	case "xray":
		if goos == "linux" && goarch == "amd64" {
			return "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip", "", "zip", "xray", nil
		}
		if goos == "windows" && goarch == "amd64" {
			return "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-64.zip", "", "zip", "xray.exe", nil
		}

	case "void-snispoofer":
		if goos == "linux" && goarch == "amd64" {
			return "https://github.com/VoidStudioos/void-snispoofer/releases/latest/download/void-snispoofer", "", "raw", "void-snispoofer", nil
		}
		if goos == "windows" && goarch == "amd64" {
			return "https://github.com/VoidStudioos/void-snispoofer/releases/latest/download/void-snispoofer.exe", "", "raw", "void-snispoofer.exe", nil
		}

	case "pgclock":
		if goos == "linux" && goarch == "amd64" {
			base := "https://github.com/VoidStudioos/voidtoolbox/releases/latest/download/"
			return base + "pgclock", base + "SHA256SUMS", "raw", "pgclock", nil
		}
	}
	return "", "", "", "", fmt.Errorf("unsupported OS/arch %s/%s for engine %s", goos, goarch, engineID)
}

// Install downloads, optionally verifies SHA256SUMS, and extracts the requested external binary.
func (m *Manager) Install(ctx context.Context, engineID string) (EngineSpec, error) {
	if !validIdentRe.MatchString(engineID) {
		return EngineSpec{}, errors.New("invalid engine_id")
	}
	archURL, sumsURL, fmtKind, targetBin, err := downloadURLFor(engineID, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return EngineSpec{}, err
	}
	client := &http.Client{Timeout: 90 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, archURL, nil)
	if err != nil {
		return EngineSpec{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return EngineSpec{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return EngineSpec{}, fmt.Errorf("download %s returned HTTP %d", archURL, resp.StatusCode)
	}
	rawBytes, err := io.ReadAll(io.LimitReader(resp.Body, 80*1024*1024))
	if err != nil {
		return EngineSpec{}, err
	}

	if sumsURL != "" {
		sReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, sumsURL, nil)
		if sResp, sErr := client.Do(sReq); sErr == nil {
			sBody, _ := io.ReadAll(io.LimitReader(sResp.Body, 64*1024))
			_ = sResp.Body.Close()
			if sResp.StatusCode == http.StatusOK {
				assetName := archURL[strings.LastIndex(archURL, "/")+1:]
				if err := verifyChecksumLine(rawBytes, assetName, string(sBody)); err != nil {
					return EngineSpec{}, err
				}
			}
		}
	}

	destPath := m.engineBinaryPath(engineID)
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return EngineSpec{}, err
	}
	binData, err := extractBinaryFromArchive(rawBytes, fmtKind, targetBin)
	if err != nil {
		return EngineSpec{}, err
	}
	tmpPath := destPath + ".tmp"
	if err := os.WriteFile(tmpPath, binData, 0o755); err != nil {
		return EngineSpec{}, err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return EngineSpec{}, err
	}
	for _, sp := range m.Catalog() {
		if sp.ID == engineID {
			return sp, nil
		}
	}
	return EngineSpec{ID: engineID, Installed: true, BinaryPath: destPath}, nil
}

func verifyChecksumLine(data []byte, assetName, sumsText string) error {
	sum := sha256.Sum256(data)
	gotHex := hex.EncodeToString(sum[:])
	for _, line := range strings.Split(sumsText, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == assetName {
			if !strings.EqualFold(fields[0], gotHex) {
				return fmt.Errorf("SHA-256 mismatch for %s: got %s want %s", assetName, gotHex, fields[0])
			}
			return nil
		}
	}
	return nil
}

func extractBinaryFromArchive(archiveBytes []byte, kind, targetBase string) ([]byte, error) {
	if kind == "raw" {
		return archiveBytes, nil
	}
	wantLower := strings.ToLower(targetBase)
	switch kind {
	case "tar.gz":
		gz, err := gzip.NewReader(bytes.NewReader(archiveBytes))
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if hdr.Typeflag == tar.TypeReg && strings.ToLower(filepath.Base(hdr.Name)) == wantLower {
				return io.ReadAll(io.LimitReader(tr, 80*1024*1024))
			}
		}
	case "zip":
		zr, err := zip.NewReader(bytes.NewReader(archiveBytes), int64(len(archiveBytes)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if !f.FileInfo().IsDir() && strings.ToLower(filepath.Base(f.Name)) == wantLower {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(io.LimitReader(rc, 80*1024*1024))
			}
		}
	}
	return nil, fmt.Errorf("binary %s not found inside %s archive", targetBase, kind)
}

// StartJob writes the job config and spawns the external binary as a managed background process.
func (m *Manager) StartJob(spec JobSpec) (JobStatus, error) {
	if !validIdentRe.MatchString(spec.ID) || !validIdentRe.MatchString(spec.EngineID) {
		return JobStatus{}, errors.New("invalid job id or engine_id")
	}
	binPath := m.engineBinaryPath(spec.EngineID)
	if _, err := os.Stat(binPath); err != nil {
		return JobStatus{}, fmt.Errorf("engine %s is not installed yet (%s)", spec.EngineID, binPath)
	}
	m.StopJob(spec.ID)

	jobsDir := filepath.Join(m.baseDir, "jobs")
	_ = os.MkdirAll(jobsDir, 0o700)
	ext := spec.ConfigExt
	if ext == "" {
		ext = ".conf"
	}
	cfgPath := filepath.Join(jobsDir, spec.ID+ext)
	if spec.ConfigBody != "" {
		if err := os.WriteFile(cfgPath, []byte(spec.ConfigBody), 0o600); err != nil {
			return JobStatus{}, err
		}
	}

	args := spec.Args
	if len(args) == 0 {
		switch spec.EngineID {
		case "backhaul":
			args = []string{"-c", cfgPath}
		case "rathole":
			args = []string{cfgPath}
		case "xray":
			args = []string{"run", "-c", cfgPath}
		case "eztunnel":
			args = []string{"run", "--config", cfgPath}
		case "void-snispoofer":
			args = []string{"serve", "--proxy", "127.0.0.1:10808", "--web", "127.0.0.1:7810", "--profile", "sni-fragment"}
		case "pgclock":
			args = []string{"status"}
		}
	} else {
		replaced := make([]string, len(args))
		for i, a := range args {
			replaced[i] = strings.ReplaceAll(a, "{config}", cfgPath)
		}
		args = replaced
	}

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, binPath, args...)
	job := &runningJob{
		spec:      spec,
		cancel:    cancel,
		running:   true,
		startedAt: time.Now().UTC(),
	}
	cmd.Stdout = job
	cmd.Stderr = job
	if err := cmd.Start(); err != nil {
		cancel()
		return JobStatus{}, err
	}
	job.pid = cmd.Process.Pid

	m.mu.Lock()
	m.jobs[spec.ID] = job
	m.mu.Unlock()

	go func() {
		err := cmd.Wait()
		job.mu.Lock()
		job.running = false
		if err != nil {
			job.exitErr = err.Error()
		}
		job.mu.Unlock()
	}()

	return m.JobStatus(spec.ID), nil
}

// StopJob terminates a managed external engine job.
func (m *Manager) StopJob(id string) bool {
	m.mu.Lock()
	job, ok := m.jobs[id]
	if ok {
		delete(m.jobs, id)
	}
	m.mu.Unlock()
	if ok {
		job.cancel()
	}
	return ok
}

// JobStatus returns current state and log tail for id.
func (m *Manager) JobStatus(id string) JobStatus {
	m.mu.Lock()
	job, ok := m.jobs[id]
	m.mu.Unlock()
	if !ok {
		return JobStatus{ID: id, Running: false}
	}
	job.mu.Lock()
	defer job.mu.Unlock()
	logsCopy := make([]string, len(job.logs))
	copy(logsCopy, job.logs)
	return JobStatus{
		ID:        job.spec.ID,
		EngineID:  job.spec.EngineID,
		Running:   job.running,
		PID:       job.pid,
		StartedAt: job.startedAt.Format(time.RFC3339),
		ExitError: job.exitErr,
		Logs:      logsCopy,
	}
}

// ListJobs returns statuses for all tracked jobs.
func (m *Manager) ListJobs() []JobStatus {
	m.mu.Lock()
	ids := make([]string, 0, len(m.jobs))
	for id := range m.jobs {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	out := make([]JobStatus, 0, len(ids))
	for _, id := range ids {
		out = append(out, m.JobStatus(id))
	}
	return out
}

// BuildGRECommands validates GRESpec and returns exact shell-free iproute2 argv arrays.
func BuildGRECommands(spec GRESpec) ([][]string, error) {
	iface := strings.TrimSpace(spec.Iface)
	if iface == "" {
		iface = "vtgre0"
	}
	if !regexp.MustCompile(`^[a-zA-Z0-9_-]{2,15}$`).MatchString(iface) {
		return nil, errors.New("invalid interface name")
	}
	lip := net.ParseIP(strings.TrimSpace(spec.LocalIP))
	rip := net.ParseIP(strings.TrimSpace(spec.RemoteIP))
	if lip == nil || rip == nil {
		return nil, errors.New("valid local_ip and remote_ip are required")
	}
	if _, _, err := net.ParseCIDR(strings.TrimSpace(spec.InnerCIDR)); err != nil {
		return nil, fmt.Errorf("invalid inner_cidr: %w", err)
	}
	mtu := spec.MTU
	if mtu < 1280 || mtu > 1500 {
		mtu = 1380
	}
	mtuStr := fmt.Sprintf("%d", mtu)

	var cmds [][]string
	switch strings.ToLower(strings.TrimSpace(spec.Mode)) {
	case "4in6":
		if lip.To4() != nil || rip.To4() != nil {
			return nil, errors.New("4in6 mode requires IPv6 local_ip and remote_ip")
		}
		cmds = [][]string{
			{"ip", "-6", "tunnel", "del", iface},
			{"ip", "-6", "tunnel", "add", iface, "mode", "ip6gre", "remote", rip.String(), "local", lip.String(), "ttl", "255"},
			{"ip", "addr", "add", strings.TrimSpace(spec.InnerCIDR), "dev", iface},
			{"ip", "link", "set", iface, "mtu", mtuStr, "up"},
		}
	case "6to4":
		if lip.To4() == nil || rip.To4() == nil {
			return nil, errors.New("6to4 mode requires IPv4 local_ip and remote_ip")
		}
		cmds = [][]string{
			{"ip", "tunnel", "del", iface},
			{"ip", "tunnel", "add", iface, "mode", "sit", "remote", rip.String(), "local", lip.String(), "ttl", "255"},
			{"ip", "addr", "add", strings.TrimSpace(spec.InnerCIDR), "dev", iface},
			{"ip", "link", "set", iface, "mtu", mtuStr, "up"},
		}
	default: // direct IPv4 GRE (protocol 47)
		if lip.To4() == nil || rip.To4() == nil {
			return nil, errors.New("direct GRE mode requires IPv4 local_ip and remote_ip")
		}
		cmds = [][]string{
			{"ip", "tunnel", "del", iface},
			{"ip", "tunnel", "add", iface, "mode", "gre", "remote", rip.String(), "local", lip.String(), "ttl", "255"},
			{"ip", "addr", "add", strings.TrimSpace(spec.InnerCIDR), "dev", iface},
			{"ip", "link", "set", iface, "mtu", mtuStr, "up"},
		}
	}
	return cmds, nil
}

// ApplyGRE validates and executes (or dry-runs on non-Linux) kernel GRE interface creation without shell invocation.
func ApplyGRE(spec GRESpec) (executed bool, preview []string, err error) {
	cmds, err := BuildGRECommands(spec)
	if err != nil {
		return false, nil, err
	}
	for _, argv := range cmds {
		preview = append(preview, strings.Join(argv, " "))
	}
	if spec.DryRun || runtime.GOOS != "linux" {
		return false, preview, nil
	}
	for i, argv := range cmds {
		out, runErr := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		// Step 0 ("ip tunnel del") is best-effort cleanup of stale interface
		if i > 0 && runErr != nil {
			return false, preview, fmt.Errorf("%s failed: %v (%s)", strings.Join(argv, " "), runErr, strings.TrimSpace(string(out)))
		}
	}
	return true, preview, nil
}

// RemoveGRE tears down a managed kernel GRE interface safely.
func RemoveGRE(iface string, ipv6Carrier bool) error {
	if !regexp.MustCompile(`^[a-zA-Z0-9_-]{2,15}$`).MatchString(iface) {
		return errors.New("invalid interface name")
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	if ipv6Carrier {
		return exec.Command("ip", "-6", "tunnel", "del", iface).Run()
	}
	return exec.Command("ip", "tunnel", "del", iface).Run()
}
