// Package voideco implements the VoidStudio Ecosystem Bus & Unified Service Registry
// connecting VoidPanel, Void Tunnel, Void Pro-Config, Void SNI Finder, Void SNI Spoofer,
// VoidToolBox (pgclock), EZTunnel v0.18.0, and PasarGuard into a single coordinated suite.
package voideco

import (
	"net"
	"os/exec"
	"runtime"
	"sync"
	"time"
)

// ProductStatus describes one VoidStudio product in the unified ecosystem.
type ProductStatus struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	RepoURL       string `json:"repo_url"`
	RoleFA        string `json:"role_fa"`
	DefaultPort   int    `json:"default_port,omitempty"`
	EmbeddedReady bool   `json:"embedded_ready"` // Compiled natively inside VoidPanel / Void Tunnel
	StandaloneUp  bool   `json:"standalone_up"`  // Standalone daemon/binary detected live on this host
	Endpoint      string `json:"endpoint,omitempty"`
}

// ProbeEcosystem checks every VoidStudio product in parallel (embedded + standalone ports/binaries).
func ProbeEcosystem(listenPort int) []ProductStatus {
	if listenPort <= 0 {
		listenPort = 7788
	}
	products := []ProductStatus{
		{
			ID:            "void-panel",
			Name:          "VoidPanel Unified Hub",
			RepoURL:       "https://github.com/VoidStudioos/void-panel",
			RoleFA:        "مرکز فرماندهی یکپارچه کل اکوسیستم Void (مدیریت تانل، اسکنر، کانفیگ‌ساز، فروش و پاسارگارد)",
			DefaultPort:   7700,
			EmbeddedReady: true,
			Endpoint:      "/",
		},
		{
			ID:            "void-tunnel",
			Name:          "Void Tunnel v2.3",
			RepoURL:       "https://github.com/VoidStudioos/void-tunnel",
			RoleFA:        "هسته تانل ۶۵ حالته (UDP بومی، TCP/WSS Mux، TCP-PLAIN، EZTunnel v0.18، GRE و DNS آروان)",
			DefaultPort:   listenPort,
			EmbeddedReady: true,
			StandaloneUp:  true,
			Endpoint:      "http://127.0.0.1:7788",
		},
		{
			ID:            "void-pro-config",
			Name:          "Void Pro-Config & Config-Gen",
			RepoURL:       "https://github.com/VoidStudioos/void-pro-config",
			RoleFA:        "کانفیگ‌ساز ضدفیلتر و نت ملی (ArvanCDN، اسکن ۲۰ پورت آزاد، Spoof ایرانی، REALITY و PasarGuard)",
			DefaultPort:   8095,
			EmbeddedReady: true,
			Endpoint:      "http://127.0.0.1:8095",
		},
		{
			ID:            "void-sni-finder",
			Name:          "Void SNI Finder",
			RepoURL:       "https://github.com/VoidStudioos/void-sni-finder",
			RoleFA:        "اسکنر موازی آی‌پی تمیز کلودفلر (IPv4/IPv6/همسایه)، Anti-DPI Fragment و امتیازدهی REALITY A–F",
			DefaultPort:   7800,
			EmbeddedReady: true,
			Endpoint:      "http://127.0.0.1:7800",
		},
		{
			ID:            "void-snispoofer",
			Name:          "Void SNI Spoofer",
			RepoURL:       "https://github.com/VoidStudioos/void-snispoofer",
			RoleFA:        "پروکسی و فورواردر ضد-DPI سطح ClientHello (sni-fragment / sni-rewrite / decoy-hello)",
			DefaultPort:   7810,
			EmbeddedReady: true,
			Endpoint:      "http://127.0.0.1:7810",
		},
		{
			ID:            "voidtoolbox",
			Name:          "VoidToolBox (pgclock)",
			RepoURL:       "https://github.com/VoidStudioos/voidtoolbox",
			RoleFA:        "سخت‌سازی سرور، بهینه‌سازی BBR/Sysctl/MTU، گواهی SSL و هشدار تلگرام به زبان Pure Rust",
			EmbeddedReady: true,
		},
	}

	var wg sync.WaitGroup
	for i := range products {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			p := &products[idx]
			if p.ID == "voidtoolbox" {
				bin := "pgclock"
				if runtime.GOOS == "windows" {
					bin = "pgclock.exe"
				}
				if _, err := exec.LookPath(bin); err == nil {
					p.StandaloneUp = true
				}
				return
			}
			if p.DefaultPort > 0 && p.ID != "void-tunnel" {
				c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(p.DefaultPort)), 250*time.Millisecond)
				if err == nil {
					_ = c.Close()
					p.StandaloneUp = true
				}
			}
		}(i)
	}
	wg.Wait()
	return products
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
