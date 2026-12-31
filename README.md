# Void Tunnel

[نسخه فارسی (Persian README)](README.fa.md)

**Void Tunnel** is an open-source (MIT) tunnel control plane (Go) and multi-cover dataplane (pure Rust) designed to simplify setting up, monitoring, and keeping **Iran ⇄ Foreign** reverse and direct tunnels alive under heavy network restrictions.

## What Problem Does It Solve?

Managing multiple tunnel engines (`Backhaul`, `Rathole`, `NodePass`, `WatTunnel`, `Paqet`), pairing Iran and foreign servers, detecting national network blackouts, and switching routes when a path degrades is repetitive and error-prone. Void Tunnel puts configuration, one-line pairing, health checks, failover, and network diagnostics into a single binary and web panel.

## Implemented Features

- **Unified Driver Management:** Generate and manage configs for `Backhaul`, `Rathole`, `NodePass`, `WatTunnel`, and `Paqet`.
- **One-Line Pairing (`bm1_`):** HMAC-SHA256 signed pairing bundles for hub/spoke setup.
- **Web Panel & Route Matrix Workbench:** Built-in web UI with HMAC session login, tunnel editing, live logs with RX/TX sparklines, backup/restore, and 1-click pairing commands.
- **Health Watchdog & Auto-Failover:** Background TCP latency probes with hysteresis to avoid route flapping.
- **Iran NIN / Blackout Detection:** 4-layer blackout detector, domestic recursive DNS resolver scanner, hijack detection, and 1-click blackout survival profiles.
- **XHTTP Split Builder:** Asymmetric upload-relay / direct-download config builder in the web UI.
- **Built-in Network Tools:** Cloudflare IPv4/IPv6/Neighbor scanner, SNI Finder, REALITY `A–F` grader, and Data Spoofing profiles.
- **Multi-Region Outbounds:** Ready-to-use templates for `PsiRoute`, `regionhop`, `vps-psiphon`, and `Direct`.
- **Pure-Rust Dataplane (`rust/`):** Zero external runtime dependencies for cover codecs and scanning modules.

## Installation

### Option 1: Pre-built Binaries (Recommended)

Download the latest release binary for your OS/architecture from the [Releases](https://github.com/VoidStudioos/void-tunnel/releases) page:

```bash
chmod +x void-tunnel-linux-amd64
./void-tunnel-linux-amd64 version
```

### Option 2: Build from Source

Requires **Go 1.24+** (and **Rust stable** if building the `rust/` dataplane):

```bash
git clone https://github.com/VoidStudioos/void-tunnel.git
cd void-tunnel

# Build Go control plane
go build -o void-tunnel ./cmd/bridgemesh

# (Optional) Build Rust dataplane
cd rust && cargo build --release
```

## Usage

### Start the Web Panel & Watchdog

```bash
./void-tunnel serve -listen :7788 -config data/config.json
```

Optional flags for `serve`:
- `-secret <string>` — HMAC secret for signing/verifying pairing bundles
- `-auth-token <string>` — Bearer token for protecting `/api/*` endpoints
- `-probe-interval 30s` — Background watchdog probe interval

### CLI Commands

```bash
# List supported tunnel drivers
./void-tunnel drivers

# Generate a signed pairing bundle for a hub
./void-tunnel pair -hub 1.2.3.4 -driver backhaul -transport tcpmux -port 3080

# Apply a pairing bundle on a spoke server
./void-tunnel apply-bundle -bundle bm1_...

# Print version
./void-tunnel version
```

## Contributing

Contributions, bug reports, and pull requests are welcome:

1. Fork the repository and create a feature branch (`git checkout -b feat/your-change`).
2. Run tests before submitting:
   ```bash
   go vet ./...
   go test -count=1 ./...
   cd rust && cargo test
   ```
3. Open a Pull Request describing what you changed and why.

## Changelog & License

- See [CHANGELOG.md](CHANGELOG.md) for release history.
- Released under the [MIT License](LICENSE).
