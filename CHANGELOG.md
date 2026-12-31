# Changelog

All notable changes to **Void Tunnel** are documented in this file.

## [2.0.0] - 2026-12-31

### Added
- **XHTTP Split Builder:** Asymmetric upload-relay / direct-download config builder and web UI tab.
- **Iran NIN / Blackout Detector:** 4-layer blackout detector, domestic recursive DNS resolver scanner, hijack detector, and 1-click blackout survival profiles.
- **Web Panel Enhancements:** HMAC session login, tunnel editor, live logs with RX/TX sparklines, backup download/restore, and 1-click `pair-cmd`.
- **Integrated Network Tools:** Cloudflare IPv4/IPv6/Neighbor scanner, SNI Finder, REALITY `A–F` grader, Data Spoofing, tunnel restart, and live stats wired into the Go web panel.
- **Pure-Rust Dataplane (`rust/`):** Cover codecs, scanner, REALITY scorer, and spoofing modules.
- **Automated GitHub Releases:** Release workflow publishing pre-built Go (`linux-amd64`, `linux-arm64`, `windows-amd64`) and Rust (`linux-amd64`) binaries on `v*` tags.

### Fixed
- Handled Cloudflare RFC 4470 DNSSEC White-Lies NODATA SOA and `PEER_DOWN_GLOBAL_ALIVE` condition in the blackout detector.
