# Changelog

All notable changes to **Void SNI Finder** are documented in this file.

## [1.0.0] - 2026-12-31

### Added
- Parallel Cloudflare clean IP scanner for IPv4, IPv6, `/24` neighbors, and custom CIDR/file inputs.
- Rootless Anti-DPI TLS ClientHello fragmentation (`--fragment`) and gentle rate-limiting mode (`--gentle`).
- SNI Finder and REALITY `A–F` (`USE / MAYBE / AVOID`) grader with `realitySettings` output.
- Data Spoofing / Protocol Mimicry tester (`http-post`, `dns-tcp`, `tls-appdata`, `entropy-pad`, `sni-decoy-hello`).
- Embedded local web UI (`serve --listen 127.0.0.1:7800`) and JSON/file export (`--json`, `--out`).
- Automated GitHub Release workflow publishing Linux and Windows binaries on `v*` tags.
