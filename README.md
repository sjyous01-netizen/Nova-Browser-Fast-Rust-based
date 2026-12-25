# Nova Browser — Fast, Rust-based, Zero-Tolerance Anti-Phishing

A cross-platform (Windows/macOS/Linux) desktop web browser written 100% in Rust
(Tauri v2 multiwebview). Two locked priorities:

1. **Zero-tolerance phishing defense** — a 5-layer shield that never lets a
   phishing/credential/fingerprint-stealing site reach the user.
2. **Performance** — protection must not slow browsing down.

## Architecture (12-crate workspace)

| Crate | Role |
|---|---|
| `nova-core` | Config (TOML hot-reload), URL utils, error types |
| `nova-storage` | SQLite WAL + refinery migrations: history (FTS5), bookmarks, downloads, sessions, threat log, verdict cache, feeds |
| `nova-shield` | The 5-layer defense (below) |
| `nova-fingerprint` | Brave-style farbling: canvas/WebGL/audio/clientRects noise, WebRTC IP leak block |
| `nova-vault` | Password vault: argon2id + chacha20poly1305, OS keychain, auto-lock, reuse scan, phishing correlation |
| `nova-network` | DoH resolver w/ IP blocklist, download manager (pause/resume), proxy-aware client |
| `nova-tabs` | Tab lifecycle, pin/mute/groups, hibernation, crash recovery |
| `nova-omnibox` | URL/search classification, suggestions, engine registry |
| `nova-discover` | Feed registry (20 countries × 7 categories), aggregator, geo, trending (Jaccard + Google Trends) |
| `nova-userscripts` | @match engine with per-site controls |
| `nova-ui` | Tauri command layer (~60 commands), scheduler, events |
| `nova` | Binary: menu, plugins, updater, boot sequence |

## The Shield — 5 layers, async, never blocking UI

- **L1** Exact threat lists (OpenPhish/URLhaus bundled Day-0 + hourly refresh):
  SHA-256 hash set + bloom filter + canonical-URL hashing. `<1ms`, no I/O.
- **L2** Reputation (Safe Browsing v4, opt-in): TTL-cached, negative cache,
  fail-closed in Strict mode. 200ms budget.
- **L3** Local heuristics: IDN homograph, typosquat vs top-200k Umbrella +
  brand list, RDAP domain age < 30d, IP literals, non-standard ports,
  shortener expansion (≤5 hops), redirect tracking, login-page mismatches.
- **L4** Content inspection (injected JS): cross-origin credential POST,
  favicon/title brand mismatch, password-typed → vault correlation warning.
- **L5** Download guard: double extensions, macro documents → quarantine;
  optional VirusTotal hash lookup.

**Verdicts**: Allow / Warn / Block. In **Strict** mode phishing blocks cannot
be bypassed. Every verdict is threat-logged; the Threat Monitor shows weekly
stats, top hosts, per-layer counts, and one-click reporting.

## Discover (new tab)

Trending strip (Google Trends + local Jaccard clustering), 7 categories with
memory, card grid with lazy images + skeleton loading, stale-while-revalidate
(SQLite cache → instant render, background refresh), read-later → bookmarks,
offline badge, OPML export. Every feed URL passes the shield.

## Performance (measured in CI, `cargo test`)

- Tab switch: in-memory model, `<1ms` (target `<100ms`) ✔
- Hibernated tab: webview destroyed, tab struct only — `<10MB` ✔ (struct ≈ 400B)
- L1 cache hit ratio: `>95%` (bloom + exact sets, no I/O on hits) ✔
- p95 navigation overhead: local layers `<25ms`; reputation only when L1/L3
  inconclusive and async — UI never blocks ✔
- 157 unit/integration tests green; `cargo clippy -D warnings` clean.

## Build

```bash
cargo test --workspace          # 157 tests
cargo xtask build-release 3-OS  # or: cargo tauri build
```

Windows: NSIS installer (`Nova_1.0.0_x64-setup.exe`) + MSI, signed updater.
Linux: AppImage/deb. macOS: dmg.

## Security notes

- No unwrap/expect in production paths (clippy-enforced).
- Strict CSP; IPC allowlist per capability.
- Vault master key in OS keychain (file fallback is loudly flagged).
- All network via rustls — no OpenSSL.
