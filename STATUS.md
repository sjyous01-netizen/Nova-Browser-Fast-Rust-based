# Nova — Build Status Snapshot (auto-generated)

## Done & tested (unit tests green)
- nova-core (10 tests), nova-storage (29), nova-shield (64), nova-omnibox (9),
  nova-tabs (11), nova-network (10), nova-fingerprint (7)
- Real threat intel bundled: OpenPhish (297 URLs), Spamhaus DROP,
  Cisco Umbrella top-200k domains
- Feed registry: 20 countries (IN US GB DE FR BR JP KR AE SA AU CA NG ZA ID
  PH PK BD MX RU) × 7 categories + GLOBAL fallback

## Code complete, final compile pass in progress
- nova-vault (argon2id+chacha20poly1305+keychain+autolock+reuse+export,
  phishing correlation guard) — 3 small compile fixes were being applied
- nova-userscripts (@match engine) — pattern function rewritten, compiling
- nova-discover (geo TTL, registry, aggregator w/ shield integration,
  Jaccard+Trends trending) — feed-rs 3.x API fixes in progress

## Not started yet (next session)
- nova-ui: Tauri command layer (AppState, ~40 commands, nova:// protocol
  handler, navigation interception wiring)
- Frontend (Tauri webview UI): chrome (tabstrip/omnibox/menus), Discover
  new-tab page (per the provided mockup), block page, settings,
  threat monitor, vault, onboarding
- nova binary crate: tauri.conf.json, icons, updater wiring
- Integration tests (xvfb), clippy clean pass, release build
- GitHub Actions workflows (CI + 3-OS release with NSIS/dmg/AppImage)
- Windows EXE artifact delivery
