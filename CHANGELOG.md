# Changelog

All notable changes to FridaScope are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-22

### Added
- **SSL & Inspection Proxy tab (`:app`, `:engine`):** Local RSA-2048 X.509 v3 CA generator/store (`LocalCaGenerator`, `LocalCaStore`), User (`KeyChain`) and rooted System / APEX Conscrypt CA install with KernelSU `service.sh` persistence, SHA-256-verified `/data/local/tmp/cert-der.crt` staging, loopback `LocalHttpProxy` (`127.0.0.1`), and `NetworkTraceCorrelator` linking proxied HTTP status codes with Frida call stacks.
- **Safe device SSL & proxy restoration:** Atomic `SslRestoreStateStore`, live `STOCK / CLEAN` vs `MODIFIED` state badge, one-tap **Restore Device SSL & Proxy** (`umount -l` across PID 1, `zygote`/`zygote64`/`webview_zygote`, and children + KernelSU module cleanup + original `global http_proxy` restore).
- **Frida CodeShare integration (`:app`, `:engine`, `:pc-cli`, `mcp-server`):** Dedicated **CodeShare** tab with curated recommended scripts, live search, local library management, enable/disable toggles, Frida 16→17 compatibility shims, and failing-script attribution.
- **Full ADB & MCP parity (26 tools):** Added `frida_server_*`, `codeshare_*`, `delete_session`, `pull_standalone_session`, `ssl_status`, `ssl_install_system`, `ssl_stage_der`, `proxy_start`, `proxy_stop`, `clear_global_proxy`, and `restore_device_ssl` across `pc-cli` and `fridascope-mcp`, plus automatic `pushSessionToApp()` sync and `ACTION_REFRESH_STATE` live UI updates on Android.
- **High-detail `test-fixture` v0.4.0 & screenshot docs:** Added the 14-scenario offline `NetworkSampleSuite`, edge-to-edge dark UI polish, `docs/test-fixture.md`, and 24 verified screenshots covering the fixture app, every app tab, every event category, and every Event Detail page.

### Fixed
- **Early HTTP/TLS error capture:** Wrapped `HttpURLConnection.connect()`, `getOutputStream()`, `getResponseCode()`, and `getInputStream()` to emit `error` + call stack on thrown exceptions (`UnknownHostException`, `ConnectException`, `SocketTimeoutException`, TLS failures), and emitted failed `CONNECT` / TLS handshake events from `LocalHttpProxy`.
- **Native startup ANR fix:** Exempted Frida-internal memory ranges and callers in native hooks to prevent target app startup ANRs.
- **UI refresh-on-resume & root script fixes:** Re-triggered state refresh on `MainActivity.onStart()` so background MCP updates immediately reflect when returning to FridaScope; fixed `nsenter` variable scoping, KernelSU `service.sh` persistence, and Windows CRLF line endings in `AdbClient.runRootScript()`.
- **UI improvements:** Bottom-bar 5-tab shell layout (`Apps`, `Trace`, `SSL`, `CodeShare`, `Settings`) and dedicated **Detections** tab inside Trace.

## [0.3.0] - 2026-12-21

### Added
- **HTTP request payload & response body capture:** Captures request/response headers, content-types, round-trip duration, and bodies across OkHttp3 (sync & async via `getResponseWithInterceptorChain` / `peekBody`) and `HttpURLConnection` (bounded tee streams), with 4 KB inline previews and local SQLite persistence (`fridascope_payloads.db`, up to 512 KB per body) for on-demand inspection and full-body JSON export.
- **Category-aware Event Detail screen (`:app`):** Full-screen `EventDetailScreen` with dedicated tabs per category (`network`: Overview / Request / Response / Raw; `file`: Overview / Flags & Path / Raw; `crypto`: Overview / Parameters / Raw; `ipc`: Overview / Extras & Parcel / Raw; `location`: Overview / Parameters / Raw; `lifecycle`: Overview / Raw), Pretty/Raw JSON toggle, Copy actions, and **Show Full Body** loading from SQLite.
- **Network body capture & custom port settings (`:app`, `:pc-cli`, `mcp-server`):** Added **Settings → Capture network bodies** (ON by default, mirrored via `--capture-network-bodies`/`--no-capture-network-bodies`, `--full-bodies`, and MCP `capture_network_bodies`) and **Settings → frida-server loopback port** (`127.0.0.1:<port>`, configurable `1..65535`).
- **Tap-to-copy package ID:** Tapping the target app ID in the Live Report header copies it to the clipboard.

### Changed
- **Unmasked output:** Removed the secret masker (`SecretRedactor`) in favor of `TextBounds` key-aware length limits so headers, tokens, payloads, and bounded Java crypto `key_hex`/`iv_hex` are displayed verbatim during local debugging.

### Fixed
- **Early `/proc` masking & file log hygiene:** Armed `/proc` masking immediately at native startup (while exempting Frida's JS thread) to eliminate the startup race before `Java.perform()`, and excluded internal `/system/bin/__fs_absent__` redirects from `file` event logs.

## [0.2.0] - 2026-12-21

### Added
- **Root-detection avoidance (`avoid_root_detection`):** Optional 5-layer userspace anti-detection suite in the shared hook engine covering filesystem probes, `Build`/`SystemProperties`, `PackageManager` queries, `/proc` & Frida artifact/port masking, and shell-probe interception (`ProcessBuilder`, `popen`, `system`), while keeping factual `detections[]` reporting and mandatory secret redaction intact.
- **Settings screen (`:app`):** Persisted **Avoid root detection** toggle (enabled by default on Android, applied on the next trace session) with an explicit disclaimer about Play Integrity / hardware attestation and kernel-level checks, plus an `Avoid root: ON` badge in the Live Report.
- **About screen (`:app`):** Displays app name, version (`versionName` + `versionCode`), description, and a tappable link to the GitHub repository (`https://github.com/Jon2G/FridaScope`).
- **CLI & MCP opt-in flags:** Added `--avoid-root-detection` / `--no-avoid-root-detection` to `fridascope-cli trace`, `avoid_root_detection` to `POST /traces/start` and the MCP `start_trace` tool, and `"avoid_root_detection"` to the canonical JSON and Markdown reports.
- **User-facing documentation & screenshots:** Rewrote `README.md` with Android app screenshots (`docs/screenshots/`) and quick-start instructions.

## [0.1.0] - 2026-12-21

### Added
- **Shared Frida 17 tracing engine (`:engine`):** `frida-core` (`17.32.1`) JNI bridge for `android-arm64` (16 KB page-aligned) and desktop (`windows-x86_64` / `linux-x86_64`), bundled `frida-java-bridge` hooks across 6 selectable profiles (`network`, `file`, `crypto`, `ipc`, `location`, `lifecycle`), factual root/Frida `detections[]` observer, bounded burst aggregation, atomic session persistence, and mandatory non-disableable `SecretRedactor`.
- **Standalone rooted Android app (`:app`):** Jetpack Compose App Selector (cached icons, search, `User`/`System`/`All` tabs, persisted recents, live running PIDs), Live API Report (`Start`/`Stop`, `Pause`/`Resume`, filters, `Clear`, SAF JSON export, Detection Banner, Saved Sessions), `TraceForegroundService`, KernelSU/Magisk loopback `frida-server` manager, and `"La mirilla"` adaptive + monochrome icon.
- **PC CLI (`:pc-cli`):** USB/ADB command-line interface (`devices`, `apps`, `profiles`, `trace`, `sessions`, `serve`, `parity`) and loopback-only local control HTTP server.
- **MCP Server (`mcp-server/`):** FastMCP Python server exposing 8 tools (`list_devices`, `list_apps`, `list_api_profiles`, `start_trace`, `stop_trace`, `get_live_events`, `get_report`, `list_sessions`) over `stdio` and loopback `HTTP/SSE` for PC and Termux.
