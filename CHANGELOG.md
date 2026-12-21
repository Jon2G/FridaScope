# Changelog

All notable changes to FridaScope are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
