# FridaScope

On-device Android API tracer powered by **Frida 17** (`frida-core` via JNI + bundled `frida-java-bridge`): pick an app, watch the Java and native APIs it uses live, and export canonical redacted JSON or Markdown reports. Works **standalone on a rooted phone**, **PC-connected over USB/ADB**, or driven by AI agents through an **MCP server**.

---

## Architecture

```text
Target app process ──frida-server (127.0.0.1:27042)──▶ Shared :engine (Kotlin/JVM + frida-core JNI)
                                                          ├──▶ :app (Android Compose UI + TraceForegroundService)
                                                          ├──▶ :pc-cli (USB/ADB CLI + loopback LocalControlServer)
                                                          └──▶ mcp-server (Python FastMCP: stdio & loopback HTTP/SSE)
```

All modes share **one engine**, **one bundled Frida 17 hook suite** (`engine/hooks/`), **one mandatory non-bypassable secret redactor**, and **one canonical JSON report schema**:

- **`:engine`** — Shared Kotlin/JVM module with C/JNI `frida-core-devkit` (`17.32.1`) bindings (`android-arm64` 16 KB page-aligned + desktop `windows-x86_64` / `linux-x86_64`), self-contained `agent.bundle.js` (embeds `frida-java-bridge`), mandatory `SecretRedactor`, bounded `EventAggregator`, factual `DetectionObserver`, and atomic `SessionStore`.
- **`:app`** — Rooted Android Jetpack Compose app with App Selector (async cached icons, search, `User`/`System`/`All`, persisted `Recents`, live `frida-server` PIDs), Live API Report (`Start`/`Stop`, `Pause`/`Resume`, category/text filters, `Clear`, SAF JSON export, Detection Banner, Saved Sessions sheet), `TraceForegroundService` (`specialUse`), KernelSU/Magisk loopback `frida-server` manager, and `"La mirilla"` adaptive + monochrome vector icon.
- **`:pc-cli`** — Desktop Kotlin/JVM CLI (`devices`, `apps`, `profiles`, `trace`, `sessions`, `serve`, `parity`) over `adb forward` plus a loopback-only local control HTTP server (`127.0.0.1`).
- **`mcp-server/`** — Thin Python FastMCP server exposing 8 policy-safe tools over `stdio` or loopback `HTTP/SSE` (runs on PC over ADB or on-device in Termux on `127.0.0.1`).
- **`:test-fixture`** — Deterministic Android debug APK exercising all 6 hook categories, Phase 3 canary secrets, read-only `/system/bin/su` probes, and a 2,000-call burst test.

---

## Prerequisites & Verification Baseline

Verified on **Google Pixel 11 Pro XL (`kodiak`, `arm64-v8a`), Android 17 (API 37), KernelSU (`u:r:ksu:s0`), SELinux Enforcing**:

1. **Rooted Android device** (`arm64-v8a`) with matching **`frida-server` `17.32.1`** at `/data/local/tmp/frida-server`:
   ```bash
   adb push frida-server-17.32.1-android-arm64 /data/local/tmp/frida-server
   adb shell "su -c 'chmod 755 /data/local/tmp/frida-server'"
   adb shell "su -c 'nohup /data/local/tmp/frida-server -l 127.0.0.1:27042 -D </dev/null >/dev/null 2>&1 &'"
   adb shell "su -c 'ss -ltnp | grep 27042'" # Must bind strictly to 127.0.0.1:27042
   ```
2. **Build prerequisites**: JDK 17+, Android SDK (`compileSdk 35`, NDK `27.0.12077973`, CMake `3.22.1`), Node.js `22+` (for bundling `frida-java-bridge`), Python `3.11+` + `uv` (for `mcp-server/`), and Visual Studio / CMake (for Windows desktop `fridascope_jni.dll`).
3. **Fetch pinned `frida-core-devkit` (`17.32.1`)** (verified by SHA-256):
   ```powershell
   .\scripts\fetch-frida-devkit.ps1 -Target android-arm64
   .\scripts\build-desktop-jni.ps1   # Builds Windows x86_64 fridascope_jni.dll for :pc-cli
   ```
   *(On Linux/macOS: `./scripts/fetch-frida-devkit.sh android-arm64 17.32.1`)*

---

## Usage Guides

### 1. Standalone On-Device Mode (No PC Required)
```powershell
.\gradlew.bat :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```
1. Open **FridaScope** on the rooted phone.
2. Confirm `frida-server` shows `127.0.0.1:27042` ready (or tap **Start Loopback** inside the server card).
3. Filter/search for a target app (note live `Running · PID` badges), pick `Spawn` or `Attach` and desired hook profiles, and tap the app.
4. Tap **Start Trace** (`TraceForegroundService` keeps tracing across app switches and screen lock), inspect live redacted events and detections, pause/filter/clear as needed, and export canonical JSON via Android SAF or Saved Sessions.

### 2. PC-Connected Mode (USB / ADB)
```powershell
.\gradlew.bat :pc-cli:installDist
$cli = ".\pc-cli\build\install\fridascope-cli\bin\fridascope-cli.bat"

& $cli devices
& $cli apps --user
& $cli profiles
& $cli trace --package com.example.app --profiles network,file,crypto,ipc,location,lifecycle --duration 20 --out session.json
& $cli sessions --pull <session_id> --out standalone.json
& $cli parity --standalone standalone.json --pc session.json --relaxed
```

### 3. MCP Server (AI Agents on PC or Termux)
See [`mcp-server/README.md`](mcp-server/README.md) for full PC and Termux instructions.

```powershell
cd mcp-server
uv sync --dev
.\.venv\Scripts\fridascope-mcp.exe --transport stdio
```

Exposed MCP tools (8): `list_devices`, `list_apps`, `list_api_profiles`, `start_trace`, `stop_trace`, `get_live_events`, `get_report` (`json` or `markdown`), `list_sessions`.

---

## Hook Profiles & Canonical Report Schema

Selectable hook categories: `network`, `file`, `crypto`, `ipc`, `location`, `lifecycle` (plus always-on read-only root/Frida `detections` observers).

```json
{
  "session_id": "uuid",
  "package": "com.example.app",
  "started_at": "2026-12-21T08:14:13.059907Z",
  "stopped_at": "2026-12-21T08:14:21.706787Z",
  "mode": "standalone",
  "profiles": ["network", "file", "crypto", "ipc", "location", "lifecycle"],
  "events": [
    {
      "t": 0.123,
      "category": "network",
      "api": "HttpURLConnection.setRequestProperty",
      "args": {
        "url": "https://api.example.com/v1?api_key=[REDACTED:TOKEN]",
        "host": "api.example.com",
        "header": "Authorization",
        "value": "[REDACTED:AUTHORIZATION]"
      },
      "count": 5
    }
  ],
  "summary": {
    "by_category": { "network": 29, "file": 46 },
    "hosts": ["api.example.com"]
  },
  "detections": [
    { "t": 1.018, "kind": "root-probe", "signal": "File.exists", "detail": "/system/xbin/su" }
  ],
  "dropped_events": 0
}
```

---

## Security, Redaction & Responsible-Instrumentation Policy

- **Mandatory Engine-Level Redaction:** `SecretRedactor` executes inside `:engine` before any event, log, stack trace, UI state, persisted JSON file, export, or MCP response. Rules execute **redact-before-truncate + post-truncation re-scan** using deterministic markers (`[REDACTED:AUTHORIZATION]`, `[REDACTED:COOKIE]`, `[REDACTED:TOKEN]`, `[REDACTED:CRYPTO_KEY]`, `[REDACTED:SECRET]`). No CLI flag, environment variable, debug mode, or MCP parameter can disable redaction.
- **No Target Repackaging:** Target apps are instrumented strictly via `frida-server` spawn/attach on a rooted device — never APK repackaging or Frida Gadget injection.
- **Loopback-Only Transport:** `frida-server`, `LocalControlServer`, and optional MCP HTTP/SSE bind strictly to `127.0.0.1`.
- **Factual Detection Reporting (Zero Silent Bypasses):** Root checks, Frida artifact/maps probes, and TLS certificate-pinning behavior are reported verbatim in `detections[]` — never hidden or bypassed silently.

---

## Running Full Test Suites & Release Artifacts

```powershell
npm --prefix engine\hooks test
.\gradlew.bat :engine:test :app:testDebugUnitTest :app:assembleRelease :pc-cli:test :pc-cli:distZip
.\mcp-server\.venv\Scripts\pytest.exe mcp-server\tests -v
```

See [`docs/v0.1.0-validation-report.md`](docs/v0.1.0-validation-report.md) for the `v0.1.0` real-world validation trace and audit results.
