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
- **`:app`** — Rooted Android Jetpack Compose app with App Selector (async cached icons, search, `User`/`System`/`All`, persisted `Recents`, live `frida-server` PIDs), Live API Report (`Start`/`Stop`, `Pause`/`Resume`, category/text filters, `Clear`, SAF JSON export, Detection Banner, Saved Sessions sheet), Settings (persisted **Avoid root detection** toggle), **About** screen (app metadata + tappable GitHub project link), `TraceForegroundService` (`specialUse`), KernelSU/Magisk loopback `frida-server` manager, and `"La mirilla"` adaptive + monochrome vector icon.
- **`:pc-cli`** — Desktop Kotlin/JVM CLI (`devices`, `apps`, `profiles`, `trace`, `sessions`, `serve`, `parity`) over `adb forward` plus a loopback-only local control HTTP server (`127.0.0.1`).
- **`mcp-server/`** — Thin Python FastMCP server exposing 8 policy-safe tools over `stdio` or loopback `HTTP/SSE` (runs on PC over ADB or on-device in Termux on `127.0.0.1`).
- **`:test-fixture`** — Deterministic Android debug APK exercising all 6 hook categories, Phase 3 canary secrets, read-only `/system/bin/su` probes, a 2,000-call burst test, and a 5-layer Root-Guarded App Check validation flow.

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
& $cli trace --package com.example.app --avoid-root-detection --duration 20 --out session_avoid.json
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
  "dropped_events": 0,
  "avoid_root_detection": false
}
```

---

## Root-Detection Avoidance

Some target apps detect a rooted device or Frida instrumentation and refuse to run or alter behavior during tracing. FridaScope provides explicit, transparent userspace countermeasures implemented inside the shared `:engine` hook bundle (`engine/hooks/src/avoidance/`):

- **Android app (`:app`):** Controlled via **Settings → Avoid root detection** (persisted across restarts, **enabled by default**). Applies to new trace sessions; toggling mid-session takes effect on the next session. Active state is shown in the App Selector summary and as an `Avoid root: ON` badge in the Live Report when enabled.
- **PC CLI (`:pc-cli`) & MCP (`mcp-server/`):** Defaults to `false` for `v0.1.0` backward compatibility. Opt in explicitly with `--avoid-root-detection` (or `--no-avoid-root-detection`) in `fridascope-cli trace`, `"avoid_root_detection": true` on `POST /traces/start`, or `avoid_root_detection=True` on the MCP `start_trace` tool.
- **Zero delta when OFF:** When `avoid_root_detection` is `false`, no avoidance hooks are installed — runtime hook behavior matches `v0.1.0`.
- **Transparent & factual:** Every session records `"avoid_root_detection": true|false` in the canonical JSON report (and Markdown report metadata), and observed root/Frida probes are **still recorded verbatim in `detections[]`** even when avoidance is ON. TLS certificate pinning is never bypassed.

### Covered Userspace Vectors

1. **Filesystem hiding:** Hides known root binaries (`su`, `daemonsu`, `ksud`, `busybox`, `magisk*`, `apd`), Magisk/KernelSU/APatch/LSPosed/Frida artifact paths, and root-manager data directories across `java.io.File`, `java.nio.file.Files`, and `libc` (`access`, `faccessat`, `stat`, `lstat`, `fstatat`, `open`, `openat`, `fopen`).
2. **Build & system property spoofing:** Spoofs `Build.TAGS` (`release-keys`), `Build.TYPE` (`user`), `Build.FINGERPRINT` tokens, `android.os.SystemProperties`, and native `libc` `__system_property_get` / `__system_property_find` / `__system_property_read*` (`ro.build.tags`, `ro.debuggable=0`, `ro.secure=1`, `ro.boot.verifiedbootstate=green`, `ro.boot.flash.locked=1`, etc.).
3. **Package visibility filtering:** Filters Magisk, KernelSU, APatch, LSPosed/Xposed, SuperSU, and common root-checker/cloak packages from `PackageManager` queries (`getPackageInfo`, `getApplicationInfo`, `getInstalledPackages`, `getInstalledApplications`, `queryIntentActivities`, etc.) while exempting the traced app's own package.
4. **Process, mount & Frida artifact masking:** Filters `/proc/self/maps`, `/proc/self/mounts`/`mountinfo`, `/proc/self/status` (`TracerPid: 0` + thread names), `/proc/self/task/*/comm`, and `/proc/net/tcp*` via seekable filtered file descriptors; masks Frida default loopback ports (`27042`/`27043`) and root/Frida `AF_UNIX` sockets on `connect()`, Frida thread names in `pthread_getname_np()`, and artifact paths in `readlink()`/`readlinkat()`.
5. **Command execution:** Intercepts `su`, `which su`, `mount` / `mount | grep ...`, and spoofed `getprop` probes across `ProcessBuilder.start()` (covering `Runtime.exec`), `popen()`, and `system()`.

### Explicitly Out of Scope

- **Play Integrity / hardware key attestation** cannot be bypassed from userspace hooks; apps requiring strong device integrity may still refuse to run.
- **Kernel-level detection** (custom kernel fingerprints, SUSFS state, raw syscalls outside `libc`) is outside the scope of userspace hooks.

---

## About Screen & Standing App Convention

FridaScope includes an **About** screen reachable from **Settings → About FridaScope**, showing the app name, version (`versionName` + `versionCode`), a short description, and a tappable link to [`https://github.com/Jon2G/FridaScope`](https://github.com/Jon2G/FridaScope).

> **Standing convention:** Every published app always ships an About screen with a link to its GitHub project.

---

## Security, Redaction & Responsible-Instrumentation Policy

- **Mandatory Engine-Level Redaction:** `SecretRedactor` executes inside `:engine` before any event, log, stack trace, UI state, persisted JSON file, export, or MCP response. Rules execute **redact-before-truncate + post-truncation re-scan** using deterministic markers (`[REDACTED:AUTHORIZATION]`, `[REDACTED:COOKIE]`, `[REDACTED:TOKEN]`, `[REDACTED:CRYPTO_KEY]`, `[REDACTED:SECRET]`). No CLI flag, environment variable, debug mode, or MCP parameter can disable redaction.
- **No Target Repackaging:** Target apps are instrumented strictly via `frida-server` spawn/attach on a rooted device — never APK repackaging or Frida Gadget injection.
- **Loopback-Only Transport:** `frida-server`, `LocalControlServer`, and optional MCP HTTP/SSE bind strictly to `127.0.0.1`.
- **Factual Detection Reporting (Zero Silent Bypasses & Zero TLS-Pinning Bypasses):** Root checks, Frida artifact/maps probes, and TLS certificate-pinning behavior are always reported verbatim in `detections[]`. Userspace root-detection avoidance is strictly explicit and transparently recorded in `avoid_root_detection`; TLS certificate pinning is never altered or bypassed.

---

## Running Full Test Suites & Release Artifacts

```powershell
npm --prefix engine\hooks test
.\gradlew.bat :engine:test :app:testDebugUnitTest :app:assembleRelease :pc-cli:test :pc-cli:distZip
.\mcp-server\.venv\Scripts\pytest.exe mcp-server\tests -v
```

See [`docs/v0.1.0-validation-report.md`](docs/v0.1.0-validation-report.md) for the `v0.1.0` real-world validation trace and audit results.
