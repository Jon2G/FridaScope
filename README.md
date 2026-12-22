# FridaScope

**See what Android apps actually do at runtime.**

FridaScope is an on-device Android API tracer powered by **Frida 17**. Pick any installed app, watch its live network requests (including payloads and responses), file access, cryptography, IPC, location lookups, and lifecycle events, and export clean JSON or Markdown reports.

Use FridaScope **standalone on a rooted Android phone**, from your **PC over USB/ADB**, or through an **MCP server** connected to your AI assistant.

---

## Screenshots

| App Selector | Search & Live Process PIDs | Live API Report & Detections |
| :---: | :---: | :---: |
| <img src="docs/screenshots/app-selector.png" alt="FridaScope App Selector" width="260" /> | <img src="docs/screenshots/app-selector-search.png" alt="FridaScope App Search with Running PID" width="260" /> | <img src="docs/screenshots/live-api-report.png" alt="FridaScope Live API Report and Detections" width="260" /> |

---

## Key Features

- **Standalone Android App:** Browse installed user and system apps, see live running PIDs, switch between **Spawn** and **Attach** modes, choose hook profiles, and trace in the background across app switches and screen lock.
- **Live API Stream & Category Detail Tabs:** Inspect Java and native API calls in real time with category filters, text search, pause/resume, detection alerts, saved session history, dedicated per-category Event Detail tabs (including formatted HTTP request payloads & responses), and one-tap JSON export.
- **Full Network Payload & Response Inspection:** Captures HTTP request payloads and response bodies (4 KB inline preview, with full text bodies up to 512 KB saved in the local app database for on-demand viewing and full-body export). Toggleable in **Settings → Capture network bodies**.
- **Optional Root-Detection Avoidance:** Toggle **Settings → Avoid root detection** to help trace apps that refuse to start on rooted devices, while still logging every root or Frida check they attempt.
- **PC CLI & AI Assistant (MCP) Support:** Run the exact same tracing engine from your computer over USB/ADB or connect an MCP-compatible AI agent to inspect live traces and generate Markdown or JSON reports.
- **No APK Repackaging:** Attaches cleanly via `frida-server`—your target apps stay untouched.

---

## Requirements

- A **rooted `arm64-v8a` Android device** (Android 8.0 / API 26 or newer; tested up to Android 17 / API 37 with KernelSU and Magisk)
- **`frida-server` `17.32.1`** (`android-arm64`) installed at `/data/local/tmp/frida-server`
- *(Optional, for PC CLI or MCP)* USB/ADB connection, JDK 17+, and Python 3.11+ with `uv`

---

## Getting Started

### 1. Prepare `frida-server` on Your Rooted Device

Download `frida-server-17.32.1-android-arm64.xz` from the [Frida Releases](https://github.com/frida/frida/releases/tag/17.32.1), extract it, and push it to your device:

```bash
adb push frida-server-17.32.1-android-arm64 /data/local/tmp/frida-server
adb shell "su -c 'chmod 755 /data/local/tmp/frida-server'"
```

You can start `frida-server` directly from inside the FridaScope app (**Start Loopback**), or start it manually on loopback:

```bash
adb shell "su -c 'nohup /data/local/tmp/frida-server -l 127.0.0.1:27042 -D </dev/null >/dev/null 2>&1 &'"
```

### 2. Install & Use the Android App (Standalone)

1. Download the latest signed APK (`fridascope-<version>.apk`) from **[GitHub Releases](https://github.com/Jon2G/FridaScope/releases)** and install it on your device:
   ```bash
   adb install -r fridascope-0.3.0.apk
   ```
2. Open **FridaScope** and grant root permission if prompted so the app can manage the loopback `frida-server`.
3. Verify the status banner shows `127.0.0.1:27042` ready (or tap **Start Loopback**).
4. Search for or select any app, choose **Spawn** or **Attach** and your desired hook profiles, and tap **Start Trace**.
5. Switch to the target app and use it normally—FridaScope records events in the background. Return to FridaScope to filter calls, inspect detection alerts, or tap **Export** to save a JSON report.

### 3. Use from a PC over USB / ADB

```powershell
# Build the CLI distribution
.\gradlew.bat :pc-cli:installDist
$cli = ".\pc-cli\build\install\fridascope-cli\bin\fridascope-cli.bat"

# List connected devices, installed apps, and available hook profiles
& $cli devices
& $cli apps --user
& $cli profiles

# Trace an app for 20 seconds and save a canonical JSON report
& $cli trace --package com.example.app --profiles network,file,crypto,ipc,location,lifecycle --duration 20 --out session.json

# Opt in to userspace root-detection avoidance for root-guarded apps
& $cli trace --package com.example.app --avoid-root-detection --duration 20 --out session_avoid.json

# Pull a saved session captured on-device
& $cli sessions --pull <session_id> --out standalone.json
```

### 4. Connect an AI Assistant via MCP

FridaScope includes an MCP server that works on your PC (over ADB) or directly on-device in Termux. See [`mcp-server/README.md`](mcp-server/README.md) for client configuration details.

```powershell
cd mcp-server
uv sync
.\.venv\Scripts\fridascope-mcp.exe --transport stdio
```

Available MCP tools: `list_devices`, `list_apps`, `list_api_profiles`, `start_trace`, `stop_trace`, `get_live_events`, `get_report`, `list_sessions`, `delete_session`, `pull_standalone_session`, `frida_server_status`, `frida_server_start`, `frida_server_stop`, `codeshare_recommended`, `codeshare_search`, `codeshare_library`, `codeshare_fetch`, `codeshare_toggle`, `codeshare_delete`, `ssl_status`, `ssl_install_system`, `ssl_stage_der`, `proxy_start`, `proxy_stop`, `clear_global_proxy`, and `restore_device_ssl`.

---

## How to Set Up & Restore SSL Certificates

FridaScope includes a dedicated **SSL** tab to manage a local Certificate Authority (CA) and optional on-device HTTP/HTTPS inspection proxy so you can inspect exact HTTP response codes alongside Frida call stack traces.

### Set Up the Local CA

1. Open **FridaScope → SSL**.
2. Under **Local CA Certificate**, tap **Create Local CA**. FridaScope generates a private RSA-2048 X.509 v3 CA key pair stored privately inside app storage (the private key is never exported).
3. Choose where to install the public CA certificate:
   - **User Store (KeyChain):** Tap **Install to User Store** and follow Android's certificate prompt. Works for apps that trust user-added CAs.
   - **System / APEX Conscrypt Store (Rooted Android 14–17 / KernelSU):** Tap **Install to System Store**. This places `<hash>.0` into a `tmpfs` overlay over `/system/etc/security/cacerts` and `/apex/com.android.conscrypt/cacerts` (visible immediately to newly launched apps) and optionally persists it via a KernelSU module (`/data/adb/modules/fridascope-ca`).
     - *KernelSU tip:* If a target app has **Umount Modules** enabled in KernelSU Manager, disable it for that app (or re-tap **Install to System Store** after launching it) so the app sees the APEX Conscrypt overlay.
   - **External Script Staging (Optional):** Tap **Stage DER (cert-der.crt)** to copy the public DER certificate to `/data/local/tmp/cert-der.crt` (SHA-256 verified) for CodeShare or external Frida scripts. You can also export public **DER** or **PEM (`.0`)** copies to device storage.
4. Under **Local HTTP/HTTPS Inspection Proxy**, optionally toggle **Auto-apply Android Global HTTP Proxy (Root)** and tap **Start Local Proxy**. While running, FridaScope listens strictly on `127.0.0.1` and correlates proxied HTTP status codes with Frida hook call stack traces.

### Restore Your Device to Its Original SSL & Proxy State

FridaScope tracks every certificate filename it installs and your original `global http_proxy` setting so you can always revert cleanly:

1. Open **FridaScope → SSL** (or run the `restore_device_ssl` MCP tool from your PC).
2. Tap **Restore Device SSL & Proxy** at the top of the screen and choose:
   - **Restore Device** — Stops the local proxy, restores your original `global http_proxy` setting (clearing it if it was unset), removes all FridaScope-installed CA certificates from both User and System/APEX stores, deletes the KernelSU module, lazily unmounts FridaScope's `tmpfs` overlays so the stock read-only OS stores return immediately, and deletes `/data/local/tmp/cert-der.crt` (keeps your local CA inside FridaScope so you can re-enable later).
   - **Restore & Delete CA** — Performs all steps above and also deletes FridaScope's local CA key pair from app storage.
3. Restart previously open apps (or reboot) so cached in-memory TLS contexts refresh. Verify the top badge shows **`STOCK / CLEAN`** and **System CA Store** shows **`Store: stock ro`**.

> If you only need to clear a leftover proxy setting after closing the app, tap **Clear Global Proxy** (or run the `clear_global_proxy` MCP tool).

---

## Sample Test App

Want a safe, offline target to try FridaScope on before tracing your own apps? Install the bundled **FridaScope Fixture** (`com.fridascope.fixture`) — it includes a 14-scenario high-detail network suite (200/201/302/401/404/500 responses, >4 KB JSON bodies, gzip, binary PNG, form POST, DNS/connect/timeout errors, and raw sockets) plus file, crypto, IPC, location, lifecycle, and root-check demos. See [`docs/test-fixture.md`](docs/test-fixture.md) for build and usage details.

---

## Hook Profiles

Select any combination of profiles before starting a trace:

| Profile | What It Captures |
| :--- | :--- |
| **`network`** | HTTP/HTTPS requests, headers, response codes, sockets, and contacted hosts |
| **`file`** | Java `File`/`Files` operations and native `libc` file opens/accesses |
| **`crypto`** | Cipher, digest, MAC, key generation, and keystore operations |
| **`ipc`** | Binder transactions, Intents, Broadcasts, and ContentResolver queries |
| **`location`** | GPS / network location lookups and listener registrations |
| **`lifecycle`** | Activity creation, resume, pause, stop, and destroy events |

Root and Frida probe checks are always observed automatically and shown in the **Detections** banner and report `detections[]` array.

---

## Root-Detection Avoidance

Some apps check for `su`, Magisk/KernelSU/APatch/LSPosed artifacts, build properties, `/proc/self/maps`, or Frida's default port and refuse to run when traced.

- **Android app:** Open **Settings → Avoid root detection** (enabled by default; changes apply to the next trace session). Active sessions display an `Avoid root: ON` badge in the Live Report.
- **PC CLI:** Pass `--avoid-root-detection` (or `--no-avoid-root-detection`) to `fridascope-cli trace`.
- **MCP:** Pass `avoid_root_detection=True` to `start_trace`.

When enabled, FridaScope applies userspace countermeasures across filesystem probes, `Build`/`SystemProperties`, `PackageManager` queries, `/proc` reads and Frida loopback ports, and `su`/`which`/`mount`/`getprop` shell probes—while still recording every probe factually in `detections[]` and storing `"avoid_root_detection": true` in the report.

> **Note:** Userspace avoidance cannot bypass hardware-backed Play Integrity / key attestation or kernel-level integrity checks, and FridaScope never alters or bypasses TLS certificate pinning.

---

## Sample Report Output

All modes (Android app, PC CLI, and MCP) produce the same JSON report structure:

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
        "url": "https://api.example.com/v1/orders",
        "host": "api.example.com",
        "method": "POST",
        "status": "200",
        "request_body": "{\"item\":\"latte\"}",
        "response_body": "{\"ok\":true,\"order_id\":\"12345\"}"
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
  "avoid_root_detection": true
}
```

---

## Privacy & Safety

- **Local-only storage:** Captured reports and network bodies stay on your device or local machine—FridaScope never uploads telemetry. Handle exported reports carefully since they contain live headers, tokens, and payloads observed during tracing.
- **Loopback-only transport:** `frida-server`, the local control server, and optional MCP HTTP/SSE endpoints bind strictly to `127.0.0.1`.
- **Authorized use only:** Use FridaScope only on devices and apps you own or have explicit permission to inspect.

---

## Building from Source

Requires JDK 17+, Android SDK (`compileSdk 35`, NDK `27.0.12077973`, CMake `3.22.1`), and Node.js 22+:

```powershell
# 1. Fetch pinned frida-core-devkit (17.32.1)
.\scripts\fetch-frida-devkit.ps1 -Target android-arm64
# (Linux/macOS: ./scripts/fetch-frida-devkit.sh android-arm64 17.32.1)

# 2. Build Android debug APK
.\gradlew.bat :app:assembleDebug

# 3. (Optional) Build Windows desktop native bridge for :pc-cli
.\scripts\build-desktop-jni.ps1
.\gradlew.bat :pc-cli:installDist
```

---

## Changelog & Releases

See [`CHANGELOG.md`](CHANGELOG.md) for version history and download prebuilt APKs from [GitHub Releases](https://github.com/Jon2G/FridaScope/releases).
