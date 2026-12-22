# FridaScope Test Fixture (`com.fridascope.fixture`)

`test-fixture` is FridaScope's self-contained, zero-dependency Android test app (`com.fridascope.fixture`) for verifying every hook profile, payload/header inspector, call-stack capture, error path, burst limiter, and root-detection avoidance check offline without touching third-party apps.

All live HTTP endpoints run on an embedded loopback server bound to `127.0.0.1` on an ephemeral port. The DNS failure sample targets the RFC 2606 reserved `.invalid` TLD (`nonexistent.invalid`), so no external host is ever contacted.

---

## Build & Install

```powershell
# Build debug APK
.\gradlew.bat :test-fixture:assembleDebug

# Install on connected device
adb install -r .\test-fixture\build\outputs\apk\debug\test-fixture-debug.apk
```

---

## Interactive Buttons & Automation Intent Extras

Launch `com.fridascope.fixture/.MainActivity` and tap a button, or automate runs via `adb shell am start`:

| Button | Intent Extra | What It Exercises |
| :--- | :--- | :--- |
| **Run Full 6-Category + Probe Fixture** | `--ez run_full_fixture true` | Network (incl. JSON POST & >4 KB response), file I/O, AES/CBC + SHA-256, broadcast + `PackageInfo` IPC, passive location lookup, `/system/bin/su` read-only check, and `SecondActivity` lifecycle |
| **Run High-Detail Network Suite (14 Samples)** | `--ez run_network_suite true` | All 14 deterministic network scenarios listed below |
| **Run Root-Guarded App Check** | `--ez run_root_guarded true` | 5-vector self-check (`RootDetectionSelfCheck`: filesystem, Build/SystemProperties, packages, `/proc` + port `27042`, shell probes) |
| **Run Phase 3 Canary Suite** | `--ez run_canary_suite true` | Synthetic canary tokens across HTTP, raw socket, cipher, and broadcast Intent surfaces |
| **Run 2,000-Call Burst Test** | `--ei burst_count 2000` | Sustained file/IPC call burst with UI heartbeat responsiveness check |
| **Trigger 5x HTTP + Lifecycle Smoke** | `--ez auto_run true --ei iterations 5` | Lightweight smoke batch of loopback HTTP calls + `SecondActivity` |

Example automated run while tracing with FridaScope:

```bash
adb shell am start -n com.fridascope.fixture/.MainActivity --ez run_network_suite true
```

---

## High-Detail Network Suite (`NetworkSampleSuite`)

Invoking **Run High-Detail Network Suite (14 Samples)** (or `--ez run_network_suite true`) executes the following scenarios in order:

| # | Scenario | Method & Path | Expected Result | What It Verifies |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `200-json` | `GET /api/net/200-json?filter=active&limit=2&api_key=...` | `200 OK` | Query params, rich request/response headers (`Authorization`, `X-Request-Id`, `ETag`, `Set-Cookie`), nested JSON body |
| 2 | `201-created` | `POST /api/net/201-created` | `201 Created` | JSON request payload, `Location` header, status code & response echo |
| 3 | `200-large-json` | `PUT /api/net/200-large-json` | `200 OK` | >4 KB request AND >4 KB response JSON bodies (`body_blob`, inline preview, full-body export) |
| 4 | `302-redirect` | `GET /api/net/302-redirect` → `/api/net/redirect-target` | `302` → `200 OK` | Automatic redirect chain handling & `Location` headers |
| 5 | `401-unauthorized` | `GET /api/net/401-unauthorized` | `401 Unauthorized` | `WWW-Authenticate` header + JSON body via `getErrorStream()` |
| 6 | `404-not-found` | `POST /api/net/404-not-found` | `404 Not Found` | POST payload + 404 error body via `getErrorStream()` |
| 7 | `500-server-error` | `GET /api/net/500-server-error` | `500 Internal Server Error` | `Retry-After` header + 500 JSON error body |
| 8 | `binary-png` | `GET /api/net/binary-png` | `200 OK` | Binary `image/png` placeholder formatting (`<binary: image/png, ... bytes>`) |
| 9 | `form-urlencoded` | `POST /api/net/form-urlencoded` | `200 OK` | `application/x-www-form-urlencoded` request body + `text/plain` response |
| 10 | `gzip-json` | `GET /api/net/gzip-json` | `200 OK` | `Content-Encoding: gzip` response decompression preview |
| 11 | `dns-unknown-host` | `POST http://nonexistent.invalid/api/dns-fail` | `UnknownHostException` | Early error capture in `HttpURLConnection.getOutputStream` / `getResponseCode` with call stack |
| 12 | `connect-refused` | `GET http://127.0.0.1:<closedPort>/api/connect-refused` | `ConnectException` | Refused TCP connection capture with call stack |
| 13 | `read-timeout` | `GET /api/net/slow-timeout` (`readTimeout=300ms`) | `SocketTimeoutException` | Read timeout exception capture with duration & call stack |
| 14 | `raw-socket-post` | `POST /api/net/raw-post` (`java.net.Socket`) | `200 OK` | Raw socket `libc.connect` observability outside `HttpURLConnection` |

> **Note:** Android's proxy stack bypasses `127.0.0.1` loopback connections, so `127.0.0.1:<port>` scenarios directly test Frida's in-process HTTP hooks, error streams, body capture, and call stacks with zero external network traffic.

---

## Screenshots

### Test Fixture App (`com.fridascope.fixture` v0.4.0)

| Ready | Network Suite (14/14) | Full 6-Category + Probe |
| :---: | :---: | :---: |
| <img src="screenshots/fixture-ready.png" alt="FridaScope Fixture Ready" width="240" /> | <img src="screenshots/fixture-network-suite.png" alt="FridaScope Fixture Network Suite" width="240" /> | <img src="screenshots/fixture-full-categories.png" alt="FridaScope Fixture Full Categories" width="240" /> |

### FridaScope App Tabs

| Apps | Trace (Events) | Trace (Detections) |
| :---: | :---: | :---: |
| <img src="screenshots/tab-apps.png" alt="Apps Tab" width="240" /> | <img src="screenshots/tab-trace.png" alt="Trace Events Tab" width="240" /> | <img src="screenshots/tab-trace-detections.png" alt="Trace Detections Tab" width="240" /> |

| SSL & Inspection Proxy | CodeShare | Settings |
| :---: | :---: | :---: |
| <img src="screenshots/tab-ssl.png" alt="SSL Tab" width="240" /> | <img src="screenshots/tab-codeshare.png" alt="CodeShare Tab" width="240" /> | <img src="screenshots/tab-settings.png" alt="Settings Tab" width="240" /> |

### Caught Events by Category

| Network (102) | File (58) | Crypto (7) |
| :---: | :---: | :---: |
| <img src="screenshots/events-network.png" alt="Network Events" width="240" /> | <img src="screenshots/events-file.png" alt="File Events" width="240" /> | <img src="screenshots/events-crypto.png" alt="Crypto Events" width="240" /> |

| IPC (132) | Location (1) | Lifecycle (18) |
| :---: | :---: | :---: |
| <img src="screenshots/events-ipc.png" alt="IPC Events" width="240" /> | <img src="screenshots/events-location.png" alt="Location Events" width="240" /> | <img src="screenshots/events-lifecycle.png" alt="Lifecycle Events" width="240" /> |

### Event Detail Pages

| Network Overview (`201 Created`) | Network Request | Network Response |
| :---: | :---: | :---: |
| <img src="screenshots/detail-network-overview.png" alt="Network Overview Detail" width="240" /> | <img src="screenshots/detail-network-request.png" alt="Network Request Detail" width="240" /> | <img src="screenshots/detail-network-response.png" alt="Network Response Detail" width="240" /> |

| Network Error (`UnknownHostException`) | File (`libc.open`) | Crypto (`SecretKeySpec`) |
| :---: | :---: | :---: |
| <img src="screenshots/detail-network-error.png" alt="Network Error Detail" width="240" /> | <img src="screenshots/detail-file.png" alt="File Detail" width="240" /> | <img src="screenshots/detail-crypto.png" alt="Crypto Detail" width="240" /> |

| IPC (`sendBroadcast`) | Location (`SecurityException`) | Lifecycle (`Activity.onCreate`) |
| :---: | :---: | :---: |
| <img src="screenshots/detail-ipc.png" alt="IPC Detail" width="240" /> | <img src="screenshots/detail-location.png" alt="Location Detail" width="240" /> | <img src="screenshots/detail-lifecycle.png" alt="Lifecycle Detail" width="240" /> |

Latest full run verified via `fridascope-mcp` (`session_id: 079469f9-3cb8-473e-ab4d-40c8a6828f9f`, **0 crashes**, **0 dropped events**, **180 aggregated events**, **3 detections**, **19/19** scenario checks passing):

- **Categories captured:** `network: 102`, `ipc: 132`, `file: 58`, `lifecycle: 18`, `crypto: 7`, `location: 1`
- **Host summary:** `127.0.0.1`, `::ffff:127.0.0.1`, `nonexistent.invalid`
- **Post-test state:** `frida-server` stopped, `STOCK / CLEAN` device SSL state, `Store: stock ro`
