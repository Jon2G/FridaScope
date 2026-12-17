# Plan: FridaScope MVP — phased breakdown

> Phased refinement of `fridascope-mvp.md` and `fridascope-mcp.md`, tracked as sub-issues of issue #1. Scope acceptance by the maintainer is pending: no phase starts until it is explicitly accepted on #1 (see Acceptance gate below). Review role: `.meta/agents/frida-instrumentation-reviewer.md`.

## Phased breakdown

Every phase below preserves four non-negotiable architectural invariants:
- **Shared engine and report format**: Standalone (on-device) and PC-connected (USB/ADB) modes execute the same Kotlin/JVM engine module, JS hook profiles, aggregation logic, and canonical JSON report schema.
- **Engine-level secret redaction**: `Authorization` headers, cookies, and token-like values are redacted inside the engine before reaching logs, live streams, UI state, persisted sessions, exports, or MCP responses.
- **No target repackaging**: Target applications are instrumented strictly through `frida-server` spawn/attach on a rooted Pixel 11 Pro XL (never APK repackaging or Frida Gadget injection).
- **Factual detection reporting**: Root detection, Frida detection, and TLS certificate-pinning behavior are recorded verbatim in session output rather than bypassed silently; no pinning bypass is added without explicit maintainer approval.

### Phase 1: Scaffold repository, implement minimal Frida engine core, and run smoke test

- **Goal**: Deliver the kickoff vertical slice—repository layout, minimal shared Frida engine core with baseline redaction and detection reporting, two-screen Kotlin Android app shell, and a verified smoke trace against a simple test app on a rooted Pixel 11 Pro XL.
- **Scope**:
  - Update the stale target device reference in `.meta/plans/fridascope-mvp.md` from Pixel 10 Pro/XL to rooted Pixel 11 Pro XL.
  - Create the multi-module Gradle/Kotlin repository layout:
    - `engine/`: shared Kotlin/JVM module containing the `frida-core` JNI transport bridge, JS hook asset loader (`engine/hooks/`), event aggregator, baseline secret redactor, detection observer, and canonical JSON report models (`session_id`, `package`, `started_at`, `events[] {t, category, api, args, count}`, `summary {by_category, hosts}`, `detections[]`).
    - `app/`: Kotlin Android app shell with navigation and two minimal screens (placeholder App Selector and placeholder Live Report).
  - Implement minimal engine core: connect to `frida-server` bound to loopback (`127.0.0.1:27042`), spawn or attach to a specified package without repackaging, load one basic hook profile (`lifecycle` + minimal `HttpURLConnection`), receive `send()` JSON events, truncate arguments, and aggregate repeated events by `(category, api, args)` count.
  - Implement baseline engine-level redaction stripping `Authorization`, `Cookie`, `Set-Cookie`, `Bearer` tokens, and `token`/`api_key` query parameters before logging, streaming, or serialization.
  - Record Frida session detach reasons (`process-terminated`, `server-terminated`, script load errors) into `detections[]` without attempting evasion.
  - Wire the smoke-test flow in the stub Live Report screen to display incoming aggregated events for a simple non-hardened test app.
- **Acceptance criteria**:
  - [ ] Repository builds cleanly from a fresh checkout with `engine` and `app` modules in Kotlin.
  - [ ] Engine connects to `frida-server` on `127.0.0.1:27042` and supports both spawn and attach against a target package without modifying or repackaging the target APK.
  - [ ] Loading the basic hook profile streams JSON events matching `{t, category, api, args, count}` and increments `count` for repeated identical calls.
  - [ ] Baseline engine redaction strips synthetic `Authorization`, `Cookie`, and `Bearer` values before events reach `logcat`, UI state, or JSON output.
  - [ ] Unexpected target termination or detach is recorded in `detections[]` with timestamp and reason, with zero bypass logic.
  - [ ] Smoke trace runs for 15+ seconds on a rooted Pixel 11 Pro XL against a simple test app and displays live aggregated events in the app shell.
- **Verification**:
  - Build and run unit tests: `./gradlew :engine:test :app:assembleDebug`
  - Prepare device:
    - `adb shell su -c '/data/local/tmp/frida-server -l 127.0.0.1:27042 -D'`
    - `adb install -r app/build/outputs/apk/debug/app-debug.apk`
  - Launch FridaScope on the rooted Pixel 11 Pro XL, target a simple debug/sample app (e.g., an internal test app triggering Activity transitions and an `HttpURLConnection` request with a synthetic `Authorization: Bearer SMOKE_SECRET` header), start trace, trigger 5+ repeated actions, stop trace.
  - Confirm aggregated counts increment in the Live Report stub and verify zero secret leakage: `adb logcat -d | grep -c "SMOKE_SECRET"` returns `0`.
- **Dependencies**: None (gated on maintainer scope acceptance of issue #1).
- **Risks**:
  - `frida-core` C devkit JNI packaging and ABI alignment with the `frida-server` version on Android arm64-v8a (Pixel 11 Pro XL) may require careful static-link/symbol-visibility tuning.
  - SELinux policies on the rooted Pixel 11 Pro XL may restrict loopback socket access or `frida-server` ptrace transitions if launched under an unexpected context.
- **Out of scope**: Full category hook profiles, comprehensive redaction hardening/fuzzing, complete App Selector and Live Report UI controls, standalone foreground service hardening, PC mode CLI, MCP server, `"La mirilla"` icon, and Starbucks trace.

### Phase 2: Implement category hook profiles and canonical session persistence

- **Goal**: Complete the shared instrumentation engine with modular JS hook profiles across all six MVP API categories, bounded event-rate controls, factual detection probes, and durable JSON session persistence.
- **Scope**:
  - Implement six independently selectable JS hook profiles in `engine/hooks/` using a shared JS runtime helper for safe `try/catch` guards, truncation, and `send()` batching:
    - `network`: native `connect`, `send`; Java `HttpURLConnection`, `OkHttp` (request metadata, host extraction, and redacted header/body previews).
    - `file`: native `open`, `openat` with default noise exclusion for high-churn system paths (`/proc`, `/sys`, framework art/oat reads) and configurable scope.
    - `crypto`: Java `javax.crypto.Cipher`, `java.security.MessageDigest`; native `OpenSSL` (`EVP_*`, `SSL_read`, `SSL_write` call metadata and bounded redacted previews, never raw key bytes).
    - `ipc`: `Binder` transactions (interface descriptor + code) and Android `Intent` routing (`startActivity`, `sendBroadcast`, `startService`).
    - `location`: `LocationManager` and `FusedLocationProviderClient` listener/request hooks.
    - `lifecycle`: `Activity` lifecycle callbacks (`onCreate`, `onStart`, `onResume`, `onPause`, `onStop`, `onDestroy`).
  - Add in-script and engine-side event-rate control: argument length cap, short flush-interval batching, bounded event queue, and explicit `dropped_events` telemetry so high-frequency hooks (`openat`, `send`, `Binder`) cannot freeze target threads or exhaust memory.
  - Add read-only detection observers recording root/Frida probe indicators (e.g., `openat` lookups for `su`, Magisk artifacts, `frida-server`, port `27042` checks, `ptrace` failures) into `detections[]` without altering return values.
  - Implement canonical session persistence in `engine`: atomic JSON write on session stop + periodic checkpoint flush; populate `session_id`, `package`, `started_at`, `stopped_at`, `mode`, `profiles`, `events[] {t, category, api, args, count}`, `summary {by_category, hosts}`, `dropped_events`, and `detections[]`; provide session list/load APIs.
  - Route every newly captured field through the engine-level redactor prior to logging or persistence.
- **Acceptance criteria**:
  - [ ] All six hook profiles (`network`, `file`, `crypto`, `ipc`, `location`, `lifecycle`) load cleanly individually and together on a rooted Pixel 11 Pro XL without crashing the target process.
  - [ ] Persisted session JSON validates against the canonical schema (`session_id`, `package`, `started_at`, `events[] {t, category, api, args, count}`, `summary {by_category, hosts}`, `detections[]`).
  - [ ] `summary.by_category` totals match aggregated event counts per category, and `summary.hosts` lists unique contacted hosts observed by network hooks.
  - [ ] Under a synthetic burst of 2,000+ file/IPC calls in 5 seconds, target app remains responsive, engine memory stays bounded, and any throttled events are accounted for in `dropped_events`.
  - [ ] Probing `/system/bin/su` or port `27042` from a test app produces a structured entry in `detections[]` without modifying the probe's actual return value.
  - [ ] Detaching/stopping cleanly unloads all hooks (`Interceptor.detachAll()` and Java overload restoration) leaving the target app operational.
- **Verification**:
  - Run unit and schema tests: `./gradlew :engine:test`
  - Install and run an internal test fixture APK on the rooted Pixel 11 Pro XL that exercises `HttpURLConnection`, `OkHttp`, `openat`, `Cipher`, `MessageDigest`, `Intent`/`Binder`, `LocationManager`, `Activity` transitions, and a read-only `File("/system/bin/su").exists()` probe.
  - Pull the persisted session JSON via `adb shell run-as <fridascope-pkg> cat files/sessions/<session_id>.json` and validate all six categories, `summary.by_category`, `summary.hosts`, `detections[]`, and clean post-detach target responsiveness.
- **Dependencies**: Phase 1.
- **Risks**:
  - Native hooks on `openat` and `send` execute inside libc/ART hot paths; unsafe pointer dereferences or excessive `send()` IPC traffic can deadlock or crash the target app.
  - Obfuscated `OkHttp` classes in third-party apps may not match standard package names; `OkHttp` hooks must degrade gracefully to `HttpURLConnection`/native `connect`/`send` without throwing script errors.
- **Out of scope**: Adversarial redaction hardening corpus (Phase 3), full Android UI screens (Phase 4), standalone foreground service hardening (Phase 5), PC CLI (Phase 6), and MCP server (Phase 7).

### Phase 3: Harden engine-level secret redaction with automated tests

- **Goal**: Harden the engine-level redaction pipeline against real-world credential formats across Java and native hooks and prove zero secret leakage via automated unit and on-device canary tests before building UI export, PC mode, MCP exposure, or tracing real apps.
- **Scope**:
  - Expand engine-level redaction rules across all event fields (`args`, error strings, detection context, and host/path metadata):
    - Case-insensitive HTTP headers: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, `X-CSRF-Token`, `X-Session-*`, and multi-line raw HTTP buffers captured by `send`/`SSL_write`/`SSL_read`.
    - URL query parameters and form-encoded payloads (`token`, `access_token`, `refresh_token`, `id_token`, `auth`, `session`, `sessionid`, `apikey`, `api_key`, `secret`, `password`, `jwt`, `sig`, `signature`).
    - JSON payload keys and truncated JSON fragments (safe partial-JSON redaction so mid-token cuts still redact).
    - Value-pattern detectors regardless of key name (`Bearer`/`Basic`/`Digest` schemes, 3-part JWTs `eyJ...`, high-entropy token patterns in auth/header contexts).
    - Native crypto and IPC surfaces: suppress raw key/IV bytes in `Cipher`/`SecretKeySpec`/`OpenSSL` calls and redact auth-like keys in `Intent` extras and `Binder` string payloads.
  - Enforce redact-before-truncate ordering plus a post-truncation re-scan pass so truncation never exposes partial secrets.
  - Emit deterministic markers (`[REDACTED:<category>]`, e.g., `[REDACTED:AUTHORIZATION]`, `[REDACTED:COOKIE]`, `[REDACTED:TOKEN]`, `[REDACTED:CRYPTO_KEY]`) preserving structural visibility.
  - Route all engine logs, stack traces, and Frida `console.log` callbacks through a redacting logger with no option or build flag to disable redaction.
  - Build automated redaction test suites:
    - Unit test suite covering an adversarial corpus (mixed-case headers, multi-cookie strings, URL-encoded and base64 tokens, truncated JSON, binary-prefixed native `send` buffers, nested `Intent` extras, raw AES keys, and false-positive checks for ordinary API names/hostnames).
    - On-device canary instrumentation test injecting unique canary strings across all hook categories and asserting zero matches across `logcat`, live event stream, and persisted session JSON.
- **Acceptance criteria**:
  - [ ] Adversarial unit test suite passes with 100% coverage of all redaction rule families and zero false positives on the benign API fixture set.
  - [ ] Redaction executes strictly before truncation, and post-truncation output contains zero leaked prefixes/suffixes of canary secrets across varying truncation limits (32, 64, 128, 256 chars).
  - [ ] No configuration flag, CLI argument, or debug mode allows disabling engine-level redaction.
  - [ ] On-device canary test against the rooted Pixel 11 Pro XL produces `0` occurrences of any planted canary secret across `logcat`, live event stream, and persisted session JSON while emitting expected `[REDACTED:*]` markers.
  - [ ] Raw key material passed to `Cipher`/`SecretKeySpec` or `OpenSSL` hooks never appears in events, logs, or reports.
- **Verification**:
  - Run redaction unit tests: `./gradlew :engine:test --tests "*Redaction*"`
  - Run on-device canary test fixture on rooted Pixel 11 Pro XL sending `CANARY_AUTH_991`, `CANARY_COOKIE_992`, `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnk5OTMifQ.Y2FuYXJ5OTkzX3NpZw`, and `CANARY_KEY_994` over `OkHttp`, `HttpURLConnection`, native `send`, `Cipher`, and `Intent` extras.
  - Capture logs and persisted session JSON and verify:
    - `adb logcat -d | grep -Ec "CANARY_(AUTH|COOKIE|KEY)|eyJzdWIiOiJjYW5hcnk5OTMifQ|Y2FuYXJ5OTkzX3NpZw"` outputs `0`
    - `grep -Ec "CANARY_(AUTH|COOKIE|KEY)|eyJzdWIiOiJjYW5hcnk5OTMifQ|Y2FuYXJ5OTkzX3NpZw" session.json` outputs `0`
    - `grep -Ec "\[REDACTED:(AUTHORIZATION|COOKIE|TOKEN|CRYPTO_KEY)\]" session.json` outputs `>= 4`
- **Dependencies**: Phase 2.
- **Risks**:
  - Overly aggressive entropy heuristics could redact benign Android identifiers, package names, or UUIDs, reducing trace utility; heuristics must remain scoped to credential contexts and validated against benign fixtures.
  - Chunked or gzip-compressed native `send` payloads can split headers across calls; raw binary/compressed buffers should be summarized as non-text byte counts rather than dumped verbatim.
- **Out of scope**: Secret scanning of external third-party files outside FridaScope outputs, UI export workflow (Phase 4), and MCP response formatting (Phase 7).

### Phase 4: Build app selector UI and live API report UI

- **Goal**: Deliver the full Android UI for discovering and picking target applications and inspecting, filtering, controlling, and exporting live redacted API traces.
- **Scope**:
  - Implement App Selector screen (`app/`):
    - Displays launcher icon, app label, and package name for installed apps.
    - Real-time search bar matching label or package name.
    - Filter chips for `User`, `System`, and `All` apps.
    - Persisted `Recents` section ordered by most recently traced package.
    - Live running-state badge (PID + running indicator) queried via `frida-server` process enumeration, allowing spawn or attach choice.
    - Per-category hook profile selector and one-tap app pick to open/start tracing.
  - Implement Live API Report screen (`app/`):
    - Displays live events with timestamp (`t`), `api`, `category` badge, truncated redacted `args`, and aggregated per-API `count`.
    - Controls: Start/Stop trace, Pause/Resume live UI updates (engine continues persisting in background without losing data), Category filter chips + free-text filter, Clear view, and JSON export via Android Storage Access Framework / share sheet using the canonical engine JSON report.
    - Rendering safeguards: repeat aggregation before UI emission and hard cap on rendered list items (e.g., 1,000 aggregated rows in a virtualized list with overflow summary) to prevent UI jank or OOM under heavy streams.
    - Dedicated Detection Banner/Panel surfacing any `detections[]` entries emitted by the engine (exact timestamp, signal, and detail) with no bypass actions.
    - Minimal Saved Sessions sheet/list to inspect or re-export prior persisted JSON reports.
- **Acceptance criteria**:
  - [ ] App Selector lists installed user and system apps with icons and package names, filters accurately by search query and user/system toggle, persists recents across app restarts, and displays live running PIDs from `frida-server`.
  - [ ] One-tap selection from App Selector transitions directly to the Live API Report screen for that package.
  - [ ] Live API Report renders timestamp, API, category, truncated redacted args, and per-API counts in real time and aggregates repeated calls without duplicating rows.
  - [ ] Pause/Resume freezes and resumes UI updates cleanly; Category + text filters narrow displayed rows accurately; Clear resets the current view; Export writes a valid canonical JSON file readable off-device.
  - [ ] Under a sustained stream of 1,000+ events/sec from a stress test app, UI frame rendering remains responsive and rendered row count respects the configured cap without crashing.
  - [ ] When `detections[]` is non-empty, the Live API Report prominently displays the exact reported detection details without offering silent bypasses.
- **Verification**:
  - Run UI/ViewModel unit and instrumentation tests: `./gradlew :app:testDebugUnitTest :app:connectedDebugAndroidTest`
  - Install debug APK on rooted Pixel 11 Pro XL with `frida-server` running on `127.0.0.1:27042`.
  - Manual walkthrough: search packages, toggle User/System, confirm running indicator on an open app, tap to trace, pause/resume while triggering API calls, filter by `network` + text substring, clear view, export JSON via SAF, pull exported file via `adb pull` and validate against canonical JSON schema and zero unredacted secrets.
  - Run stress-test fixture emitting rapid `openat`/`HttpURLConnection` calls and confirm smooth scrolling, capped rendering, and non-empty detection banner when the `su` probe triggers.
- **Dependencies**: Phase 3.
- **Risks**:
  - Loading icons for hundreds of installed packages synchronously can stutter the App Selector; icon loading must be asynchronous and cached.
  - Android 11+ package visibility (`QUERY_ALL_PACKAGES`) is required for enumerating installed apps and must be declared explicitly in `AndroidManifest.xml`.
- **Out of scope**: Background foreground-service hardening across screen-off/doze (Phase 5), PC CLI/transport (Phase 6), MCP server (Phase 7), and `"La mirilla"` custom icon (Phase 8).

### Phase 5: Harden standalone on-device mode for rooted execution

- **Goal**: Make on-device standalone tracing on the rooted Pixel 11 Pro XL reliable without any PC or USB connection across app switching, screen lock, `frida-server` failures, and target process restarts.
- **Scope**:
  - Add `TraceForegroundService` with an ongoing Android notification displaying active target package, elapsed duration, live event/detection counts, and a direct Stop action so traces survive switching into the target app and screen-off intervals.
  - Implement `frida-server` diagnostics and health checks on `127.0.0.1:27042`: detect missing root access, stopped daemon, ABI/protocol version mismatch, or port conflict, presenting actionable status messages in UI; support explicit user-initiated root start/stop of `frida-server` bound strictly to `127.0.0.1:27042`.
  - Harden spawn/attach lifecycle:
    - Spawn paused -> attach -> load script -> confirm hooks installed -> resume, with timeout rollback if script load fails so targets never stay frozen.
    - Clean handling of target force-stop, target crash, `frida-server` crash, or service stop: finalize and flush the persisted JSON report with exact detach reason in `detections[]` and release all native handles.
  - Enforce storage and memory bounds: cap on-device session directory size with predictable retention/cleanup controls and bounded in-memory buffers.
  - Ensure FridaScope's standalone root checks never hook, cloak, or interfere with target app detection checks.
- **Acceptance criteria**:
  - [ ] With USB cable disconnected, a standalone trace survives switching to the target app, locking the Pixel 11 Pro XL screen for 2+ minutes, unlocking, continuing interaction, and stopping from the foreground notification.
  - [ ] Killing `frida-server` mid-trace triggers a clean UI status alert, flushes all captured events up to disconnect into a valid persisted JSON report, and allows immediate recovery once `frida-server` restarts.
  - [ ] Force-stopping or crashing the target app mid-trace cleanly finalizes the session, records the detach reason in `detections[]`, and leaves no leaked native handles or stuck foreground service.
  - [ ] Failed script injection during spawn automatically terminates or resumes cleanly rather than leaving the target app permanently suspended.
  - [ ] `frida-server` remains bound exclusively to `127.0.0.1:27042` (never listening on Wi-Fi/cellular interfaces).
- **Verification**:
  - Run lifecycle and service tests: `./gradlew :engine:test :app:testDebugUnitTest`
  - Unplug USB from the rooted Pixel 11 Pro XL and execute the standalone fault-injection checklist:
    1. Start trace on test app -> switch to test app -> lock screen 2 minutes -> unlock -> exercise APIs -> stop via notification -> verify persisted JSON report opens and exports cleanly.
    2. Start trace -> kill `frida-server` via on-device root shell -> confirm graceful error and intact partial JSON report -> restart `frida-server` -> start a fresh trace successfully.
    3. Start trace -> force-stop target app from Android Settings -> confirm clean session finalization and detach reason in `detections[]`.
  - Reconnect USB briefly to confirm socket binding: `adb shell su -c 'ss -ltnp | grep 27042'` shows `127.0.0.1:27042` only.
- **Dependencies**: Phase 4.
- **Risks**:
  - Aggressive Android battery optimization / Doze restrictions on Pixel devices may throttle background services unless foreground service types and notification permissions (`POST_NOTIFICATIONS`) are properly declared and handled.
  - Root manager prompts (Magisk/KernelSU) can time out if invoked off-main-flow without clear UI state feedback.
- **Out of scope**: PC-connected USB/ADB runner (Phase 6), MCP server (Phase 7), Starbucks real-app trace (Phase 8), and release packaging (Phase 8).

### Phase 6: Implement PC-connected mode with standalone engine and report parity

- **Goal**: Deliver PC-connected (USB/ADB) tracing using the exact same shared Kotlin `engine` module, JS hook profiles, secret redaction, detection reporting, and canonical JSON report format as standalone mode.
- **Scope**:
  - Add `pc-cli/` module (Kotlin/JVM CLI and local control daemon) depending directly on the shared `engine` module (zero duplicated hooks, aggregation, or redaction logic).
  - Implement ADB/USB transport setup targeting `frida-server` on the Pixel 11 Pro XL via `adb forward tcp:27042 tcp:27042` (or direct `frida-core` USB device transport) with automatic multi-device selection (`--device <serial>`).
  - Expose core CLI workflows matching standalone capabilities:
    - `devices` (list connected USB/ADB devices with `frida-server` readiness)
    - `apps` (list installed/running packages with user/system filter)
    - `profiles` (list available hook categories)
    - `trace` (spawn/attach target package, select profiles, stream live redacted aggregated events, stop on signal/duration, write canonical JSON report)
    - `sessions` (list, inspect, or pull saved JSON reports)
  - Expose a loopback-only local control interface (e.g., Unix socket or `127.0.0.1` JSON-RPC/HTTP endpoint) from the shared engine runner so the Phase 7 MCP server can orchestrate live traces without re-implementing engine logic.
  - Write an automated parity test suite comparing standalone JSON output and PC-mode JSON output produced from the same deterministic test app scenario.
- **Acceptance criteria**:
  - [ ] `pc-cli` connects to `frida-server` on the rooted Pixel 11 Pro XL over USB/ADB without repackaging target APKs and without binding `frida-server` to non-loopback network interfaces.
  - [ ] Running the same test fixture in standalone mode and PC mode produces schema-identical JSON reports (matching `events[]` categories, APIs, redaction markers, `summary.by_category`, `summary.hosts`, and `detections[]`, differing only in `session_id`, timestamps, and `mode`).
  - [ ] No hook script, aggregation rule, or redaction pattern is duplicated outside the shared `engine` module.
  - [ ] Interrupting `pc-cli trace` (`SIGINT`/Ctrl+C) cleanly detaches hooks, leaves the target app running cleanly, and writes a complete canonical JSON report.
  - [ ] Canary secret tests run over PC mode emit zero raw secrets on `stdout`, `stderr`, or written JSON files.
- **Verification**:
  - Build and test: `./gradlew :engine:test :pc-cli:test :pc-cli:installDist`
  - Connect rooted Pixel 11 Pro XL via USB with `frida-server` running on `127.0.0.1:27042`:
    - `adb devices`
    - `./pc-cli/build/install/pc-cli/bin/fridascope-cli devices`
    - `./pc-cli/build/install/pc-cli/bin/fridascope-cli apps --user`
    - `./pc-cli/build/install/pc-cli/bin/fridascope-cli trace --package <test-fixture-pkg> --profiles network,file,crypto,ipc,location,lifecycle --duration 20 --out pc-session.json`
  - Run the automated parity diff test comparing `pc-session.json` against a standalone-exported `standalone-session.json` from the same fixture scenario and verify zero schema/redaction/detection discrepancies.
- **Dependencies**: Phase 5 (and Phase 2–3 shared `engine` module).
- **Risks**:
  - Desktop `frida-core` native library packaging differs across Linux/macOS/Windows hosts; scope MVP host verification to the primary Linux/ADB environment while keeping the JNI loader clean for other desktop targets.
  - Stale `adb forward` mappings or USB disconnects mid-trace must trigger clean local session finalization rather than hanging the CLI.
- **Out of scope**: Desktop GUI application, wireless ADB auto-discovery, MCP server implementation (Phase 7), and Starbucks validation trace (Phase 8).

### Phase 7: Implement MCP server for trace workflows and report queries

- **Goal**: Expose FridaScope's trace lifecycle, cursor-based live event polling, and JSON/Markdown report retrieval through an MCP server runnable both on PC (ADB) and on-device via Termux (`localhost`), backed strictly by the shared engine.
- **Scope**:
  - Create `mcp-server/` Python package built with FastMCP (or the official MCP Python SDK).
  - Support `stdio` transport by default and optional `HTTP/SSE` transport bound strictly to `127.0.0.1` by default.
  - Integrate with the shared FridaScope engine control endpoint / CLI (PC via ADB or on-device via Termux `localhost`) so all hook loading, event aggregation, detection recording, and secret redaction remain single-sourced in the engine.
  - Implement all eight required MCP tools with validated schemas and clear error responses:
    - `list_devices`
    - `list_apps` (optional device, user/system, running filters)
    - `list_api_profiles`
    - `start_trace` (device, package, spawn/attach mode, profile list; returns `session_id`)
    - `stop_trace` (session_id; returns finalized summary + detection count)
    - `get_live_events` (session_id, cursor, limit; cursor-based incremental polling returning `next_cursor`, aggregated `events[]`, `detections[]`, and `dropped_events`)
    - `get_report` (session_id, format `json` or `markdown` rendered directly from the already-redacted canonical JSON report)
    - `list_sessions` (returns persisted sessions with metadata)
  - Enforce policy boundaries in MCP tool schemas: no parameters to disable redaction, repackage APKs, or bypass root/Frida/pinning detection.
  - Add setup instructions and packaging (`pyproject.toml`) for both PC host and on-device Termux (`localhost`) environments.
- **Acceptance criteria**:
  - [ ] All eight MCP tools (`list_devices`, `list_apps`, `list_api_profiles`, `start_trace`, `stop_trace`, `get_live_events`, `get_report`, `list_sessions`) register cleanly and pass MCP protocol schema validation over both `stdio` and loopback `HTTP/SSE`.
  - [ ] `get_live_events` supports deterministic cursor pagination without duplicating or skipping events across consecutive polls.
  - [ ] `get_report(format="json")` returns the exact canonical engine JSON schema (`session_id`, `package`, `started_at`, `events[] {t, category, api, args, count}`, `summary {by_category, hosts}`, `detections[]`); `get_report(format="markdown")` renders a clean human-readable summary containing zero secrets.
  - [ ] MCP server operates end-to-end both on PC over USB/ADB and on-device via Termux on `localhost` against the rooted Pixel 11 Pro XL.
  - [ ] Automated tests confirm no tool response leaks planted canary secrets and no tool exposes redaction-disable or detection-bypass controls.
- **Verification**:
  - Run Python unit and protocol tests: `pytest mcp-server/tests`
  - PC (ADB) live verification against rooted Pixel 11 Pro XL: start the MCP server over `stdio`, invoke the full sequence `list_devices` -> `list_apps` -> `list_api_profiles` -> `start_trace` -> `get_live_events` (2+ cursor polls) -> `stop_trace` -> `get_report(json)` -> `get_report(markdown)` -> `list_sessions`, and verify canary secret grep returns `0`.
  - On-device Termux verification on rooted Pixel 11 Pro XL: launch `mcp-server` inside Termux targeting `127.0.0.1`, execute `list_devices`, `start_trace`, `get_live_events`, `stop_trace`, and `get_report(json)` against the test fixture app, and verify report schema parity with PC mode.
- **Dependencies**: Phase 6 (and Phase 5 for on-device loopback availability).
- **Risks**:
  - Long-running traces with high event volume can produce oversized MCP tool payloads if `get_live_events` and `get_report` lack sensible default pagination/limits; enforce strict default page sizes and explicit summary-first options.
  - Termux Python/cryptography wheel compilation on Android arm64 can be slow or fail if unnecessary heavy dependencies are introduced; keep `mcp-server` dependencies minimal and pure-Python wherever possible.
- **Out of scope**: Remote/public network exposure of HTTP/SSE without authentication, cloud session sync, Starbucks validation trace (Phase 8), and release packaging (Phase 8).

### Phase 8: Validate with Starbucks trace, integrate La mirilla icon, and ship v0.1.0

- **Goal**: Execute the first real-world trace (Starbucks app) under strict no-bypass policy, integrate the `"La mirilla"` adaptive app icon, and publish the verified `v0.1.0` first release.
- **Scope**:
  - First real-world validation trace (Starbucks Android app on rooted Pixel 11 Pro XL):
    - Execute short trace sessions in both standalone mode and PC/MCP mode via `frida-server` attach/spawn (strictly no APK repackaging).
    - Verify app selector discovery, live UI rendering under real-app event rates, host summary extraction, and JSON/Markdown report export.
    - **Strict detection & pinning policy**: If Starbucks detects root, Frida, or enforces TLS certificate pinning, capture and document the exact observed behavior (API probes, `detections[]` entries, detach reason, TLS error indicators) in a release validation note. Do NOT add root/Frida cloaking or certificate-pinning bypasses without explicit maintainer approval.
    - Audit exported Starbucks JSON/Markdown reports and `logcat` to verify zero raw `Authorization` headers, cookies, OAuth/session tokens, or account credentials leaked.
  - Integrate `"La mirilla"` app icon (`app/src/main/res/`):
    - Vector adaptive icon layers (`ic_launcher_foreground`, `ic_launcher_background`, `ic_launcher_monochrome`) featuring the neon green scope/reticle ring with `</>` center on near-black `#0B0F14` and accents `#00E676` / `#00E5FF`.
    - Provide fallback `FS` monogram variant for legacy/low-density contexts where reticle detail does not remain legible.
    - Verify adaptive icon masks (circle, rounded square, squircle) and Android monochrome themed-icon rendering on the Pixel 11 Pro XL launcher.
  - First release (`v0.1.0`):
    - Update `README.md` with architecture overview, rooted device + `frida-server` prerequisites, standalone/PC/MCP usage guides, report schema reference, redaction guarantees, and responsible-instrumentation policy.
    - Produce reproducible release artifacts: release Android APK, `pc-cli` distribution archive, and `mcp-server` package.
    - Run full release verification checklist and prepare `v0.1.0` tag and release notes (blog post explicitly deferred until after release).
- **Acceptance criteria**:
  - [ ] Starbucks trace completes cleanly on the rooted Pixel 11 Pro XL in both standalone and PC/MCP modes using `frida-server` spawn/attach with zero APK repackaging.
  - [ ] Any root detection, Frida detection, or certificate-pinning behavior encountered in Starbucks is accurately recorded in `detections[]` and documented verbatim, with zero silent bypasses added.
  - [ ] Automated and manual audit of exported Starbucks trace reports and `logcat` confirms zero leaked `Authorization` headers, cookies, or token-like values.
  - [ ] `"La mirilla"` adaptive icon (near-black `#0B0F14` background, neon green `#00E676` / cyan `#00E5FF` reticle with `</>` center, monochrome layer, and `FS` fallback) renders crisply in standard and themed-icon launcher modes on Pixel 11 Pro XL.
  - [ ] Full test suites (`:engine:test`, `:app:testDebugUnitTest`, `:pc-cli:test`, `pytest mcp-server/tests`) pass and `v0.1.0` release artifacts build cleanly.
  - [ ] `README.md` accurately documents standalone, PC, and MCP workflows and reflects the rooted Pixel 11 Pro XL verification baseline.
- **Verification**:
  - Full automated build and tests:
    - `./gradlew :engine:test :app:testDebugUnitTest :app:assembleRelease :pc-cli:test :pc-cli:distZip`
    - `pytest mcp-server/tests`
  - Install release APK on rooted Pixel 11 Pro XL (`adb install -r app/build/outputs/apk/release/app-release.apk`) and inspect `"La mirilla"` icon in default and Material You monochrome launcher themes.
  - Run Starbucks trace in standalone mode (unplugged) and via PC + MCP `start_trace` / `get_live_events` / `stop_trace` / `get_report`, documenting exact observed APIs and any root/Frida/pinning detections.
  - Audit exported Starbucks reports for secret leakage: run a regex audit checking for raw `Bearer `, `Cookie:`, `Set-Cookie:`, JWT patterns (`eyJ[A-Za-z0-9_-]+\.eyJ`), and session/token fields without `[REDACTED:*]` markers — must return `0` unredacted matches.
- **Dependencies**: Phases 1–7.
- **Risks**:
  - Starbucks may employ aggressive anti-root, anti-Frida, or TLS certificate pinning that terminates the app or restricts plaintext HTTP visibility; this is an expected signal to report accurately rather than a failure requiring silent bypass.
  - High-volume real-world app startup may surface edge cases in obfuscated `OkHttp` hooks or native `openat` noise filters; any fixes must stay within hook safety and rate-control rules without altering detection reporting.
- **Out of scope**: Certificate-pinning bypass (blocked without explicit maintainer approval), root/Frida cloaking, Play Store publishing, and post-release blog post (scheduled only after `v0.1.0` ships).

## Acceptance gate

Maintainer scope acceptance of **issue #1 ("Implement FridaScope MVP")** is currently **pending**. **No implementation phase (including Phase 1) starts until the maintainer explicitly accepts the refined scope on issue #1.**

Before Phase 1 begins, the maintainer must confirm the following open decisions:

1. **Planning branch convention (`meta/plans` vs `meta`)**: Decide whether planning and role files (`.meta/plans/fridascope-mvp.md`, `.meta/plans/fridascope-mcp.md`, and `.meta/agents/frida-instrumentation-reviewer.md`) stay on the existing `meta/plans` branch or are migrated/renamed to `meta`.
2. **Kotlin stack confirmation**: Confirm Kotlin with a shared Kotlin/JVM `engine` module (embedding `frida-core` via JNI for both Android standalone and PC-connected modes) as the implementation stack rather than revisiting .NET MAUI or another language.
3. **First-slice (Phase 1) scope**: Confirm the kickoff boundary—repo scaffold, two-screen app shell, minimal `frida-server` spawn/attach engine core, one basic hook profile, baseline engine-level redaction, and smoke test on a simple test app—with full hook profiles, hardened redaction tests, full UI, standalone/PC hardening, MCP server, `"La mirilla"` icon, and Starbucks trace sequenced in Phases 2–8.
4. **Starbucks trace timing and no-bypass policy**: Confirm keeping the Starbucks real-app trace in Phase 8 (after redaction hardening, UI, standalone/PC parity, and MCP are complete) versus running an earlier exploratory checkpoint after Phase 3, and reaffirm that no root/Frida evasion or TLS certificate-pinning bypass may be implemented without explicit maintainer approval.

Once the maintainer confirms these four decisions and posts explicit scope acceptance on issue #1, update the stale device target (`Pixel 10 Pro/XL` -> `rooted Pixel 11 Pro XL`) in `.meta/plans/fridascope-mvp.md` and begin Phase 1.
