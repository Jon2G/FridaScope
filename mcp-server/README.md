# FridaScope MCP Server (`fridascope-mcp`)

Thin Python MCP server (FastMCP) exposing 8 policy-safe Android runtime tracing tools over the shared FridaScope `:engine` via `pc-cli`'s loopback `LocalControlServer` (`127.0.0.1`).

- **Zero duplicated engine logic:** All Frida hooks, event aggregation, atomic session persistence, and mandatory secret redaction run inside `:engine`.
- **Loopback-only by construction:** Rejects non-loopback `--control-url` and `--host` values (`0.0.0.0`, LAN IPs, external hosts).
- **Policy-safe tool schemas:** Exposes no parameter to disable redaction, repackage APKs, or alter TLS certificate pinning. Optional `avoid_root_detection=True` on `start_trace` is strictly explicit opt-in, recorded transparently in the canonical JSON & Markdown report, and preserves verbatim `detections[]` (Play Integrity and kernel-level checks remain out of scope).

## Exposed MCP Tools (8)

| Tool | Description |
| --- | --- |
| `list_devices()` | List connected ADB devices (or `local` in direct-loopback mode) |
| `list_apps(device?, filter="all", running_only=false)` | List installed apps with running PID metadata |
| `list_api_profiles()` | List all 6 hook profiles (`network`, `file`, `crypto`, `ipc`, `location`, `lifecycle`) |
| `start_trace(package, device?, mode="spawn", profiles?, avoid_root_detection=false)` | Start tracing an authorized target package over loopback Frida (optional explicit userspace root-detection avoidance; Play Integrity & kernel-level checks out of scope; `detections[]` preserved verbatim) |
| `stop_trace(session_id)` | Cleanly detach hooks, finalize report, and return redacted summary |
| `get_live_events(session_id, cursor=0, limit=100)` | Deterministic cursor-paginated live redacted events (`limit` clamped `1..500`) |
| `get_report(session_id, format="json"\|"markdown", max_events?)` | Exact canonical redacted engine JSON or Markdown rendered strictly from it |
| `list_sessions()` | List saved redacted trace sessions |

---

## PC Host Setup (Windows / macOS / Linux)

1. Build the `pc-cli` distribution (bundles `:engine` and native JNI bridge):
   ```powershell
   .\gradlew.bat :pc-cli:installDist
   ```
2. Create an isolated Python 3.11+ environment with `uv`:
   ```powershell
   cd mcp-server
   uv venv --python 3.11
   uv sync --dev
   ```
3. Run via `stdio` (auto-starts `fridascope-cli serve` on `127.0.0.1:27045` if not already listening):
   ```powershell
   .\.venv\Scripts\fridascope-mcp.exe --transport stdio
   ```
4. Optional loopback HTTP/SSE transport (`127.0.0.1:27046` only):
   ```powershell
   .\.venv\Scripts\fridascope-mcp.exe --transport sse --host 127.0.0.1 --port 27046
   ```

### MCP Client Config (`mcp_config.json` for Cursor / Antigravity / Claude Desktop)

```json
{
  "mcpServers": {
    "fridascope": {
      "command": "C:/dev/repos/FridaScope/mcp-server/.venv/Scripts/fridascope-mcp.exe",
      "args": [
        "--transport",
        "stdio",
        "--control-url",
        "http://127.0.0.1:27045",
        "--auto-start"
      ]
    }
  }
}
```

---

## On-Device Termux Setup (Android arm64)

`fridascope-mcp` uses only `mcp` and Python stdlib HTTP (`urllib.request`) with zero extra native wheels so it installs cleanly inside Termux:

```bash
pkg update && pkg install -y python
cd ~/FridaScope/mcp-server
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

Start the control server in direct-loopback mode (no ADB required on-device) and point `fridascope-mcp` at `127.0.0.1`:

```bash
# Terminal 1: local control server talking directly to loopback frida-server on 127.0.0.1:27042
fridascope-cli serve --host 127.0.0.1 --port 27045 --direct-loopback

# Terminal 2: MCP server (stdio or loopback SSE)
fridascope-mcp --transport stdio --control-url http://127.0.0.1:27045 --no-auto-start
```

---

## Running Tests

```powershell
cd mcp-server
.\.venv\Scripts\pytest.exe tests -v
```
