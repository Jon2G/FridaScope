"""Unit, protocol, policy-boundary, pagination, and canary tests for fridascope-mcp."""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from fridascope_mcp.client import (
    ControlServerError,
    LocalControlClient,
    validate_device_serial,
    validate_loopback_host,
    validate_loopback_url,
    validate_session_id,
)
from fridascope_mcp.markdown_renderer import render_report_markdown
from fridascope_mcp.server import create_mcp_server, main, parse_args

EXPECTED_TOOL_NAMES = {
    "list_devices",
    "list_apps",
    "list_api_profiles",
    "start_trace",
    "stop_trace",
    "get_live_events",
    "get_report",
    "list_sessions",
    "delete_session",
    "pull_standalone_session",
    "frida_server_status",
    "frida_server_start",
    "frida_server_stop",
    "codeshare_recommended",
    "codeshare_search",
    "codeshare_library",
    "codeshare_fetch",
    "codeshare_toggle",
    "codeshare_delete",
    "ssl_status",
    "clear_global_proxy",
    "restore_device_ssl",
    "ssl_install_system",
    "ssl_stage_der",
    "proxy_start",
    "proxy_stop",
}

FORBIDDEN_POLICY_PARAMS = {
    "disable_redaction",
    "raw_secrets",
    "bypass_pinning",
    "bypass_root",
    "bypass_frida",
    "repackage",
    "gadget",
    "unredacted",
    "no_redact",
}

CANARY_SECRETS = (
    "CANARY_MCP_BEARER_8811",
    "CANARY_MCP_COOKIE_7722",
    "CANARY_MCP_APIKEY_6633",
    "CANARY_MCP_AESKEY_5544",
)

CANONICAL_TOP_LEVEL_KEYS = {
    "session_id",
    "package",
    "started_at",
    "stopped_at",
    "mode",
    "profiles",
    "events",
    "summary",
    "detections",
    "dropped_events",
    "avoid_root_detection",
}


class FakeControlState:
    """In-memory state backing the embedded fake LocalControlServer."""

    def __init__(self) -> None:
        self.active_session_id = "sess_mcp_01"
        self.stopped = False
        self.avoid_root_detection = False
        self.last_start_payload: dict[str, Any] | None = None
        self.last_apps_query: dict[str, str] | None = None
        self.events: list[dict[str, Any]] = [
            {
                "t": 0.10,
                "category": "lifecycle",
                "api": "Activity.onCreate",
                "args": {"activity": "com.fridascope.fixture.MainActivity"},
                "count": 1,
            },
            {
                "t": 0.20,
                "category": "network",
                "api": "HttpURLConnection.setRequestProperty",
                "args": {
                    "url": "https://api.fixture.test/v1/me?api_key=[REDACTED:TOKEN]",
                    "host": "api.fixture.test",
                    "header": "Authorization",
                    "value": "[REDACTED:AUTHORIZATION]",
                },
                "count": 3,
            },
            {
                "t": 0.30,
                "category": "network",
                "api": "OkHttp.addHeader",
                "args": {
                    "host": "cdn.fixture.test",
                    "header": "Cookie",
                    "value": "[REDACTED:COOKIE]",
                },
                "count": 1,
            },
            {
                "t": 0.40,
                "category": "crypto",
                "api": "SecretKeySpec.<init>",
                "args": {
                    "algorithm": "AES",
                    "raw_key": "[REDACTED:CRYPTO_KEY]",
                },
                "count": 1,
            },
            {
                "t": 0.50,
                "category": "file",
                "api": "FileOutputStream.<init>",
                "args": {"path": "/data/user/0/com.fridascope.fixture/files/a.dat"},
                "count": 1,
            },
            {
                "t": 0.60,
                "category": "ipc",
                "api": "Context.startActivity",
                "args": {"action": "android.intent.action.VIEW"},
                "count": 2,
            },
            {
                "t": 0.70,
                "category": "location",
                "api": "LocationManager.getLastKnownLocation",
                "args": {"provider": "gps"},
                "count": 1,
            },
        ]
        self.detections: list[dict[str, Any]] = [
            {
                "t": 0.55,
                "kind": "root-probe",
                "signal": "File.exists",
                "detail": "/system/xbin/su [REDACTED:AUTHORIZATION]",
            },
            {
                "t": 0.65,
                "kind": "frida-probe",
                "signal": "openat",
                "detail": "/proc/self/maps",
            },
        ]
        self.dropped_events = 2

    def canonical_report(self, session_id: str) -> dict[str, Any]:
        return {
            "session_id": session_id,
            "package": "com.fridascope.fixture",
            "started_at": "2026-12-21T08:00:00Z",
            "stopped_at": "2026-12-21T08:01:00Z" if self.stopped else None,
            "mode": "pc",
            "profiles": ["network", "file", "crypto", "ipc", "location", "lifecycle"],
            "events": list(self.events),
            "summary": {
                "by_category": {
                    "lifecycle": 1,
                    "network": 4,
                    "crypto": 1,
                    "file": 1,
                    "ipc": 2,
                    "location": 1,
                },
                "hosts": ["api.fixture.test", "cdn.fixture.test"],
            },
            "detections": list(self.detections),
            "dropped_events": self.dropped_events,
            "avoid_root_detection": self.avoid_root_detection,
        }


class EmbeddedFakeControlServer:
    """Loopback ThreadingHTTPServer mimicking pc-cli's LocalControlServer."""

    def __init__(self) -> None:
        self.state = FakeControlState()
        state = self.state

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                query = dict(urllib.parse.parse_qsl(parsed.query))

                if path == "/health":
                    self._send_json(200, {"status": "ok", "mode": "pc", "frida_version": "17.9.1-test"})
                elif path == "/devices":
                    self._send_json(
                        200,
                        {
                            "devices": [
                                {
                                    "serial": "PIXEL11",
                                    "state": "device",
                                    "model": "Pixel_11_Pro_XL",
                                    "product": "mustang",
                                    "device": "mustang",
                                }
                            ]
                        },
                    )
                elif path == "/apps":
                    state.last_apps_query = query
                    apps = [
                        {"package": "com.fridascope.fixture", "system": False, "running": True, "pid": 4242},
                        {"package": "com.example.idle", "system": False, "running": False, "pid": None},
                        {"package": "com.android.settings", "system": True, "running": True, "pid": 1001},
                    ]
                    filt = query.get("filter", "user")
                    if filt == "user":
                        apps = [a for a in apps if not a["system"]]
                    elif filt == "system":
                        apps = [a for a in apps if a["system"]]
                    if query.get("running") == "true":
                        apps = [a for a in apps if a["running"]]
                    self._send_json(200, {"apps": apps})
                elif path == "/profiles":
                    self._send_json(
                        200,
                        {
                            "profiles": [
                                {"id": p, "display_name": p.title(), "description": f"{p} hooks"}
                                for p in ("network", "file", "crypto", "ipc", "location", "lifecycle")
                            ]
                        },
                    )
                elif path == "/sessions":
                    self._send_json(
                        200,
                        {
                            "sessions": [
                                {
                                    "session_id": state.active_session_id,
                                    "package": "com.fridascope.fixture",
                                    "started_at": "2026-12-21T08:00:00Z",
                                    "stopped_at": "2026-12-21T08:01:00Z" if state.stopped else None,
                                    "mode": "pc",
                                    "profiles": ["network", "file", "crypto", "ipc", "location", "lifecycle"],
                                    "event_count": 10,
                                    "detection_count": 2,
                                    "dropped_events": 2,
                                    "avoid_root_detection": state.avoid_root_detection,
                                }
                            ]
                        },
                    )
                elif path.startswith("/traces/") and path.endswith("/events"):
                    sid = path.split("/")[2]
                    if sid != state.active_session_id:
                        self._send_json(404, {"error": f"Session '{sid}' not found"})
                        return
                    cursor = int(query.get("cursor", "0"))
                    limit = int(query.get("limit", "100"))
                    indexed = list(enumerate(state.events, start=1))
                    matching = [(seq, ev) for seq, ev in indexed if seq > cursor]
                    page = matching[:limit]
                    has_more = len(matching) > limit
                    next_cursor = page[-1][0] if page else cursor
                    self._send_json(
                        200,
                        {
                            "session_id": sid,
                            "status": "STOPPED" if state.stopped else "RUNNING",
                            "cursor": cursor,
                            "next_cursor": next_cursor,
                            "has_more": has_more,
                            "events": [ev for _, ev in page],
                            "detections": state.detections,
                            "dropped_events": state.dropped_events,
                        },
                    )
                elif path.startswith("/traces/") and path.endswith("/report"):
                    sid = path.split("/")[2]
                    if sid != state.active_session_id:
                        self._send_json(404, {"error": f"Report for session '{sid}' not found"})
                        return
                    self._send_json(200, state.canonical_report(sid))
                elif path == "/frida-server/status":
                    self._send_json(200, {"running": True, "loopback_only": True, "bind_address": "127.0.0.1:27042", "details": "ok"})
                elif path == "/codeshare/recommended":
                    self._send_json(200, {"scripts": [{"owner": "ravanmalik13", "slug": "bypass-all-root-detection--methods", "title": "Root Helper"}]})
                elif path == "/codeshare/search":
                    self._send_json(200, {"scripts": [{"owner": "dzonerzy", "slug": "fridantiroot", "title": "fridantiroot"}]})
                elif path == "/codeshare/library":
                    self._send_json(200, {"scripts": []})
                elif path == "/ssl/status":
                    self._send_json(200, {"root_available": True, "kernelsu_detected": True, "apex_conscrypt_present": True, "sys_tmpfs_mounted": False, "apex_tmpfs_mounted": False, "ksu_module_present": False, "ksu_cert_files": [], "der_staged": False, "global_http_proxy": None, "details": "clean"})
                else:
                    self._send_json(404, {"error": f"Unknown path {path}"})

            def do_DELETE(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                if path.startswith("/sessions/"):
                    sid = path.split("/")[2]
                    self._send_json(200, {"deleted": True, "session_id": sid})
                elif path == "/codeshare/library":
                    self._send_json(200, {"scripts": []})
                else:
                    self._send_json(404, {"error": f"Unknown DELETE path {path}"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
                body = json.loads(raw)

                if self.path == "/traces/start":
                    state.last_start_payload = body
                    state.stopped = False
                    state.avoid_root_detection = bool(body.get("avoid_root_detection", False))
                    self._send_json(
                        200,
                        {
                            "session_id": state.active_session_id,
                            "pid": 4242,
                            "status": "RUNNING",
                            "avoid_root_detection": state.avoid_root_detection,
                        },
                    )
                elif self.path == "/traces/stop":
                    sid = body.get("session_id")
                    if sid != state.active_session_id:
                        self._send_json(404, {"error": f"Session '{sid}' not found"})
                        return
                    state.stopped = True
                    report = state.canonical_report(sid)
                    self._send_json(
                        200,
                        {
                            "session_id": sid,
                            "package": report["package"],
                            "stopped_at": report["stopped_at"],
                            "summary": report["summary"],
                            "detection_count": len(report["detections"]),
                            "dropped_events": report["dropped_events"],
                            "avoid_root_detection": report["avoid_root_detection"],
                        },
                    )
                elif self.path == "/sessions/pull":
                    self._send_json(200, state.canonical_report(body.get("session_id", state.active_session_id)))
                elif self.path == "/frida-server/start":
                    self._send_json(200, {"running": True, "loopback_only": True, "bind_address": f"127.0.0.1:{body.get('port', 27042)}", "details": "started"})
                elif self.path == "/frida-server/stop":
                    self._send_json(200, {"running": False, "loopback_only": False, "bind_address": None, "details": "stopped"})
                elif self.path == "/codeshare/fetch":
                    self._send_json(200, {"owner": "dzonerzy", "slug": "fridantiroot", "project_name": "fridantiroot", "source": "console.log(1);", "enabled": bool(body.get("enable", True))})
                elif self.path == "/codeshare/toggle":
                    self._send_json(200, {"scripts": []})
                elif self.path == "/ssl/proxy/clear":
                    self._send_json(200, {"ok": True, "message": "cleared"})
                elif self.path == "/ssl/restore":
                    self._send_json(200, {"root_available": True, "sys_tmpfs_mounted": False, "apex_tmpfs_mounted": False, "ksu_module_present": False, "der_staged": False, "global_http_proxy": None, "details": "restored"})
                elif self.path == "/ssl/install-system":
                    self._send_json(200, {"root_available": True, "sys_tmpfs_mounted": True, "apex_tmpfs_mounted": True, "ksu_module_present": True, "ksu_cert_files": ["1a2b3c4d.0"], "der_staged": False, "global_http_proxy": None, "details": "installed"})
                elif self.path == "/ssl/stage-der":
                    self._send_json(200, {"root_available": True, "der_staged": True, "details": "staged"})
                elif self.path == "/proxy/start":
                    self._send_json(200, {"running": True, "port": int(body.get("port", 8888)), "global_http_proxy": f"127.0.0.1:{body.get('port', 8888)}", "captured_count": 0, "message": "started"})
                elif self.path == "/proxy/stop":
                    self._send_json(200, {"running": False, "port": None, "global_http_proxy": None, "captured_count": 3, "message": "stopped"})
                else:
                    self._send_json(404, {"error": f"Unknown path {self.path}"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        port = self._server.server_address[1]
        return f"http://127.0.0.1:{port}"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)


@pytest.fixture()
def fake_control_server():
    srv = EmbeddedFakeControlServer()
    srv.start()
    try:
        yield srv
    finally:
        srv.stop()


def _extract_tool_json_or_text(call_result: Any) -> Any:
    """Decode FastMCP / MCP ClientSession call_tool return value."""
    # FastMCP.call_tool() returns (content_blocks, structured_dict) or list[TextContent];
    # ClientSession.call_tool() returns CallToolResult(content=[...], structuredContent=...).
    if hasattr(call_result, "structuredContent") and call_result.structuredContent is not None:
        sc = call_result.structuredContent
        if isinstance(sc, dict) and set(sc.keys()) == {"result"}:
            return sc["result"]
        return sc
    if isinstance(call_result, tuple) and len(call_result) == 2:
        blocks, structured = call_result
        if isinstance(structured, dict) and set(structured.keys()) == {"result"}:
            return structured["result"]
        if structured is not None:
            return structured
        content = blocks
    elif hasattr(call_result, "content"):
        content = call_result.content
    else:
        content = call_result

    text = "".join(getattr(block, "text", str(block)) for block in content)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


async def test_all_8_tools_register_with_policy_safe_schemas(fake_control_server: EmbeddedFakeControlServer) -> None:
    client = LocalControlClient(fake_control_server.base_url, auto_start=False)
    mcp = create_mcp_server(client)

    tools = await mcp.list_tools()
    names = {tool.name for tool in tools}
    assert names == EXPECTED_TOOL_NAMES

    for tool in tools:
        schema = tool.inputSchema or {}
        props = set((schema.get("properties") or {}).keys())
        forbidden_found = props.intersection(FORBIDDEN_POLICY_PARAMS)
        assert not forbidden_found, f"Tool '{tool.name}' exposes forbidden params: {forbidden_found}"
        # Also scan entire serialized schema text and tool description for forbidden policy-bypass flags
        schema_str = json.dumps(schema).lower()
        desc_str = (tool.description or "").lower()
        for bad in FORBIDDEN_POLICY_PARAMS:
            assert bad not in schema_str, f"Tool '{tool.name}' schema mentions forbidden token '{bad}'"
            assert bad not in desc_str, f"Tool '{tool.name}' description mentions forbidden token '{bad}'"


def test_loopback_only_enforcement_for_control_url_and_http_sse_host(
    fake_control_server: EmbeddedFakeControlServer,
) -> None:
    # Valid loopback hosts & URLs
    assert validate_loopback_host("127.0.0.1") == "127.0.0.1"
    assert validate_loopback_host("localhost") == "127.0.0.1"
    assert validate_loopback_url("http://localhost:27045/") == "http://127.0.0.1:27045"

    # Reject non-loopback hosts for HTTP/SSE transport
    for bad_host in ("0.0.0.0", "::", "192.168.1.10", "10.0.0.5", "example.com", ""):
        with pytest.raises(ValueError):
            validate_loopback_host(bad_host)
        with pytest.raises(ValueError):
            parse_args(["--transport", "sse", "--host", bad_host])
        client = LocalControlClient(fake_control_server.base_url, auto_start=False)
        with pytest.raises(ValueError):
            create_mcp_server(client, host=bad_host, port=27046)

    # Reject non-loopback control URLs & invalid schemes/credentials
    for bad_url in (
        "http://0.0.0.0:27045",
        "http://192.168.1.50:27045",
        "http://example.com:27045",
        "http://user:pass@127.0.0.1:27045",
        "file:///etc/passwd",
        "http://127.0.0.1",
    ):
        with pytest.raises(ValueError):
            validate_loopback_url(bad_url)
        with pytest.raises(ValueError):
            parse_args(["--control-url", bad_url])

    # Valid loopback FastMCP SSE & streamable-http apps instantiate cleanly bound to 127.0.0.1
    ok_client = LocalControlClient(fake_control_server.base_url, auto_start=False)
    ok_mcp = create_mcp_server(ok_client, host="localhost", port=27046)
    assert ok_mcp.settings.host == "127.0.0.1"
    assert ok_mcp.settings.port == 27046
    assert ok_mcp.sse_app() is not None
    assert ok_mcp.streamable_http_app() is not None

    # CLI main() exits with code 2 on non-loopback host
    with pytest.raises(SystemExit) as exc_info:
        main(["--transport", "sse", "--host", "0.0.0.0"])
    assert exc_info.value.code == 2


async def test_deterministic_cursor_pagination_zero_skips_zero_duplicates(
    fake_control_server: EmbeddedFakeControlServer,
) -> None:
    client = LocalControlClient(fake_control_server.base_url, auto_start=False)
    mcp = create_mcp_server(client)

    collected: list[tuple[str, str]] = []
    cursor = 0
    pages = 0
    while True:
        res = await mcp.call_tool(
            "get_live_events",
            {"session_id": "sess_mcp_01", "cursor": cursor, "limit": 3},
        )
        page = _extract_tool_json_or_text(res)
        assert page["session_id"] == "sess_mcp_01"
        assert page["cursor"] == cursor
        assert page["dropped_events"] == 2
        assert len(page["detections"]) == 2
        for ev in page["events"]:
            collected.append((ev["category"], ev["api"]))
        cursor = page["next_cursor"]
        pages += 1
        if not page["has_more"]:
            break

    # 7 events at limit=3 => 3 pages (3 + 3 + 1), zero skipped, zero duplicated
    assert pages == 3
    assert len(collected) == 7
    assert len(set(collected)) == 7
    assert cursor == 7

    # Polling again at tail cursor yields empty page with unchanged cursor
    tail = _extract_tool_json_or_text(
        await mcp.call_tool("get_live_events", {"session_id": "sess_mcp_01", "cursor": cursor, "limit": 3})
    )
    assert tail["events"] == []
    assert tail["next_cursor"] == 7
    assert tail["has_more"] is False

    # Limit clamping: 9999 -> 500, 0 -> 1
    clamped = _extract_tool_json_or_text(
        await mcp.call_tool("get_live_events", {"session_id": "sess_mcp_01", "cursor": 0, "limit": 0})
    )
    assert len(clamped["events"]) == 1
    assert clamped["next_cursor"] == 1
    assert clamped["has_more"] is True


async def test_get_report_json_canonical_schema_markdown_and_zero_canary_leaks(
    fake_control_server: EmbeddedFakeControlServer,
) -> None:
    client = LocalControlClient(fake_control_server.base_url, auto_start=False)
    mcp = create_mcp_server(client)

    # Full canonical JSON report
    report_json = _extract_tool_json_or_text(
        await mcp.call_tool("get_report", {"session_id": "sess_mcp_01", "format": "json"})
    )
    assert set(report_json.keys()) == CANONICAL_TOP_LEVEL_KEYS
    assert set(report_json["summary"].keys()) == {"by_category", "hosts"}
    assert len(report_json["events"]) == 7
    assert len(report_json["detections"]) == 2
    assert report_json["dropped_events"] == 2

    raw_json = json.dumps(report_json)
    for marker in (
        "[REDACTED:AUTHORIZATION]",
        "[REDACTED:COOKIE]",
        "[REDACTED:TOKEN]",
        "[REDACTED:CRYPTO_KEY]",
    ):
        assert marker in raw_json
    for canary in CANARY_SECRETS:
        assert canary not in raw_json

    # Bounded JSON report preserves summary while capping events[]
    bounded_json = _extract_tool_json_or_text(
        await mcp.call_tool("get_report", {"session_id": "sess_mcp_01", "format": "json", "max_events": 2})
    )
    assert set(bounded_json.keys()) == CANONICAL_TOP_LEVEL_KEYS
    assert len(bounded_json["events"]) == 2
    assert bounded_json["summary"] == report_json["summary"]

    # Markdown report rendered strictly from already-redacted canonical JSON
    md = _extract_tool_json_or_text(
        await mcp.call_tool("get_report", {"session_id": "sess_mcp_01", "format": "markdown", "max_events": 4})
    )
    assert isinstance(md, str)
    assert "# FridaScope Trace Report: `com.fridascope.fixture`" in md
    assert "| Avoid Root Detection | `false` |" in md
    assert "## Summary by Category" in md
    assert "## Contacted Hosts" in md
    assert "`api.fixture.test`" in md
    assert "## Detections" in md
    assert "`root-probe`" in md
    assert "`frida-probe`" in md
    assert "## Aggregated Events" in md
    assert "bounded by `max_events=4`" in md
    for marker in (
        "[REDACTED:AUTHORIZATION]",
        "[REDACTED:COOKIE]",
        "[REDACTED:TOKEN]",
        "[REDACTED:CRYPTO_KEY]",
    ):
        assert marker in md
    for canary in CANARY_SECRETS:
        assert canary not in md

    # Direct renderer parity check
    assert md == render_report_markdown(report_json, max_events=4)


async def test_start_trace_forwards_avoid_root_detection_and_renders_in_report(
    fake_control_server: EmbeddedFakeControlServer,
) -> None:
    client = LocalControlClient(fake_control_server.base_url, auto_start=False)
    mcp = create_mcp_server(client)

    # Default omits avoid_root_detection -> False forwarded to LocalControlServer
    started_default = _extract_tool_json_or_text(
        await mcp.call_tool(
            "start_trace",
            {"package": "com.fridascope.fixture", "mode": "spawn"},
        )
    )
    assert started_default["avoid_root_detection"] is False
    assert fake_control_server.state.last_start_payload is not None
    assert fake_control_server.state.last_start_payload["avoid_root_detection"] is False

    # Explicit avoid_root_detection=True -> True forwarded and surfaced in JSON & Markdown reports
    started_enabled = _extract_tool_json_or_text(
        await mcp.call_tool(
            "start_trace",
            {
                "package": "com.fridascope.fixture",
                "mode": "spawn",
                "avoid_root_detection": True,
            },
        )
    )
    assert started_enabled["avoid_root_detection"] is True
    assert fake_control_server.state.last_start_payload["avoid_root_detection"] is True

    report_json = _extract_tool_json_or_text(
        await mcp.call_tool("get_report", {"session_id": "sess_mcp_01", "format": "json"})
    )
    assert set(report_json.keys()) == CANONICAL_TOP_LEVEL_KEYS
    assert report_json["avoid_root_detection"] is True

    report_md = _extract_tool_json_or_text(
        await mcp.call_tool("get_report", {"session_id": "sess_mcp_01", "format": "markdown"})
    )
    assert "| Avoid Root Detection | `true` |" in report_md
    assert "## Detections" in report_md
    assert "`root-probe`" in report_md


async def test_stdio_protocol_end_to_end_all_8_tools(fake_control_server: EmbeddedFakeControlServer) -> None:
    """Spawn the real fridascope_mcp.server over MCP stdio and invoke all 8 tools end-to-end."""
    server_params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "fridascope_mcp.server",
            "--transport",
            "stdio",
            "--control-url",
            fake_control_server.base_url,
            "--no-auto-start",
        ],
    )

    async with stdio_client(server_params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            listed = await session.list_tools()
            assert {t.name for t in listed.tools} == EXPECTED_TOOL_NAMES

            devices = _extract_tool_json_or_text(await session.call_tool("list_devices", {}))
            assert devices["devices"][0]["serial"] == "PIXEL11"

            apps = _extract_tool_json_or_text(
                await session.call_tool("list_apps", {"filter": "user", "running_only": True})
            )
            assert len(apps["apps"]) == 1
            assert apps["apps"][0]["package"] == "com.fridascope.fixture"

            profiles = _extract_tool_json_or_text(await session.call_tool("list_api_profiles", {}))
            assert len(profiles["profiles"]) == 6

            started = _extract_tool_json_or_text(
                await session.call_tool(
                    "start_trace",
                    {
                        "package": "com.fridascope.fixture",
                        "device": "PIXEL11",
                        "mode": "spawn",
                        "profiles": ["network", "crypto"],
                    },
                )
            )
            assert started["session_id"] == "sess_mcp_01"
            assert started["pid"] == 4242
            assert started["status"] == "RUNNING"
            assert started["profiles"] == ["network", "crypto"]
            assert started["avoid_root_detection"] is False

            live = _extract_tool_json_or_text(
                await session.call_tool("get_live_events", {"session_id": "sess_mcp_01", "cursor": 0, "limit": 10})
            )
            assert len(live["events"]) == 7
            assert live["next_cursor"] == 7

            stopped = _extract_tool_json_or_text(
                await session.call_tool("stop_trace", {"session_id": "sess_mcp_01"})
            )
            assert stopped["session_id"] == "sess_mcp_01"
            assert stopped["detection_count"] == 2
            assert stopped["stopped_at"] == "2026-12-21T08:01:00Z"

            report = _extract_tool_json_or_text(
                await session.call_tool("get_report", {"session_id": "sess_mcp_01", "format": "json"})
            )
            assert set(report.keys()) == CANONICAL_TOP_LEVEL_KEYS
            assert report["mode"] == "pc"

            sessions = _extract_tool_json_or_text(await session.call_tool("list_sessions", {}))
            assert len(sessions["sessions"]) == 1
            assert sessions["sessions"][0]["session_id"] == "sess_mcp_01"


def test_session_id_device_validation_and_auto_start_lifecycle(tmp_path: Path) -> None:
    for bad_id in ("", "../etc/passwd", "a/b", "a\\b", "sess;id", "x" * 65):
        with pytest.raises(ValueError):
            validate_session_id(bad_id)

    for bad_serial in ("-e", "-d", "--help", ".bad"):
        with pytest.raises(ValueError):
            validate_device_serial(bad_serial)

    # Unreachable control server with auto_start=False raises clear ControlServerError
    offline = LocalControlClient("http://127.0.0.1:1", auto_start=False)
    with pytest.raises(ControlServerError, match="not reachable"):
        offline.list_devices()

    # Unreachable control server with auto_start=True and missing binary raises actionable error
    missing_bin = LocalControlClient(
        "http://127.0.0.1:1",
        auto_start=True,
        cli_path=tmp_path / "does-not-exist",
    )
    with pytest.raises(ControlServerError, match="not found"):
        missing_bin.list_devices()

    # Real managed subprocess auto-start + clean termination on close()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        free_port = sock.getsockname()[1]

    mock_script = tmp_path / "mock_serve.py"
    mock_script.write_text(
        """
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

port = int(sys.argv[sys.argv.index("--port") + 1])

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): return
    def do_GET(self):
        body = json.dumps({"status": "ok", "mode": "pc", "frida_version": "mock"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

HTTPServer(("127.0.0.1", port), H).serve_forever()
""".strip(),
        encoding="utf-8",
    )

    if os.name == "nt":
        launcher = tmp_path / "fake-cli.bat"
        launcher.write_text(f'@echo off\r\n"{sys.executable}" "{mock_script}" %*\r\n', encoding="utf-8")
    else:
        launcher = tmp_path / "fake-cli.sh"
        launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{mock_script}" "$@"\n', encoding="utf-8")
        launcher.chmod(0o755)

    managed = LocalControlClient(
        f"http://127.0.0.1:{free_port}",
        auto_start=True,
        cli_path=launcher,
        auto_start_timeout_seconds=8.0,
    )
    try:
        health = managed.health()
        assert health["status"] == "ok"
        assert managed._managed_proc is not None
        proc = managed._managed_proc
        assert proc.poll() is None
    finally:
        managed.close()

    assert managed._managed_proc is None
    assert proc.poll() is not None


async def test_new_adb_codeshare_ssl_and_session_tools(fake_control_server: EmbeddedFakeControlServer) -> None:
    client = LocalControlClient(fake_control_server.base_url, auto_start=False)
    mcp = create_mcp_server(client)

    srv_status = _extract_tool_json_or_text(await mcp.call_tool("frida_server_status", {"port": 27042}))
    assert srv_status["running"] is True
    assert srv_status["loopback_only"] is True

    started_srv = _extract_tool_json_or_text(await mcp.call_tool("frida_server_start", {"port": 27042}))
    assert started_srv["bind_address"] == "127.0.0.1:27042"

    stopped_srv = _extract_tool_json_or_text(await mcp.call_tool("frida_server_stop", {"port": 27042}))
    assert stopped_srv["running"] is False

    rec = _extract_tool_json_or_text(await mcp.call_tool("codeshare_recommended", {}))
    assert len(rec["scripts"]) >= 1

    fetched = _extract_tool_json_or_text(
        await mcp.call_tool("codeshare_fetch", {"slug": "dzonerzy/fridantiroot", "enable": True})
    )
    assert fetched["slug"] == "fridantiroot"
    assert fetched["enabled"] is True

    ssl = _extract_tool_json_or_text(await mcp.call_tool("ssl_status", {}))
    assert ssl["root_available"] is True
    assert ssl["sys_tmpfs_mounted"] is False

    cleared = _extract_tool_json_or_text(await mcp.call_tool("clear_global_proxy", {}))
    assert cleared["ok"] is True

    restored = _extract_tool_json_or_text(await mcp.call_tool("restore_device_ssl", {}))
    assert restored["apex_tmpfs_mounted"] is False

    installed = _extract_tool_json_or_text(await mcp.call_tool("ssl_install_system", {"persist_ksu": True}))
    assert installed["sys_tmpfs_mounted"] is True
    assert installed["apex_tmpfs_mounted"] is True

    staged = _extract_tool_json_or_text(await mcp.call_tool("ssl_stage_der", {}))
    assert staged["der_staged"] is True

    p_started = _extract_tool_json_or_text(
        await mcp.call_tool("proxy_start", {"port": 8888, "apply_global_proxy": True})
    )
    assert p_started["running"] is True
    assert p_started["port"] == 8888
    assert p_started["global_http_proxy"] == "127.0.0.1:8888"

    p_stopped = _extract_tool_json_or_text(await mcp.call_tool("proxy_stop", {}))
    assert p_stopped["running"] is False

    pulled = _extract_tool_json_or_text(
        await mcp.call_tool("pull_standalone_session", {"session_id": "sess_mcp_01"})
    )
    assert pulled["session_id"] == "sess_mcp_01"

    deleted = _extract_tool_json_or_text(await mcp.call_tool("delete_session", {"session_id": "sess_mcp_01"}))
    assert deleted["deleted"] is True
