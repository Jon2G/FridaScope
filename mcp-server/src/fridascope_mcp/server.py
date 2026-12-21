"""FridaScope FastMCP server exposing 8 policy-safe Android runtime tracing tools."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Literal, Sequence

from mcp.server.fastmcp import FastMCP

from fridascope_mcp.client import (
    DEFAULT_CONTROL_URL,
    LocalControlClient,
    validate_loopback_host,
    validate_loopback_url,
    validate_session_id,
)
from fridascope_mcp.markdown_renderer import render_report_markdown

DEFAULT_MCP_HOST = "127.0.0.1"
DEFAULT_MCP_PORT = 27046
MIN_EVENTS_LIMIT = 1
MAX_EVENTS_LIMIT = 500

CANONICAL_PROFILE_ORDER: tuple[str, ...] = (
    "network",
    "file",
    "crypto",
    "ipc",
    "location",
    "lifecycle",
)
_BASIC_PROFILES: frozenset[str] = frozenset({"network", "lifecycle"})
_VALID_PROFILES: frozenset[str] = frozenset(CANONICAL_PROFILE_ORDER)


def _normalize_profiles(profiles: list[str] | None) -> list[str]:
    if not profiles:
        return list(CANONICAL_PROFILE_ORDER)

    selected: set[str] = set()
    for raw in profiles:
        token = raw.strip().lower()
        if not token:
            continue
        if token == "all":
            return list(CANONICAL_PROFILE_ORDER)
        if token == "basic":
            selected.update(_BASIC_PROFILES)
        elif token in _VALID_PROFILES:
            selected.add(token)
        else:
            raise ValueError(
                f"Unknown hook profile {raw!r}. Valid profiles: {', '.join(CANONICAL_PROFILE_ORDER)}"
            )

    if not selected:
        return list(CANONICAL_PROFILE_ORDER)
    return [p for p in CANONICAL_PROFILE_ORDER if p in selected]


def create_mcp_server(
    client: LocalControlClient,
    *,
    host: str = DEFAULT_MCP_HOST,
    port: int = DEFAULT_MCP_PORT,
) -> FastMCP:
    """Build and configure the FridaScope FastMCP server with all 8 tools."""
    loopback_host = validate_loopback_host(host)
    if not (1 <= port <= 65535):
        raise ValueError(f"MCP server port must be in 1..65535, got {port!r}")

    mcp = FastMCP(
        name="fridascope",
        instructions=(
            "FridaScope authorized Android runtime tracer. All hooks, event aggregation, "
            "and session persistence execute inside the shared FridaScope engine "
            "over loopback 127.0.0.1."
        ),
        host=loopback_host,
        port=port,
    )

    @mcp.tool()
    def list_devices() -> dict[str, Any]:
        """List connected Android devices visible via ADB or local loopback mode."""
        return client.list_devices()

    @mcp.tool()
    def list_apps(
        device: str | None = None,
        filter: Literal["user", "system", "all"] = "all",
        running_only: bool = False,
    ) -> dict[str, Any]:
        """List installed Android apps on the target device with live running PID metadata."""
        if filter not in ("user", "system", "all"):
            raise ValueError(f"Invalid filter {filter!r}: expected 'user', 'system', or 'all'")
        return client.list_apps(device=device, filter=filter, running_only=running_only)

    @mcp.tool()
    def list_api_profiles() -> dict[str, Any]:
        """List all 6 available FridaScope hook profiles (network, file, crypto, ipc, location, lifecycle)."""
        return client.list_profiles()

    @mcp.tool()
    def start_trace(
        package: str,
        device: str | None = None,
        mode: Literal["spawn", "attach"] = "spawn",
        profiles: list[str] | None = None,
        avoid_root_detection: bool = False,
        capture_network_bodies: bool = True,
    ) -> dict[str, Any]:
        """Start a runtime trace session for an authorized Android package over loopback Frida.

        Set avoid_root_detection=True to explicitly opt in to userspace root-detection
        avoidance hooks (Play Integrity and kernel-level checks are out of scope;
        observed detections[] remain recorded verbatim). Set capture_network_bodies=False
        to skip capturing HTTP request/response bodies on noisy targets.
        """
        pkg = package.strip()
        if not pkg:
            raise ValueError("Parameter 'package' must not be blank")
        if mode not in ("spawn", "attach"):
            raise ValueError(f"Invalid mode {mode!r}: expected 'spawn' or 'attach'")

        resolved_profiles = _normalize_profiles(profiles)
        avoid_root = bool(avoid_root_detection)
        capture_bodies = bool(capture_network_bodies)
        result = client.start_trace(
            package=pkg,
            device=device,
            mode=mode,
            profiles=resolved_profiles,
            avoid_root_detection=avoid_root,
            capture_network_bodies=capture_bodies,
        )
        return {
            "session_id": result["session_id"],
            "pid": result.get("pid"),
            "status": result.get("status", "RUNNING"),
            "profiles": resolved_profiles,
            "avoid_root_detection": bool(result.get("avoid_root_detection", avoid_root)),
            "capture_network_bodies": capture_bodies,
        }

    @mcp.tool()
    def stop_trace(session_id: str) -> dict[str, Any]:
        """Cleanly detach hooks, finalize the session, and return its summary."""
        sid = validate_session_id(session_id)
        return client.stop_trace(sid)

    @mcp.tool()
    def get_live_events(
        session_id: str,
        cursor: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Poll incremental aggregated events using deterministic cursor pagination."""
        sid = validate_session_id(session_id)
        if cursor < 0:
            raise ValueError(f"Parameter 'cursor' must be >= 0, got {cursor}")
        clamped_limit = max(MIN_EVENTS_LIMIT, min(MAX_EVENTS_LIMIT, int(limit)))
        return client.get_live_events(sid, cursor=cursor, limit=clamped_limit)

    @mcp.tool()
    def get_report(
        session_id: str,
        format: Literal["json", "markdown"] = "json",
        max_events: int | None = None,
    ) -> dict[str, Any] | str:
        """Fetch the canonical session report as exact engine JSON or derived Markdown."""
        sid = validate_session_id(session_id)
        if format not in ("json", "markdown"):
            raise ValueError(f"Invalid format {format!r}: expected 'json' or 'markdown'")
        if max_events is not None and max_events < 1:
            raise ValueError(f"Parameter 'max_events' must be >= 1, got {max_events}")

        canonical = client.get_report(sid)
        if format == "markdown":
            return render_report_markdown(
                canonical,
                max_events=max_events if max_events is not None else 100,
            )

        if max_events is not None:
            bounded = dict(canonical)
            raw_events = canonical.get("events")
            if isinstance(raw_events, list):
                bounded["events"] = raw_events[:max_events]
            return bounded
        return canonical

    @mcp.tool()
    def list_sessions() -> dict[str, Any]:
        """List persisted FridaScope trace sessions with summary metadata."""
        return client.list_sessions()

    return mcp


def _default_auto_start() -> bool:
    raw = os.environ.get("FRIDASCOPE_AUTO_START")
    if raw is None:
        return True
    return raw.strip().lower() not in ("0", "false", "no", "off")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="fridascope-mcp",
        description="FridaScope MCP server (loopback-only orchestration over shared :engine)",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="MCP transport mode (default: stdio)",
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_MCP_HOST,
        help="Loopback bind host for HTTP/SSE transports (default: 127.0.0.1; non-loopback rejected)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_MCP_PORT,
        help=f"Loopback port for HTTP/SSE transports (default: {DEFAULT_MCP_PORT})",
    )
    parser.add_argument(
        "--control-url",
        default=os.environ.get("FRIDASCOPE_CONTROL_URL", DEFAULT_CONTROL_URL),
        help=f"Loopback URL of pc-cli LocalControlServer (default: {DEFAULT_CONTROL_URL})",
    )
    parser.add_argument(
        "--auto-start",
        action=argparse.BooleanOptionalAction,
        default=_default_auto_start(),
        help="Auto-start 'fridascope-cli serve' if control server is not already listening (default: enabled)",
    )
    parser.add_argument(
        "--cli-path",
        default=None,
        help="Explicit path to fridascope-cli executable for --auto-start",
    )
    parser.add_argument(
        "--device",
        default=None,
        help="Default ADB device serial when auto-starting fridascope-cli serve",
    )
    parser.add_argument(
        "--direct-loopback",
        action="store_true",
        default=False,
        help="Pass --direct-loopback when auto-starting fridascope-cli serve (Termux on-device mode)",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    # Enforce loopback-only invariants immediately on CLI startup.
    args.host = validate_loopback_host(args.host)
    if not (1 <= args.port <= 65535):
        raise ValueError(f"Invalid --port {args.port!r}: expected 1..65535")
    args.control_url = validate_loopback_url(args.control_url)
    return args


def main(argv: Sequence[str] | None = None) -> None:
    try:
        args = parse_args(argv)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc

    client = LocalControlClient(
        control_url=args.control_url,
        auto_start=args.auto_start,
        cli_path=Path(args.cli_path) if args.cli_path else None,
        device=args.device,
        direct_loopback=args.direct_loopback,
    )
    mcp = create_mcp_server(client, host=args.host, port=args.port)
    try:
        mcp.run(transport=args.transport)
    finally:
        client.close()


if __name__ == "__main__":
    main()
