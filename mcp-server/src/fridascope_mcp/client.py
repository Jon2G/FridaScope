"""Thin loopback HTTP client for pc-cli's LocalControlServer.

Strictly validates loopback-only URLs (127.0.0.1 / localhost) and delegates all
hooking, event aggregation, persistence, and redaction to the shared :engine
via LocalControlServer. Zero duplicated engine logic.
"""

from __future__ import annotations

import atexit
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Mapping

DEFAULT_CONTROL_URL = "http://127.0.0.1:27045"
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_AUTO_START_TIMEOUT_SECONDS = 12.0

_VALID_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_VALID_DEVICE_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})


class ControlServerError(RuntimeError):
    """Raised when the loopback LocalControlServer returns an error or is unreachable."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def validate_loopback_host(host: str) -> str:
    """Enforce strictly loopback-only host binding (127.0.0.1 or localhost)."""
    normalized = host.strip().lower()
    if normalized not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Host must be loopback-only ('127.0.0.1' or 'localhost'), got {host!r}"
        )
    return "127.0.0.1"


def validate_loopback_url(url: str) -> str:
    """Validate that a control URL targets strictly loopback HTTP(S) on 127.0.0.1 or localhost."""
    raw = url.strip()
    if not raw:
        raise ValueError("Control URL must not be blank")

    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(
            f"Control URL scheme must be 'http' or 'https', got {parsed.scheme!r}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Control URL must not embed credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("Control URL must not contain query parameters or fragments")

    hostname = (parsed.hostname or "").strip().lower()
    if hostname not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Control URL must target loopback ('127.0.0.1' or 'localhost'), got host {parsed.hostname!r}"
        )

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Control URL contains an invalid port: {url!r}") from exc
    if port is None or not (1 <= port <= 65535):
        raise ValueError(f"Control URL must specify a valid port (1..65535), got {port!r}")

    clean_path = parsed.path.rstrip("/")
    return f"{parsed.scheme}://127.0.0.1:{port}{clean_path}"


def validate_session_id(session_id: str) -> str:
    """Validate session_id against ^[A-Za-z0-9_-]{1,64}$ to prevent path traversal."""
    trimmed = session_id.strip()
    if not _VALID_SESSION_ID_RE.match(trimmed):
        raise ValueError(
            f"Invalid session_id {session_id!r}: must match ^[A-Za-z0-9_-]{{1,64}}$"
        )
    return trimmed


def validate_device_serial(device: str | None) -> str | None:
    """Validate optional ADB device serial to prevent leading-dash option injection."""
    if device is None:
        return None
    trimmed = device.strip()
    if not trimmed:
        return None
    if not _VALID_DEVICE_SERIAL_RE.match(trimmed):
        raise ValueError(
            f"Invalid device serial {device!r}: must match ^[A-Za-z0-9][A-Za-z0-9._:@-]{{0,127}}$"
        )
    return trimmed


def discover_cli_binary(
    env: Mapping[str, str] | None = None,
    search_roots: list[Path] | None = None,
) -> Path | None:
    """Locate the installed fridascope-cli launcher for optional auto-start."""
    effective_env = env if env is not None else os.environ
    override = (effective_env.get("FRIDASCOPE_CLI_PATH") or "").strip()
    if override:
        candidate = Path(override)
        if candidate.is_file():
            return candidate

    is_windows = os.name == "nt" or sys.platform.startswith("win")
    binary_name = "fridascope-cli.bat" if is_windows else "fridascope-cli"

    roots: list[Path] = []
    if search_roots is not None:
        roots.extend(search_roots)
    else:
        module_root = Path(__file__).resolve()
        # src/fridascope_mcp/client.py -> mcp-server -> FridaScope repo root
        for ancestor in (module_root.parents[2], module_root.parents[3], Path.cwd()):
            if ancestor not in roots:
                roots.append(ancestor)

    relative_candidates = [
        Path("pc-cli/build/install/fridascope-cli/bin") / binary_name,
        Path("../pc-cli/build/install/fridascope-cli/bin") / binary_name,
    ]
    for root in roots:
        for rel in relative_candidates:
            candidate = (root / rel).resolve()
            if candidate.is_file():
                return candidate

    on_path = shutil.which(binary_name) or shutil.which("fridascope-cli")
    return Path(on_path) if on_path else None


class LocalControlClient:
    """HTTP client targeting pc-cli's loopback LocalControlServer."""

    def __init__(
        self,
        control_url: str = DEFAULT_CONTROL_URL,
        *,
        auto_start: bool = False,
        cli_path: Path | None = None,
        device: str | None = None,
        direct_loopback: bool = False,
        frida_port: int = 27042,
        sessions_dir: str | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        auto_start_timeout_seconds: float = DEFAULT_AUTO_START_TIMEOUT_SECONDS,
    ) -> None:
        self.base_url = validate_loopback_url(control_url)
        parsed = urllib.parse.urlsplit(self.base_url)
        self._port = int(parsed.port or 27045)
        if not (1 <= frida_port <= 65535):
            raise ValueError(f"Invalid frida_port {frida_port!r}: expected 1..65535")
        self._auto_start = auto_start
        self._cli_path = cli_path
        self._device = validate_device_serial(device)
        self._direct_loopback = direct_loopback
        self._frida_port = frida_port
        self._sessions_dir = sessions_dir
        self._timeout = timeout_seconds
        self._auto_start_timeout = auto_start_timeout_seconds
        self._proc_lock = threading.Lock()
        self._managed_proc: subprocess.Popen[bytes] | None = None
        # Never route loopback requests through system HTTP/HTTPS proxy env vars.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        atexit.register(self.close)

    def ensure_running(self) -> None:
        """Verify LocalControlServer is reachable, auto-starting fridascope-cli serve if configured."""
        if self._ping_health():
            return

        with self._proc_lock:
            if self._ping_health():
                return

            if not self._auto_start:
                raise ControlServerError(
                    f"FridaScope LocalControlServer is not reachable at {self.base_url}. "
                    "Start it with 'fridascope-cli serve' (or pass --auto-start)."
                )

            if self._managed_proc is not None and self._managed_proc.poll() is None:
                self._wait_for_health_locked()
                return

            binary = self._cli_path or discover_cli_binary()
            if binary is None or not binary.is_file():
                raise ControlServerError(
                    f"FridaScope LocalControlServer is not reachable at {self.base_url} and "
                    "fridascope-cli binary was not found. Build with './gradlew :pc-cli:installDist', "
                    "set FRIDASCOPE_CLI_PATH, or run 'fridascope-cli serve' manually."
                )

            cmd = [
                str(binary),
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                str(self._port),
                "--frida-port",
                str(self._frida_port),
            ]
            if self._device:
                cmd.extend(["--device", self._device])
            if self._sessions_dir:
                cmd.extend(["--sessions-dir", self._sessions_dir])
            if self._direct_loopback:
                cmd.append("--direct-loopback")

            popen_kwargs: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            if os.name == "nt":
                popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                popen_kwargs["start_new_session"] = True

            self._managed_proc = subprocess.Popen(cmd, **popen_kwargs)
            self._wait_for_health_locked()

    def close(self) -> None:
        """Terminate any managed fridascope-cli serve child process cleanly."""
        atexit.unregister(self.close)
        with self._proc_lock:
            self._terminate_managed_proc_locked()

    def _terminate_managed_proc_locked(self) -> None:
        proc = self._managed_proc
        self._managed_proc = None
        if proc is None:
            return
        if proc.poll() is not None:
            return

        if os.name == "nt":
            try:
                proc.send_signal(signal.CTRL_BREAK_EVENT)
                proc.wait(timeout=2.5)
            except (subprocess.TimeoutExpired, OSError, ValueError):
                pass
            if proc.poll() is None:
                try:
                    subprocess.run(
                        ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5.0,
                        check=False,
                    )
                except (subprocess.SubprocessError, OSError):
                    try:
                        proc.kill()
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
        else:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=3.0)
            except (subprocess.TimeoutExpired, ProcessLookupError, OSError):
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except (ProcessLookupError, OSError):
                        try:
                            proc.kill()
                        except OSError:
                            pass
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass

    def health(self) -> dict[str, Any]:
        return self._request_json("GET", "/health")

    def list_devices(self) -> dict[str, Any]:
        return self._request_json("GET", "/devices")

    def list_apps(
        self,
        *,
        device: str | None = None,
        filter: str = "all",
        running_only: bool = False,
    ) -> dict[str, Any]:
        params: dict[str, str] = {
            "filter": filter,
            "running": "true" if running_only else "false",
        }
        safe_device = validate_device_serial(device)
        if safe_device is not None:
            params["device"] = safe_device
        query = urllib.parse.urlencode(params)
        return self._request_json("GET", f"/apps?{query}")

    def list_profiles(self) -> dict[str, Any]:
        return self._request_json("GET", "/profiles")

    def start_trace(
        self,
        *,
        package: str,
        device: str | None = None,
        mode: str = "spawn",
        profiles: list[str] | None = None,
        avoid_root_detection: bool = False,
        capture_network_bodies: bool = True,
        codeshare_scripts: list[str] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "package": package.strip(),
            "mode": mode,
            "avoid_root_detection": bool(avoid_root_detection),
            "capture_network_bodies": bool(capture_network_bodies),
        }
        safe_device = validate_device_serial(device)
        if safe_device is not None:
            payload["device"] = safe_device
        if profiles is not None:
            payload["profiles"] = profiles
        if codeshare_scripts is not None:
            payload["codeshare_scripts"] = codeshare_scripts
        return self._request_json("POST", "/traces/start", payload)

    def stop_trace(self, session_id: str) -> dict[str, Any]:
        sid = validate_session_id(session_id)
        return self._request_json("POST", "/traces/stop", {"session_id": sid})

    def get_live_events(
        self,
        session_id: str,
        *,
        cursor: int = 0,
        limit: int = 100,
        category: str | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        sid = validate_session_id(session_id)
        params: dict[str, str] = {"cursor": str(cursor), "limit": str(limit)}
        if category and category.strip():
            params["category"] = category.strip()
        if search and search.strip():
            params["search"] = search.strip()
        query = urllib.parse.urlencode(params)
        return self._request_json("GET", f"/traces/{sid}/events?{query}")

    def get_report(
        self,
        session_id: str,
        *,
        include_full_bodies: bool = False,
    ) -> dict[str, Any]:
        sid = validate_session_id(session_id)
        suffix = "?full_bodies=true" if include_full_bodies else ""
        return self._request_json("GET", f"/traces/{sid}/report{suffix}")

    def list_sessions(self) -> dict[str, Any]:
        return self._request_json("GET", "/sessions")

    def delete_session(self, session_id: str) -> dict[str, Any]:
        sid = validate_session_id(session_id)
        return self._request_json("DELETE", f"/sessions/{sid}")

    def pull_standalone_session(
        self,
        session_id: str,
        *,
        device: str | None = None,
    ) -> dict[str, Any]:
        sid = validate_session_id(session_id)
        payload: dict[str, Any] = {"session_id": sid}
        safe_device = validate_device_serial(device)
        if safe_device is not None:
            payload["device"] = safe_device
        return self._request_json("POST", "/sessions/pull", payload)

    def frida_server_status(
        self,
        *,
        device: str | None = None,
        port: int = 27042,
    ) -> dict[str, Any]:
        params: dict[str, str] = {"port": str(port)}
        safe_device = validate_device_serial(device)
        if safe_device is not None:
            params["device"] = safe_device
        query = urllib.parse.urlencode(params)
        return self._request_json("GET", f"/frida-server/status?{query}")

    def frida_server_start(
        self,
        *,
        device: str | None = None,
        port: int = 27042,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"port": int(port)}
        safe_device = validate_device_serial(device)
        if safe_device is not None:
            payload["device"] = safe_device
        return self._request_json("POST", "/frida-server/start", payload)

    def frida_server_stop(
        self,
        *,
        device: str | None = None,
        port: int = 27042,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"port": int(port)}
        safe_device = validate_device_serial(device)
        if safe_device is not None:
            payload["device"] = safe_device
        return self._request_json("POST", "/frida-server/stop", payload)

    def codeshare_recommended(self) -> dict[str, Any]:
        return self._request_json("GET", "/codeshare/recommended")

    def codeshare_search(self, query: str = "") -> dict[str, Any]:
        q = urllib.parse.urlencode({"q": query.strip()})
        return self._request_json("GET", f"/codeshare/search?{q}")

    def codeshare_library(self) -> dict[str, Any]:
        return self._request_json("GET", "/codeshare/library")

    def codeshare_fetch(self, slug: str, *, enable: bool = True) -> dict[str, Any]:
        return self._request_json("POST", "/codeshare/fetch", {"slug": slug.strip(), "enable": bool(enable)})

    def codeshare_toggle(self, slug: str, *, enabled: bool) -> dict[str, Any]:
        return self._request_json("POST", "/codeshare/toggle", {"slug": slug.strip(), "enabled": bool(enabled)})

    def codeshare_delete(self, slug: str) -> dict[str, Any]:
        q = urllib.parse.urlencode({"slug": slug.strip()})
        return self._request_json("DELETE", f"/codeshare/library?{q}")

    def ssl_status(self, *, device: str | None = None) -> dict[str, Any]:
        safe_device = validate_device_serial(device)
        suffix = f"?{urllib.parse.urlencode({'device': safe_device})}" if safe_device is not None else ""
        return self._request_json("GET", f"/ssl/status{suffix}")

    def clear_global_proxy(self, *, device: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        safe_device = validate_device_serial(device)
        if safe_device is not None:
            payload["device"] = safe_device
        return self._request_json("POST", "/ssl/proxy/clear", payload)

    def restore_device_ssl(self, *, device: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        safe_device = validate_device_serial(device)
        if safe_device is not None:
            payload["device"] = safe_device
        return self._request_json("POST", "/ssl/restore", payload)

    def ssl_install_system(
        self,
        *,
        persist_ksu: bool = True,
        device: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"persist_ksu": bool(persist_ksu)}
        safe_device = validate_device_serial(device)
        if safe_device is not None:
            payload["device"] = safe_device
        return self._request_json("POST", "/ssl/install-system", payload)

    def ssl_stage_der(self, *, device: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        safe_device = validate_device_serial(device)
        if safe_device is not None:
            payload["device"] = safe_device
        return self._request_json("POST", "/ssl/stage-der", payload)

    def proxy_start(
        self,
        *,
        port: int = 8888,
        apply_global_proxy: bool = True,
        device: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "port": int(port),
            "apply_global_proxy": bool(apply_global_proxy),
        }
        safe_device = validate_device_serial(device)
        if safe_device is not None:
            payload["device"] = safe_device
        return self._request_json("POST", "/proxy/start", payload)

    def proxy_stop(self, *, device: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        safe_device = validate_device_serial(device)
        if safe_device is not None:
            payload["device"] = safe_device
        return self._request_json("POST", "/proxy/stop", payload)

    def _ping_health(self) -> bool:
        try:
            req = urllib.request.Request(f"{self.base_url}/health", method="GET")
            with self._opener.open(req, timeout=1.5) as resp:
                return resp.status == 200
        except Exception:
            return False

    def _wait_for_health_locked(self) -> None:
        deadline = time.monotonic() + self._auto_start_timeout
        while time.monotonic() < deadline:
            if self._ping_health():
                return
            proc = self._managed_proc
            if proc is not None and proc.poll() is not None:
                code = proc.returncode
                self._managed_proc = None
                raise ControlServerError(
                    f"Managed 'fridascope-cli serve' exited prematurely with code {code}"
                )
            time.sleep(0.15)
        self._terminate_managed_proc_locked()
        raise ControlServerError(
            f"Timed out waiting for managed 'fridascope-cli serve' on {self.base_url}"
        )

    def _request_json(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.ensure_running()
        url = f"{self.base_url}{path}"
        data: bytes | None = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            detail = _extract_error_message(err_body) or f"HTTP {exc.code}: {exc.reason}"
            raise ControlServerError(detail, status_code=exc.code) from exc
        except urllib.error.URLError as exc:
            raise ControlServerError(
                f"Failed to reach LocalControlServer at {self.base_url}: {exc.reason}"
            ) from exc

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ControlServerError(
                f"LocalControlServer returned invalid JSON for {method} {path}"
            ) from exc

        if not isinstance(parsed, dict):
            raise ControlServerError(
                f"LocalControlServer returned non-object JSON for {method} {path}"
            )
        return parsed


def _extract_error_message(raw_body: str) -> str:
    if not raw_body.strip():
        return ""
    try:
        parsed = json.loads(raw_body)
        if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
            return parsed["error"]
    except json.JSONDecodeError:
        pass
    return raw_body.strip()[:256]
