"""Markdown report renderer derived strictly from canonical engine JSON."""

from __future__ import annotations

from typing import Any, Mapping


def _escape_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\r\n", " ").replace("\n", " ").replace("\r", " ")


_MAX_TABLE_ARG_LEN = 160


def _format_args(args: Any) -> str:
    if not isinstance(args, Mapping) or not args:
        return "-"
    parts = []
    for k, v in args.items():
        text = "" if v is None else str(v)
        if len(text) > _MAX_TABLE_ARG_LEN:
            text = text[: _MAX_TABLE_ARG_LEN - 3] + "..."
        parts.append(f"{k}={text}")
    return _escape_cell(", ".join(parts))


def render_report_markdown(
    report: Mapping[str, Any],
    *,
    max_events: int = 100,
) -> str:
    """Render a human-readable Markdown report strictly from a canonical JSON report."""
    if max_events < 1:
        raise ValueError(f"max_events must be >= 1, got {max_events}")

    session_id = str(report.get("session_id", ""))
    package_name = str(report.get("package", ""))
    started_at = str(report.get("started_at", ""))
    stopped_at = report.get("stopped_at") or "running"
    mode = str(report.get("mode", ""))
    profiles = report.get("profiles") or []
    events = report.get("events") or []
    summary = report.get("summary") or {}
    by_category = summary.get("by_category") or {}
    hosts = summary.get("hosts") or []
    detections = report.get("detections") or []
    dropped_events = int(report.get("dropped_events", 0) or 0)
    avoid_root_detection = bool(report.get("avoid_root_detection", False))
    avoid_root_text = "true" if avoid_root_detection else "false"
    codeshare_scripts = report.get("codeshare_scripts") or []

    total_event_count = sum(int(ev.get("count", 1) or 1) for ev in events if isinstance(ev, Mapping))

    lines: list[str] = [
        f"# FridaScope Trace Report: `{_escape_cell(package_name)}`",
        "",
        "## Session Metadata",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Session ID | `{_escape_cell(session_id)}` |",
        f"| Package | `{_escape_cell(package_name)}` |",
        f"| Mode | `{_escape_cell(mode)}` |",
        f"| Started At | `{_escape_cell(started_at)}` |",
        f"| Stopped At | `{_escape_cell(stopped_at)}` |",
        f"| Profiles | {', '.join(f'`{_escape_cell(p)}`' for p in profiles) if profiles else '_none_'} |",
        f"| Avoid Root Detection | `{avoid_root_text}` |",
        f"| CodeShare Scripts | {', '.join(f'`{_escape_cell(s)}`' for s in codeshare_scripts) if codeshare_scripts else '_none_'} |",
        f"| Events | {total_event_count} total ({len(events)} unique aggregated rows) |",
        f"| Detections | {len(detections)} |",
        f"| Dropped Events | {dropped_events} |",
        "",
        "## Summary by Category",
        "",
    ]

    if isinstance(by_category, Mapping) and by_category:
        lines.extend(["| Category | Count |", "| --- | ---: |"])
        sorted_cats = sorted(by_category.items(), key=lambda kv: (-int(kv[1]), str(kv[0])))
        for category, count in sorted_cats:
            lines.append(f"| `{_escape_cell(category)}` | {int(count)} |")
    else:
        lines.append("_No events recorded._")

    lines.extend(["", "## Contacted Hosts", ""])
    if hosts:
        for host in hosts:
            lines.append(f"- `{_escape_cell(host)}`")
    else:
        lines.append("_No network hosts observed._")

    lines.extend(["", "## Detections", ""])
    if detections:
        lines.extend([
            "| Time (s) | Kind | Signal | Detail |",
            "| ---: | --- | --- | --- |",
        ])
        for det in detections:
            if not isinstance(det, Mapping):
                continue
            t_val = float(det.get("t", 0.0) or 0.0)
            lines.append(
                f"| {t_val:.3f} | `{_escape_cell(det.get('kind', ''))}` "
                f"| `{_escape_cell(det.get('signal', ''))}` | {_escape_cell(det.get('detail', ''))} |"
            )
    else:
        lines.append("_No detection or detach signals recorded._")

    lines.extend(["", "## Aggregated Events", ""])
    if events:
        shown = events[:max_events]
        if len(events) > max_events:
            lines.append(
                f"_Showing first {len(shown)} of {len(events)} unique aggregated event rows "
                f"(bounded by `max_events={max_events}`)._"
            )
            lines.append("")
        lines.extend([
            "| Time (s) | Category | API | Count | Args |",
            "| ---: | --- | --- | ---: | --- |",
        ])
        for ev in shown:
            if not isinstance(ev, Mapping):
                continue
            t_val = float(ev.get("t", 0.0) or 0.0)
            count_val = int(ev.get("count", 1) or 1)
            lines.append(
                f"| {t_val:.3f} | `{_escape_cell(ev.get('category', ''))}` "
                f"| `{_escape_cell(ev.get('api', ''))}` | {count_val} | {_format_args(ev.get('args'))} |"
            )
    else:
        lines.append("_No events recorded._")

    lines.append("")
    return "\n".join(lines)
