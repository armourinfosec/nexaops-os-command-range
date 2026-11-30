"""Template filters and small chart builders (inline SVG)."""
from __future__ import annotations

from datetime import datetime, timezone

from markupsafe import Markup, escape


def _parse(ts):
    if ts is None or ts == "":
        return None
    if isinstance(ts, datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    if isinstance(ts, (int, float)):
        try:
            return datetime.fromtimestamp(float(ts), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(ts).strip().replace("T", " ")
    try:
        return datetime.strptime(text[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        try:
            return datetime.strptime(text[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            return None


def ago(ts) -> str:
    dt = _parse(ts)
    if dt is None:
        return "—"
    secs = (datetime.now(timezone.utc) - dt).total_seconds()
    future = secs < 0
    secs = abs(secs)
    if secs < 60:
        text = "just now" if not future else "in under a minute"
        return text
    for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if secs >= size:
            n = int(secs // size)
            label = f"{n} {unit}{'s' if n != 1 else ''}"
            return f"in {label}" if future else f"{label} ago"
    return "—"


def dt(ts, fmt: str = "%d %b %Y, %H:%M") -> str:
    d = _parse(ts)
    if d is None:
        return str(ts) if ts not in (None, "") else "—"
    return d.strftime(fmt)


def filesize(n) -> str:
    if n is None:
        return "—"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def initials(name: str) -> str:
    parts = [p for p in (name or "").replace(".", " ").split() if p]
    return "".join(p[0] for p in parts[:2]).upper() or "?"


STATUS_PILL = {
    "up": "ok", "reachable": "ok", "succeeded": "ok", "completed": "ok", "active": "ok", "ok": "ok", "resolved": "muted",
    "down": "bad", "failed": "bad", "unreachable": "bad", "critical": "bad", "error": "bad", "disabled": "muted",
    "degraded": "warn", "warning": "warn", "running": "info", "queued": "info", "acknowledged": "info",
    "maintenance": "muted", "info": "info", "open": "warn", "high": "bad", "medium": "warn", "low": "muted",
}


def pill(value) -> Markup:
    v = (str(value) if value is not None else "unknown")
    cls = STATUS_PILL.get(v.lower(), "muted")
    return Markup(f'<span class="pill pill-{cls}">{escape(v.replace("_", " ").capitalize())}</span>')


def availability_chart(points: list[tuple[str, float | None]], width: int = 720, height: int = 200) -> Markup:
    """Area chart of daily availability percentages."""
    if not points:
        return Markup('<div class="empty">No availability data yet.</div>')
    pad_l, pad_r, pad_t, pad_b = 40, 26, 12, 26
    w = width - pad_l - pad_r
    h = height - pad_t - pad_b
    lo = 90.0
    n = len(points)

    def xy(i, v):
        x = pad_l + (w * i / max(1, n - 1))
        y = pad_t + h - (max(lo, min(100.0, v)) - lo) / (100.0 - lo) * h
        return x, y

    coords = [xy(i, v if v is not None else lo) for i, (_, v) in enumerate(points)]
    line = " ".join(f"{x:.1f},{y:.1f}" for x, y in coords)
    area = f"{pad_l},{pad_t + h} " + line + f" {pad_l + w},{pad_t + h}"
    parts = [f'<svg class="chart" viewBox="0 0 {width} {height}" role="img" aria-label="Availability trend">']
    for pct in (90, 95, 99, 100):
        _, y = xy(0, pct)
        parts.append(f'<line x1="{pad_l}" x2="{pad_l + w}" y1="{y:.1f}" y2="{y:.1f}" class="grid"/>')
        parts.append(f'<text x="{pad_l - 6}" y="{y + 4:.1f}" class="axis" text-anchor="end">{pct}%</text>')
    parts.append(f'<polygon points="{area}" class="area"/>')
    parts.append(f'<polyline points="{line}" class="line"/>')
    for i, ((label, v), (x, y)) in enumerate(zip(points, coords)):
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" class="dot"><title>{escape(label)}: '
                     f'{"n/a" if v is None else f"{v:.2f}%"}</title></circle>')
        if i % 2 == 0 or i == n - 1:
            parts.append(f'<text x="{x:.1f}" y="{height - 6}" class="axis" text-anchor="middle">{escape(label)}</text>')
    parts.append("</svg>")
    return Markup("".join(parts))


def sparkline(values: list[int | None], width: int = 260, height: int = 48) -> Markup:
    vals = [v for v in values if v is not None]
    if len(vals) < 2:
        return Markup('<span class="muted">No latency samples</span>')
    hi = max(vals) or 1
    n = len(values)
    pts = []
    for i, v in enumerate(values):
        if v is None:
            continue
        x = width * i / max(1, n - 1)
        y = height - 4 - (v / hi) * (height - 8)
        pts.append(f"{x:.1f},{y:.1f}")
    return Markup(f'<svg class="spark" viewBox="0 0 {width} {height}" preserveAspectRatio="none">'
                  f'<polyline points="{" ".join(pts)}"/></svg>')


def register(app) -> None:
    app.jinja_env.filters.update(ago=ago, dt=dt, filesize=filesize, initials=initials, pill=pill)
