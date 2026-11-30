"""Seed steps that are easier to express in Python than in SQL:
password hashes, 30 days of availability history and library file contents."""
from __future__ import annotations

import hashlib
import os
import random
import secrets
import struct
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

from werkzeug.security import generate_password_hash

KNOWN_ACCOUNTS = ("dana.whitfield", "marcus.chen")


def set_passwords(conn, account_password: str) -> None:
    rows = conn.execute("SELECT id, username FROM users").fetchall()
    for row in rows:
        if row["username"] in KNOWN_ACCOUNTS:
            pw = account_password
        else:
            pw = secrets.token_urlsafe(18)
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                     (generate_password_hash(pw), row["id"]))


# ---------------------------------------------------------------- host checks

def generate_host_checks(conn, days: int = 30, step_minutes: int = 120) -> None:
    rnd = random.Random(20261130)
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    hosts = conn.execute("SELECT id, hostname, status, criticality FROM hosts").fetchall()
    steps = days * 24 * 60 // step_minutes
    for host in hosts:
        base = {"critical": 2, "high": 4, "medium": 6, "low": 9}[host["criticality"]]
        if host["hostname"].startswith("edge-") or host["hostname"].startswith("win-"):
            base += 18
        rows = []
        up_count = 0
        last_status, last_latency, last_ts = "up", None, None
        for i in range(steps, -1, -1):
            ts = now - timedelta(minutes=i * step_minutes)
            hours_ago = i * step_minutes / 60
            status = "up"
            down_hours = {"legacy-erp-01": 51, "print-01": 146}.get(host["hostname"], 24 * days)
            if host["status"] == "down" and hours_ago <= down_hours:
                status = "down"
            elif host["status"] == "maintenance" and hours_ago <= (72 if host["hostname"] == "app-04" else 240):
                status = "maintenance"
            elif host["status"] == "degraded" and hours_ago <= 6:
                status = "degraded"
            elif rnd.random() < 0.006:
                status = "down"
            latency = None
            if status in ("up", "degraded"):
                latency = max(1, int(rnd.gauss(base, base * 0.25)))
                if status == "degraded":
                    latency *= 6
            if status in ("up", "degraded"):
                up_count += 1
            rows.append((host["id"], ts.strftime("%Y-%m-%d %H:%M:%S"),
                         "up" if status == "up" else status, latency, "poller"))
            last_status, last_latency, last_ts = status, latency, ts
        conn.executemany(
            "INSERT INTO host_checks (host_id, checked_at, status, latency_ms, source) VALUES (?,?,?,?,?)", rows)
        uptime = round(100.0 * up_count / len(rows), 2)
        conn.execute("UPDATE hosts SET uptime_30d = ?, latency_ms = ?, last_check_at = ? WHERE id = ?",
                     (uptime, last_latency, last_ts.strftime("%Y-%m-%d %H:%M:%S"), host["id"]))


# ---------------------------------------------------------------- PNG drawing

class Canvas:
    def __init__(self, w: int, h: int, bg=(255, 255, 255)):
        self.w, self.h = w, h
        self.px = bytearray(bytes(bg) * (w * h))

    def rect(self, x, y, w, h, color):
        x0, y0 = max(0, x), max(0, y)
        x1, y1 = min(self.w, x + w), min(self.h, y + h)
        if x1 <= x0 or y1 <= y0:
            return
        line = bytes(color) * (x1 - x0)
        for yy in range(y0, y1):
            off = (yy * self.w + x0) * 3
            self.px[off:off + len(line)] = line

    def frame(self, x, y, w, h, color, t=1):
        self.rect(x, y, w, t, color)
        self.rect(x, y + h - t, w, t, color)
        self.rect(x, y, t, h, color)
        self.rect(x + w - t, y, t, h, color)

    def line(self, x0, y0, x1, y1, color, t=2):
        n = max(abs(x1 - x0), abs(y1 - y0), 1)
        for i in range(n + 1):
            x = x0 + (x1 - x0) * i // n
            y = y0 + (y1 - y0) * i // n
            self.rect(x - t // 2, y - t // 2, t, t, color)

    def disc(self, cx, cy, r, color):
        for yy in range(-r, r + 1):
            span = int((r * r - yy * yy) ** 0.5)
            self.rect(cx - span, cy + yy, 2 * span + 1, 1, color)

    def gradient(self, top, bottom):
        for yy in range(self.h):
            t = yy / max(1, self.h - 1)
            c = tuple(int(top[k] + (bottom[k] - top[k]) * t) for k in range(3))
            self.rect(0, yy, self.w, 1, c)

    def png(self) -> bytes:
        raw = b"".join(b"\x00" + bytes(self.px[y * self.w * 3:(y + 1) * self.w * 3]) for y in range(self.h))

        def chunk(tag, data):
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

        return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", self.w, self.h, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def _png_floorplan() -> bytes:
    c = Canvas(360, 240, (245, 247, 250))
    c.frame(10, 10, 340, 220, (60, 72, 88), 3)
    for row in range(4):
        y = 30 + row * 48
        for col in range(9):
            shade = (46, 125, 190) if (row + col) % 5 else (220, 120, 50)
            c.rect(28 + col * 34, y, 26, 22, shade)
            c.frame(28 + col * 34, y, 26, 22, (30, 40, 55))
    c.rect(10, 214, 340, 16, (210, 216, 225))
    c.rect(300, 200, 40, 14, (90, 160, 90))
    return c.png()


def _png_topology() -> bytes:
    c = Canvas(400, 240)
    c.gradient((248, 250, 253), (232, 238, 246))
    nodes = {"FRA1": (90, 70), "DFW1": (310, 70), "LON": (200, 170), "PNQ": (340, 200), "VPN": (200, 60)}
    for a, b in [("FRA1", "DFW1"), ("FRA1", "LON"), ("DFW1", "LON"), ("LON", "PNQ"), ("FRA1", "VPN"), ("VPN", "PNQ")]:
        c.line(*nodes[a], *nodes[b], (120, 140, 165), 3)
    for name, (x, y) in nodes.items():
        c.disc(x, y, 20, (16, 92, 160) if name != "VPN" else (14, 150, 120))
        c.disc(x, y, 9, (255, 255, 255))
    return c.png()


def _png_rack() -> bytes:
    c = Canvas(200, 320, (236, 239, 243))
    c.rect(40, 12, 120, 296, (40, 44, 52))
    rnd = random.Random(12)
    y = 20
    while y < 296:
        h = rnd.choice([8, 8, 16, 24])
        col = rnd.choice([(70, 78, 92), (88, 96, 112), (52, 110, 170), (60, 140, 90)])
        c.rect(46, y, 108, h - 2, col)
        c.rect(142, y + 2, 6, 3, (120, 220, 120))
        y += h
    return c.png()


def _png_banner() -> bytes:
    c = Canvas(480, 120)
    c.gradient((15, 32, 58), (18, 78, 120))
    c.rect(24, 34, 52, 52, (34, 197, 160))
    c.rect(36, 46, 28, 28, (15, 32, 58))
    for i, h in enumerate([20, 34, 28, 46, 38, 52, 44, 60]):
        c.rect(110 + i * 22, 96 - h, 14, h, (120, 190, 240))
    c.rect(300, 40, 150, 10, (230, 236, 245))
    c.rect(300, 60, 110, 8, (160, 190, 220))
    c.rect(300, 76, 130, 8, (160, 190, 220))
    return c.png()


# ---------------------------------------------------------------- text files

def _csv(rows) -> bytes:
    return ("\n".join(",".join(str(v) for v in r) for r in rows) + "\n").encode()


def _library_content(stored_name: str) -> bytes:
    today = datetime.now(timezone.utc).date()
    if stored_name == "seed-ops-change-calendar":
        rows = [("change_id", "title", "window_start", "window_end", "risk", "owner", "status")]
        items = [("CHG-4390", "Decommission db-03 (legacy billing)", "high", "tomasz.kowalski", "in progress"),
                 ("CHG-4418", "Core switch firmware 17.9 upgrade fra1", "medium", "marcus.chen", "completed"),
                 ("CHG-4471", "Redis memory tuning cache-01", "low", "priya.nair", "scheduled"),
                 ("CHG-4502", "Retire print-01", "low", "liam.oconnor", "scheduled"),
                 ("CHG-4510", "Kernel patching wave 3 (Ubuntu)", "medium", "tomasz.kowalski", "scheduled"),
                 ("CHG-4526", "Renew fw-01 management certificate", "low", "elena.petrova", "approved")]
        for i, (cid, title, risk, owner, status) in enumerate(items):
            start = today + timedelta(days=i * 4 - 10)
            rows.append((cid, title, f"{start} 02:00", f"{start} 04:00", risk, owner, status))
        return _csv(rows)
    if stored_name == "seed-ops-runbook-db":
        return (
            "RUNBOOK  DB-07  PostgreSQL primary/replica failover (db-01 / db-02)\n"
            "Owner: Data Platform   Last reviewed: " + str(today - timedelta(days=75)) + "\n\n"
            "1. Confirm the primary is unavailable from two probes (core and branch).\n"
            "2. Freeze writes: set the customer portal to maintenance mode.\n"
            "3. Check replica lag on db-02; do not promote if lag exceeds 60 s without approval.\n"
            "4. Promote db-02 and update the service record db-primary.nexaops.internal.\n"
            "5. Re-point app-01/app-02 connection pools and verify health checks.\n"
            "6. Open an incident record and schedule rebuild of the former primary.\n").encode()
    if stored_name == "seed-ops-oncall":
        people = ["tomasz.kowalski", "priya.nair", "marcus.chen", "sofia.martins", "elena.petrova"]
        rows = [("week_starting", "primary", "secondary", "escalation")]
        start = today.replace(day=1)
        for w in range(5):
            rows.append((start + timedelta(days=7 * w), people[w % 5], people[(w + 2) % 5], "aisha.bello"))
        return _csv(rows)
    if stored_name == "seed-ops-catalogue":
        return ("SERVICE CATALOGUE (excerpt)\n\n"
                "Customer portal          tier 1   app-01, app-02, web-01, web-02     Platform Engineering\n"
                "Billing database         tier 1   db-01, db-02                       Data Platform\n"
                "Directory services       tier 1   ldap-01, win-ad-01                 Identity & Access\n"
                "Messaging                tier 2   mq-01                              Integration Services\n"
                "File services            tier 2   files-01, win-fs-01                Platform Engineering\n"
                "Backup and recovery      tier 2   backup-01                          Platform Engineering\n"
                "Branch connectivity      tier 2   edge-gw-pnq, vpn-01                Network Services\n").encode()
    if stored_name == "seed-net-core-config":
        lines = ["! core-sw-01 running configuration (exported)", "hostname core-sw-01", "!",
                 "vlan 110", " name servers-prod", "vlan 120", " name servers-staging", "vlan 210", " name management", "!"]
        for i in range(1, 25):
            lines += [f"interface GigabitEthernet1/0/{i}", f" description {['app','web','db','mgmt'][i % 4]}-uplink-{i}",
                      " switchport mode access", f" switchport access vlan {[110,110,120,210][i % 4]}", "!"]
        lines += ["ntp server 10.40.1.11", "logging host 10.30.5.11", "end"]
        return ("\n".join(lines) + "\n").encode()
    if stored_name == "seed-net-ipam":
        return _csv([("site", "supernet", "vlan", "purpose", "gateway"),
                     ("FRA1", "10.20.0.0/24", 100, "edge services", "10.20.0.1"),
                     ("FRA1", "10.20.1.0/24", 110, "application servers", "10.20.1.1"),
                     ("FRA1", "10.20.2.0/24", 115, "data services", "10.20.2.1"),
                     ("DFW1", "10.30.2.0/24", 115, "data services", "10.30.2.1"),
                     ("DFW1", "10.30.4.0/24", 140, "storage", "10.30.4.1"),
                     ("LON-HQ", "10.40.1.0/24", 210, "infrastructure", "10.40.1.1"),
                     ("LON-HQ", "10.40.10.0/23", 300, "staff workstations", "10.40.10.1"),
                     ("PNQ-BR", "10.60.0.0/24", 400, "branch LAN", "10.60.0.1")])
    if stored_name == "seed-net-vpn-peers":
        return _csv([("tunnel", "local", "remote", "encryption", "status"),
                     ("fra1-dfw1", "vpn-01", "dfw1-edge", "AES-256-GCM", "up"),
                     ("fra1-pnq", "vpn-01", "edge-gw-pnq", "AES-256-GCM", "up"),
                     ("lon-fra1", "lon-edge", "vpn-01", "AES-256-GCM", "up")])
    if stored_name == "seed-sec-fw-review":
        return ("FIREWALL RULE RECERTIFICATION — fw-01\n\n"
                "Rules reviewed: 214   Recertified: 198   Removed: 11   Pending owner response: 5\n\n"
                "Removed: legacy FTP to files-01, temporary vendor access to legacy-erp-01 (expired),\n"
                "duplicate HTTPS rules for web-01/web-02.\n"
                "Pending: 5 rules owned by Business Applications awaiting confirmation.\n").encode()
    if stored_name == "seed-sec-patch":
        rows = [("host", "os", "baseline", "installed", "compliant")]
        for h, os_name, ok in [("app-01", "Ubuntu 22.04", "yes"), ("app-02", "Ubuntu 22.04", "yes"),
                               ("db-01", "Rocky 9.4", "yes"), ("db-03", "CentOS 7.9", "no"),
                               ("legacy-erp-01", "SLES 12", "no"), ("win-ad-01", "Windows Server 2022", "yes"),
                               ("print-01", "Windows Server 2016", "no")]:
            rows.append((h, os_name, "2026-11", "2026-11" if ok == "yes" else "2026-08", ok))
        return _csv(rows)
    if stored_name == "seed-sec-access":
        return _csv([("group", "member", "decision", "reviewer"),
                     ("linux-admins", "tomasz.kowalski", "keep", "aisha.bello"),
                     ("linux-admins", "priya.nair", "keep", "aisha.bello"),
                     ("network-admins", "marcus.chen", "keep", "dana.whitfield"),
                     ("domain-admins", "aisha.bello", "keep", "dana.whitfield"),
                     ("backup-operators", "sofia.martins", "keep", "aisha.bello"),
                     ("erp-support", "vendor.contractor", "remove", "kenji.watanabe")])
    if stored_name == "seed-fin-hw-forecast":
        return _csv([("asset", "site", "end_of_life", "replacement", "estimate_eur"),
                     ("legacy-erp-01", "DFW1", "2027-03", "cloud ERP migration", 48000),
                     ("print-01", "LON-HQ", "2026-12", "cloud print", 6000),
                     ("db-03", "DFW1", "2026-12", "retire", 0),
                     ("core-sw-01", "FRA1", "2028-06", "spine/leaf refresh", 92000)])
    if stored_name == "seed-fin-licences":
        return _csv([("product", "seats", "renewal", "annual_cost_eur", "owner"),
                     ("Monitoring platform", 250, "2027-04-01", 18000, "dana.whitfield"),
                     ("Backup software", 40, "2027-01-15", 22500, "sofia.martins"),
                     ("Endpoint protection", 620, "2027-02-28", 31000, "elena.petrova"),
                     ("Office suite", 610, "2027-06-30", 74000, "aisha.bello")])
    if stored_name == "seed-media-floorplan":
        return _png_floorplan()
    if stored_name == "seed-media-topology":
        return _png_topology()
    if stored_name == "seed-media-rack":
        return _png_rack()
    if stored_name == "seed-media-banner":
        return _png_banner()
    return b""


def write_library(conn, library_dir: str, purge: bool = False) -> None:
    """Write the contents of seeded documents and drop files no longer referenced."""
    root = Path(library_dir)
    root.mkdir(parents=True, exist_ok=True)
    rows = conn.execute("SELECT id, stored_name FROM documents").fetchall()
    referenced = set()
    for row in rows:
        referenced.add(row["stored_name"])
        if not row["stored_name"].startswith("seed-"):
            continue
        data = _library_content(row["stored_name"])
        (root / row["stored_name"]).write_bytes(data)
        conn.execute("UPDATE documents SET size = ?, checksum = ? WHERE id = ?",
                     (len(data), hashlib.sha256(data).hexdigest(), row["id"]))
    if purge:
        for entry in root.iterdir():
            if entry.is_file() and entry.name not in referenced:
                try:
                    entry.unlink()
                except OSError:
                    pass


def new_stored_name() -> str:
    return "doc-" + secrets.token_hex(12)


def stored_path(library_dir: str, stored_name: str) -> str:
    return os.path.join(library_dir, stored_name)
