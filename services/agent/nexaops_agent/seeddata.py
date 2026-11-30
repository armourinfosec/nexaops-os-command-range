"""Synthetic NexaOps data used to seed worker workspaces.

Everything here is fictional and generated deterministically, so every reset
produces the same realistic-looking files.
"""
from __future__ import annotations

import csv
import random
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

DOMAIN = "nexaops.internal"

SITES = {
    "FRA1": "Frankfurt data centre",
    "DFW1": "Dallas data centre",
    "LON-HQ": "London headquarters",
    "PNQ-BR": "Pune branch office",
}

# hostname, site, role, operating system, environment, owner team, reachable
HOSTS = [
    ("app-01", "FRA1", "Application server", "Ubuntu 22.04 LTS", "production", "Platform Engineering", True),
    ("app-02", "FRA1", "Application server", "Ubuntu 22.04 LTS", "production", "Platform Engineering", True),
    ("app-03", "DFW1", "Application server", "Ubuntu 22.04 LTS", "production", "Platform Engineering", True),
    ("app-04", "DFW1", "Application server", "Ubuntu 22.04 LTS", "staging", "Platform Engineering", False),
    ("web-01", "FRA1", "Web front end (nginx)", "Debian 12", "production", "Web Operations", True),
    ("web-02", "DFW1", "Web front end (nginx)", "Debian 12", "production", "Web Operations", True),
    ("db-01", "FRA1", "PostgreSQL primary", "Rocky Linux 9", "production", "Data Platform", True),
    ("db-02", "DFW1", "PostgreSQL replica", "Rocky Linux 9", "production", "Data Platform", True),
    ("db-03", "FRA1", "PostgreSQL (decommissioning)", "CentOS 7", "production", "Data Platform", False),
    ("cache-01", "FRA1", "Redis cache", "Debian 12", "production", "Platform Engineering", True),
    ("mq-01", "FRA1", "RabbitMQ broker", "Ubuntu 22.04 LTS", "production", "Platform Engineering", True),
    ("files-01", "LON-HQ", "File server (Samba)", "Ubuntu 22.04 LTS", "production", "Workplace IT", True),
    ("backup-01", "DFW1", "Backup repository", "Debian 12", "production", "Infrastructure", True),
    ("mon-01", "FRA1", "Monitoring (Prometheus)", "Ubuntu 24.04 LTS", "production", "Infrastructure", True),
    ("ldap-01", "LON-HQ", "Directory (OpenLDAP)", "Rocky Linux 9", "production", "Identity & Access", True),
    ("mail-01", "LON-HQ", "Mail relay (Postfix)", "Debian 12", "production", "Workplace IT", True),
    ("vpn-01", "LON-HQ", "VPN gateway", "pfSense 2.7", "production", "Network Engineering", True),
    ("build-01", "FRA1", "CI build runner", "Ubuntu 24.04 LTS", "development", "Developer Experience", True),
    ("fw-01", "FRA1", "Perimeter firewall", "FortiOS 7.4", "production", "Network Engineering", True),
    ("win-ad-01", "LON-HQ", "Active Directory domain controller", "Windows Server 2022", "production", "Identity & Access", True),
    ("win-fs-01", "LON-HQ", "Windows file server", "Windows Server 2022", "production", "Workplace IT", True),
    ("edge-gw-pnq", "PNQ-BR", "Branch edge gateway", "Alpine Linux 3.22", "production", "Network Engineering", True),
    ("legacy-erp-01", "DFW1", "Legacy ERP", "CentOS 7", "production", "Finance Systems", False),
    ("print-01", "LON-HQ", "Print server", "Windows Server 2016", "production", "Workplace IT", False),
]

STAFF = ["dana.whitfield", "marcus.chen", "priya.nair", "sam.okafor", "elena.rossi",
         "tom.becker", "aisha.rahman", "lukas.meyer", "grace.liu", "oliver.grant"]

PERIOD_START = date(2026, 9, 1)
PERIOD_END = date(2026, 11, 30)


def fqdn(name: str) -> str:
    return f"{name}.{DOMAIN}"


def _days():
    day = PERIOD_START
    while day <= PERIOD_END:
        yield day
        day += timedelta(days=1)


# ---------------------------------------------------------------- report data
def write_report_data(data_dir: Path) -> None:
    rng = random.Random(20261130)
    data_dir.mkdir(parents=True, exist_ok=True)

    with open(data_dir / "inventory.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["hostname", "site", "role", "os", "environment", "owner"])
        for name, site, role, os_name, env, owner, _ in HOSTS:
            w.writerow([fqdn(name), site, role, os_name, env, owner])

    with open(data_dir / "availability.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["date", "hostname", "site", "uptime_pct", "avg_latency_ms", "checks"])
        for day in _days():
            for name, site, *_rest, reachable in HOSTS:
                base = 99.95 if reachable else 97.2
                outage = rng.random() < 0.03
                uptime = base - (rng.uniform(0.5, 6.0) if outage else rng.uniform(0, 0.08))
                latency = rng.uniform(0.4, 3.5) if site in ("FRA1", "LON-HQ") else rng.uniform(18, 140)
                w.writerow([day.isoformat(), fqdn(name), site, f"{max(uptime, 80):.2f}",
                            f"{latency:.1f}", 288])

    titles = [
        "Disk usage above 90% on /var", "Replication lag above threshold", "TLS certificate expires in 14 days",
        "Packet loss on uplink", "Service restart loop (nexaops-api)", "Backup job exceeded window",
        "Authentication failures spike", "Memory pressure (OOM killer invoked)", "NTP drift above 500 ms",
        "Queue depth above 10k messages", "VPN tunnel flapping", "Host unreachable",
    ]
    with open(data_dir / "incidents.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "opened", "severity", "hostname", "title", "status", "resolved", "assignee"])
        day = PERIOD_START
        n = 1
        while day <= PERIOD_END:
            if rng.random() < 0.45:
                host = rng.choice(HOSTS)
                sev = rng.choices(["critical", "major", "minor", "warning"], [1, 3, 5, 6])[0]
                opened = datetime(day.year, day.month, day.day, rng.randrange(24), rng.randrange(60))
                resolved = opened + timedelta(minutes=rng.randrange(12, 900))
                status = "resolved" if day < PERIOD_END - timedelta(days=3) else rng.choice(["open", "resolved"])
                w.writerow([f"INC-{20260000 + n}", opened.strftime("%Y-%m-%d %H:%M"), sev, fqdn(host[0]),
                            rng.choice(titles), status,
                            resolved.strftime("%Y-%m-%d %H:%M") if status == "resolved" else "",
                            rng.choice(STAFF)])
                n += 1
            day += timedelta(days=1)

    with open(data_dir / "capacity.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["date", "hostname", "cpu_pct", "mem_pct", "disk_pct"])
        for name, *_ in HOSTS:
            cpu, mem, disk = rng.uniform(10, 50), rng.uniform(30, 70), rng.uniform(25, 70)
            for day in _days():
                if day.weekday() != 0:
                    continue
                cpu = min(98, max(3, cpu + rng.uniform(-6, 7)))
                mem = min(97, max(10, mem + rng.uniform(-4, 5)))
                disk = min(99, max(5, disk + rng.uniform(-1, 2.2)))
                w.writerow([day.isoformat(), fqdn(name), f"{cpu:.1f}", f"{mem:.1f}", f"{disk:.1f}"])


# ----------------------------------------------------------------------- logs
LOG_SOURCES = ("application", "auth", "network", "backup")


def _stamp(base: datetime, offset_s: int) -> datetime:
    return base + timedelta(seconds=offset_s)


def _application_line(rng, ts):
    level = rng.choices(["INFO", "WARN", "ERROR", "DEBUG"], [70, 12, 6, 12])[0]
    svc = rng.choice(["nexaops-api", "nexaops-worker", "nexaops-scheduler", "inventory-sync"])
    pid = rng.randrange(1200, 9800)
    msgs = {
        "INFO": [f"GET /api/v2/hosts 200 {rng.randrange(4, 90)}ms user={rng.choice(STAFF)}",
                 f"POST /api/v2/diagnostics 202 {rng.randrange(20, 400)}ms user={rng.choice(STAFF)}",
                 f"job port-audit run={rng.randrange(1000, 9999)} completed in {rng.randrange(2, 40)}s",
                 f"inventory sync finished: {rng.randrange(20, 26)} hosts, {rng.randrange(0, 3)} changed",
                 "cache warmed: 412 entries", "report RPT queued for generation"],
        "WARN": [f"slow query {rng.randrange(800, 4000)}ms on hosts_status_view",
                 f"retrying agent call to {fqdn(rng.choice(HOSTS)[0])} (attempt 2/3)",
                 "session store latency above 250 ms", "deprecated API v1 call from 10.20.4.31"],
        "ERROR": [f"agent timeout after 30000ms host={fqdn(rng.choice(HOSTS)[0])}",
                  "failed to deliver notification: SMTP 451 4.7.1 try again later",
                  "database connection reset by peer (pool=primary)",
                  f"report generation failed: missing data for {rng.choice(['capacity', 'incidents'])}"],
        "DEBUG": ["scheduler tick: 3 jobs due", "health probe ok", "refreshing feature flags"],
    }
    return f"{ts.strftime('%Y-%m-%dT%H:%M:%S')}.{rng.randrange(1000):03d}Z {level:<5} {svc}[{pid}]: {rng.choice(msgs[level])}"


def _auth_line(rng, ts):
    host = rng.choice(HOSTS)[0]
    ip = f"10.20.{rng.randrange(1, 9)}.{rng.randrange(2, 250)}"
    user = rng.choice(STAFF + ["deploy", "backup", "root", "admin", "oracle", "test"])
    pick = rng.random()
    if pick < 0.55:
        msg = f"sshd[{rng.randrange(1000, 60000)}]: Accepted publickey for {user} from {ip} port {rng.randrange(40000, 65000)} ssh2"
    elif pick < 0.8:
        msg = f"sshd[{rng.randrange(1000, 60000)}]: Failed password for invalid user {user} from 203.0.113.{rng.randrange(2, 250)} port {rng.randrange(40000, 65000)} ssh2"
    elif pick < 0.9:
        msg = f"sudo: {rng.choice(STAFF)} : TTY=pts/0 ; PWD=/home/{rng.choice(STAFF)} ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx"
    else:
        msg = f"nexaops-web: login denied for {user} (account locked) from {ip}"
    return f"{ts.strftime('%b %d %H:%M:%S')} {host} {msg}"


def _network_line(rng, ts):
    dev = rng.choice(["fw-01", "vpn-01", "edge-gw-pnq", "core-sw-01", "core-sw-02"])
    pick = rng.random()
    if pick < 0.35:
        msg = f"%LINK-3-UPDOWN: Interface Gi1/0/{rng.randrange(1, 48)}, changed state to {rng.choice(['up', 'down'])}"
    elif pick < 0.65:
        msg = (f"action=deny proto=tcp src=198.51.100.{rng.randrange(2, 250)} dst=10.20.1.{rng.randrange(2, 60)} "
               f"dport={rng.choice([22, 23, 445, 3389, 5432])} policy=perimeter-default")
    elif pick < 0.85:
        msg = f"IPsec SA established peer=pnq-branch rekey={rng.randrange(1, 9)}"
    else:
        msg = f"WARNING packet loss {rng.randrange(2, 30)}% on uplink wan1 (latency {rng.randrange(40, 300)} ms)"
    return f"{ts.strftime('%Y-%m-%dT%H:%M:%SZ')} {dev} {msg}"


def _backup_line(rng, ts):
    job = rng.choice(["operations-share", "finance-share", "db-01-nightly", "config-snapshots"])
    pick = rng.random()
    if pick < 0.6:
        msg = f"job={job} status=completed files={rng.randrange(40, 5000)} size={rng.randrange(1, 900)}MB duration={rng.randrange(20, 1800)}s"
    elif pick < 0.8:
        msg = f"job={job} status=started target=backup-01.{DOMAIN}:/srv/repo"
    elif pick < 0.93:
        msg = f"job={job} status=warning skipped={rng.randrange(1, 9)} reason=file changed during read"
    else:
        msg = f"job={job} status=failed error=timeout contacting repository"
    return f"{ts.strftime('%Y-%m-%d %H:%M:%S')} backupd: {msg}"


_GENERATORS = {
    "application": _application_line,
    "auth": _auth_line,
    "network": _network_line,
    "backup": _backup_line,
}


def write_logs(log_dir: Path, lines: int = 420) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    base = datetime(2026, 11, 28, 0, 0, tzinfo=timezone.utc)
    for index, source in enumerate(LOG_SOURCES):
        rng = random.Random(1000 + index)
        offset = 0
        out = []
        for _ in range(lines):
            offset += rng.randrange(20, 400)
            out.append(_GENERATORS[source](rng, _stamp(base, offset)))
        (log_dir / f"{source}.log").write_text("\n".join(out) + "\n")


SERVICE_LOGS = {
    "nginx": ["access.log", "error.log"],
    "postgresql": ["postgresql.log"],
    "rabbitmq": ["rabbit.log"],
    "nexaops-api": ["api.log"],
    "sshd": ["auth.log"],
}


def write_service_logs(root: Path) -> None:
    rng = random.Random(77)
    base = datetime(2026, 11, 29, 6, 0, tzinfo=timezone.utc)
    for service, files in SERVICE_LOGS.items():
        folder = root / service
        folder.mkdir(parents=True, exist_ok=True)
        for name in files:
            lines = []
            for i in range(60):
                ts = base + timedelta(seconds=i * rng.randrange(30, 120))
                if service == "nginx" and name == "access.log":
                    lines.append(f'10.20.{rng.randrange(1, 9)}.{rng.randrange(2, 250)} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S +0000")}] '
                                 f'"GET /api/v2/{rng.choice(["hosts", "alerts", "reports"])} HTTP/1.1" {rng.choice([200, 200, 200, 304, 404, 502])} {rng.randrange(200, 9000)}')
                else:
                    lines.append(_application_line(rng, ts) if service != "sshd" else _auth_line(rng, ts))
            (folder / name).write_text("\n".join(lines) + "\n")
            for generation in (1, 2):
                (folder / f"{name}.{generation}").write_text(f"# rotated {generation} day(s) ago\n" + "\n".join(lines[:20]) + "\n")
