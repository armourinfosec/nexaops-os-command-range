"""Runtime configuration for NexaOps, read from the environment."""
from __future__ import annotations

import os
import secrets
from pathlib import Path

APP_VERSION = "4.2.1"
APP_BUILD = "2026.11.3"

# Agent identifiers used throughout the application.  The URL of each agent
# comes from AGENT_<NAME>_URL; an empty value means "not deployed".
AGENTS = {
    "diag": "Core diagnostics probe",
    "edge": "Branch edge probe",
    "win": "Windows site probe",
    "dns": "DNS resolver service",
    "monitor": "Availability monitor",
    "report": "Report engine",
    "media": "Media processing service",
    "convert": "Document conversion service",
    "backup": "Backup agent",
    "logproc": "Log processing service",
    "jobs": "Network audit service",
    "maint": "Maintenance agent",
    "logsearch": "Log search service",
    # Workers behind the Automation API (REST), the monitoring-agent SOAP services and the ops console GraphQL.
    "apiping": "Automation API diagnostics probe",
    "apireport": "Automation API report service",
    "apifiles": "Automation API file intake",
    "apitrace": "Automation API traceroute probe",
    "apilogexport": "Automation API log export service",
    "apilogs": "Automation API log archive",
    "apiexport": "Automation API inventory export",
    "apichecks": "Synthetic check runner",
    "apibatch": "Automation API DNS lookup queue",
    "soapping": "Monitoring agent service (diagnostics)",
    "soaphistory": "Monitoring agent service (check history)",
    "soapconfig": "Monitoring agent service (configuration)",
    "soapauth": "Monitoring agent service (status)",
    "soapmaint": "Monitoring agent service (maintenance windows)",
    "soapbundle": "Monitoring agent service (bundles)",
    "soaphealth": "Monitoring agent service (service health)",
    "soapscripts": "Monitoring agent service (check scripts)",
    "gqldns": "Ops console resolver",
    "gqlexport": "Ops console inventory export",
    "gqlarchive": "Ops console archive service",
    "gqlports": "Ops console port checker",
    "gqlmaint": "Ops console maintenance queue",
    "gqlfiles": "Ops console log file index",
    "gqlfleet": "Fleet enrolment gateway",
    "gqlrunbook": "Ops console runbook renderer",
    # Very Hard and Insane API labs.
    "apitls": "Automation API TLS probe",
    "apimetrics": "Automation API metrics relay",
    "apirestore": "Automation API restore service",
    "apiimport": "Automation API host import",
    "apisched": "Automation API report scheduler",
    "apibanner": "Automation API login banner service",
    "apizone": "Automation API DNS zone import",
    "apibundle": "Automation API configuration bundles",
    "soaprotate": "Monitoring agent service (log rotation)",
    "soapalerts": "Monitoring agent service (alert rules)",
    "soapcron": "Monitoring agent service (scheduled checks)",
    "soapsnmp": "Monitoring agent service (SNMP reachability)",
    "soapfw": "Monitoring agent service (firmware staging)",
    "soappkg": "Monitoring agent service (package verification)",
    "soapsync": "Monitoring agent service (inventory sync)",
    "soapcatalog": "Monitoring agent service (backup catalog)",
    "gqlsmtp": "Ops console SMTP relay probe",
    "gqlcerts": "Ops console certificate store",
    "gqljobs": "Ops console job runner",
    "gqlresolve": "Ops console resolver test",
    "gqlfacts": "Ops console host facts import",
    "gqlexports": "Ops console export jobs",
    "gqlrelay": "Fleet relay queue",
    "gqltemplates": "Ops console configuration templates",
}

_DEFAULT_OFF = {"win"}


def agent_urls(preview: bool) -> dict[str, str]:
    urls = {}
    for name in AGENTS:
        default = "" if (preview or name in _DEFAULT_OFF) else f"http://agent-{name}:8700"
        urls[name] = os.environ.get(f"AGENT_{name.upper()}_URL", default).strip()
    return urls


def _secret_key(data_dir: Path) -> str:
    key = os.environ.get("WEB_SECRET_KEY", "").strip()
    if key:
        return key
    key_file = data_dir / ".web-secret-key"
    try:
        if key_file.exists():
            return key_file.read_text().strip()
        key = secrets.token_hex(32)
        key_file.write_text(key)
        os.chmod(key_file, 0o600)
        return key
    except OSError:
        return secrets.token_hex(32)


def load_config() -> dict:
    preview = os.environ.get("NEXAOPS_PREVIEW", "") == "1"
    database_path = Path(os.environ.get("DATABASE_PATH", "/data/nexaops.db"))
    library_dir = Path(os.environ.get("LIBRARY_DIR", str(database_path.parent / "library")))
    database_path.parent.mkdir(parents=True, exist_ok=True)
    library_dir.mkdir(parents=True, exist_ok=True)
    return {
        "PREVIEW": preview,
        "DATABASE_PATH": str(database_path),
        "LIBRARY_DIR": str(library_dir),
        "SECRET_KEY": _secret_key(database_path.parent),
        "AGENT_API_KEY": os.environ.get("AGENT_API_KEY", "nexaops-local-agent-key"),
        "LAB_CONTROL_TOKEN": os.environ.get("LAB_CONTROL_TOKEN", "nexaops-local-control-token"),
        "LAB_ACCOUNT_PASSWORD": os.environ.get("LAB_ACCOUNT_PASSWORD", "NexaOps!2026"),
        "AGENT_URLS": agent_urls(preview),
        "AGENT_TIMEOUT": float(os.environ.get("AGENT_TIMEOUT", "35")),
        "MAX_UPLOAD_BYTES": 2 * 1024 * 1024,
        "MAX_CONTENT_LENGTH": 3 * 1024 * 1024,
        "SESSION_COOKIE_NAME": "nexaops_session",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "PERMANENT_SESSION_LIFETIME": 8 * 3600,
    }
