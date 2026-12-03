"""Runtime configuration for OpsRange Academy (environment variables only)."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

_PKG_DIR = Path(__file__).resolve().parent
# services/academy/academy -> app/
_REPO_ROOT = _PKG_DIR.parent.parent.parent


def _first_existing(*candidates: Path) -> Path:
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[0]


def agent_env_name(agent_service: str) -> str:
    """agent-diag -> AGENT_DIAG_URL, agent-logsearch -> AGENT_LOGSEARCH_URL."""
    suffix = agent_service.removeprefix("agent-").replace("-", "_").upper()
    return f"AGENT_{suffix}_URL"


@dataclass
class Settings:
    secret_key: str
    database_path: Path
    labs_dir: Path
    agent_source_dir: Path
    control_token: str
    web_internal_url: str
    public_app_url: str
    account_password: str
    public_academy_url: str = "http://localhost:8490"
    solve_watcher: bool = True
    agent_timeout: float = 4.0
    reset_timeout: float = 20.0
    overrides: dict = field(default_factory=dict)

    def agent_url(self, agent_service: str) -> str:
        """Base URL of an agent service; empty string means "not deployed"."""
        if agent_service in self.overrides:
            return self.overrides[agent_service]
        name = agent_env_name(agent_service)
        if name in os.environ:
            return os.environ[name].strip().rstrip("/")
        if agent_service in ("agent-win", "agent-soapwin"):
            # Windows containers cannot run on a Linux Docker host.
            return ""
        return f"http://{agent_service}:8700"


def load_settings(**overrides) -> Settings:
    env = os.environ
    database = Path(env.get("DATABASE_PATH", "/data/academy.db"))
    labs_dir = Path(env["LABS_DIR"]) if env.get("LABS_DIR") else _first_existing(
        Path("/srv/labs"), _REPO_ROOT / "labs")
    agent_src = Path(env["AGENT_SOURCE_DIR"]) if env.get("AGENT_SOURCE_DIR") else _first_existing(
        Path("/srv/agent-src"), _REPO_ROOT / "services" / "agent" / "nexaops_agent" / "labs")
    settings = Settings(
        secret_key=env.get("ACADEMY_SECRET_KEY") or env.get("SECRET_KEY") or secrets.token_hex(32),
        database_path=database,
        labs_dir=labs_dir,
        agent_source_dir=agent_src,
        control_token=env.get("LAB_CONTROL_TOKEN", "nexaops-local-control-token"),
        web_internal_url=env.get("WEB_INTERNAL_URL", "http://web:8000").rstrip("/"),
        public_app_url=env.get("PUBLIC_APP_URL", "http://localhost:8480").rstrip("/"),
        account_password=env.get("LAB_ACCOUNT_PASSWORD", "NexaOps!2026"),
        public_academy_url=env.get("PUBLIC_ACADEMY_URL", "http://localhost:8490").rstrip("/"),
        solve_watcher=env.get("SOLVE_WATCHER", "1") != "0",
        agent_timeout=float(env.get("AGENT_TIMEOUT", "4")),
    )
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings
