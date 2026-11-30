"""Reader for the execution audit trail.

The container image replaces ``whoami``, ``id``, ``hostname``, ``uname`` and
``sleep`` with small wrappers (see ``shims/``) that append one line per call to
``$LAB_AUDIT_LOG`` before running the real program::

    <epoch seconds> TAB <command> TAB <$LAB_AUDIT_CTX> TAB <arguments>

``LAB_AUDIT_CTX`` is the agent's request id, set for every process the agent
starts and inherited by anything those processes run - including commands an
attacker injects. That is what lets validation observe *behaviour* (a command
really ran inside a given request) instead of matching payload strings.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AuditEntry:
    ts: int
    command: str
    ctx: str
    args: str

    @property
    def argv(self) -> list[str]:
        return self.args.split()


def read_audit(path: Path) -> list[AuditEntry]:
    try:
        raw = path.read_text("utf-8", "replace")
    except FileNotFoundError:
        return []
    entries: list[AuditEntry] = []
    for line in raw.splitlines():
        parts = line.split("\t", 3)
        if len(parts) < 3:
            continue
        while len(parts) < 4:
            parts.append("")
        try:
            ts = int(parts[0])
        except ValueError:
            ts = 0
        entries.append(AuditEntry(ts, parts[1].strip(), parts[2].strip(), parts[3]))
    return entries


def numeric_args(entry: AuditEntry) -> list[float]:
    values = []
    for token in entry.argv:
        try:
            values.append(float(token.rstrip("smhd") or "x"))
        except ValueError:
            continue
    return values
