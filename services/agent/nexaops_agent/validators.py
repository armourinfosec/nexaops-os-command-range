"""Input validation helpers used by the hardened (secure) implementations."""
from __future__ import annotations

import ipaddress
import re

from .errors import UserError

# RFC 1123 host name: dot-separated labels of letters, digits and inner hyphens.
HOSTNAME_RE = re.compile(
    r"(?=.{1,253}\.?$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?"
)


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_hostname(value: str) -> bool:
    return bool(HOSTNAME_RE.fullmatch(value))


def require_host(value: str, message: str = "Enter a valid host name or IP address.") -> str:
    """Allow only an IP address or an RFC 1123 host name (never a leading '-')."""
    value = (value or "").strip()
    if is_ip(value) or is_hostname(value):
        return value
    raise UserError(message)


def require_choice(value: str, allowed, message: str) -> str:
    if value not in allowed:
        raise UserError(message)
    return value
