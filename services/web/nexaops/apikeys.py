"""Personal API keys for the Automation API, the legacy SOAP services and the ops console GraphQL.

Each user has one key, shown on Account → API access. It is derived from the deployment's secret key and the
user name, so it survives restarts and fixture restores without being stored anywhere.
"""
from __future__ import annotations

import hashlib
import hmac

from flask import current_app

from .db import query

PREFIX = "nxo_live_"


def api_key_for(username: str) -> str:
    secret = str(current_app.config["SECRET_KEY"]).encode()
    digest = hmac.new(secret, b"nexaops-api-key:" + username.lower().encode(), hashlib.sha256).hexdigest()
    return PREFIX + digest[:32]


def user_for_key(key: str):
    """The active user who owns `key`, or None."""
    key = (key or "").strip()
    if not key.startswith(PREFIX):
        return None
    for user in query("SELECT * FROM users WHERE status = 'active'"):
        if hmac.compare_digest(api_key_for(user["username"]), key):
            return user
    return None


def user_for_credentials(username: str, key: str):
    """A user name and its API key (the SOAP services' UsernameToken), or None."""
    user = query("SELECT * FROM users WHERE username = ? AND status = 'active'", ((username or "").strip(),), one=True)
    if user is None or not hmac.compare_digest(api_key_for(user["username"]), (key or "").strip()):
        return None
    return user
