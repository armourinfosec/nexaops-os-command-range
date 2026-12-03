"""NexaOps APIs: the Automation API (REST), the legacy monitoring-agent integration (SOAP) and the ops console
GraphQL. Each is a package whose modules are discovered at start-up, one module per API feature."""
from __future__ import annotations

import importlib
import pkgutil

from flask import Flask

# Paths that authenticate with an API key instead of a browser session (no session cookie, no CSRF token).
API_PREFIXES = ("/api/", "/soap/", "/graphql")


def is_api_path(path: str) -> bool:
    return path == "/api" or path.startswith(API_PREFIXES)


def load_feature_modules(package_name: str, package_path) -> list[str]:
    """Import every module of an API package (its features register themselves on import)."""
    names = []
    for info in sorted(pkgutil.iter_modules(package_path), key=lambda m: m.name):
        if not info.name.startswith("_"):
            importlib.import_module(f"{package_name}.{info.name}")
            names.append(info.name)
    return names


def register(app: Flask) -> None:
    from . import graphql, rest, soap

    for module in (rest, soap, graphql):
        module.register(app)
