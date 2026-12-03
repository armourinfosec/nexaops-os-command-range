"""NexaOps Automation API (REST) — framework.

Features live in the modules of this package and register their routes with :func:`route`, which also writes
their entry in the OpenAPI document of their version (``/api/openapi.json`` for v2, ``/api/v1/openapi.json`` for
the retired v1). The framework:

* authenticates with the caller's API key (``Authorization: Bearer`` or ``X-API-Key``);
* reads the request body in the content types a route accepts (JSON, form, XML or raw bytes);
* validates JSON bodies against the route's OpenAPI schema when the request uses the route's documented method,
  as the API gateway policy this API replaced did;
* honours ``X-HTTP-Method-Override`` on POST for clients behind proxies that only pass GET and POST;
* answers errors as JSON.
"""
from __future__ import annotations

import functools
import re
import xml.etree.ElementTree as StdET
from typing import Any, Callable

from defusedxml import ElementTree as SafeET
from flask import Blueprint, Flask, g, jsonify, request

from .. import load_feature_modules
from ..common import AgentError, authenticate_key

bp = Blueprint("api", __name__, url_prefix="/api")

API_VERSION = "2.4.0"
SPECS: dict[str, dict] = {
    "v2": {
        "openapi": "3.0.3",
        "info": {
            "title": "NexaOps Automation API",
            "version": API_VERSION,
            "description": (
                "Automate NexaOps from scripts and CI pipelines: diagnostics, reports, files, logs, backups and "
                "monitoring. Authenticate with your personal API key from Account → API access, sent as "
                "`Authorization: Bearer <key>`. Version 1 of this API was retired on 2025-06-30; its "
                "reference stays at /api/v1/openapi.json for clients that still migrate."),
        },
        "servers": [{"url": "/api"}],
        "components": {"securitySchemes": {"apiKey": {"type": "http", "scheme": "bearer",
                                                      "bearerFormat": "nxo_live_…"}}},
        "security": [{"apiKey": []}],
        "paths": {},
    },
    "v1": {
        "openapi": "3.0.3",
        "info": {"title": "NexaOps Automation API (v1, retired)", "version": "1.9.2",
                 "description": "Retired on 2025-06-30. Migrate to v2 (/api/openapi.json)."},
        "servers": [{"url": "/api"}],
        "components": {"securitySchemes": {"apiKey": {"type": "apiKey", "in": "header", "name": "X-API-Key"}}},
        "security": [{"apiKey": []}],
        "paths": {},
    },
}

JSON_TYPES = ("application/json",)
FORM_TYPES = ("application/x-www-form-urlencoded", "multipart/form-data")
XML_TYPES = ("application/xml", "text/xml")
RAW_TYPES = ("application/octet-stream",)
OVERRIDABLE = ("PUT", "PATCH", "DELETE")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, details: list | None = None):
        super().__init__(message)
        self.status, self.code, self.message, self.details = status, code, message, details or []


def error(status: int, code: str, message: str, details: list | None = None):
    body: dict[str, Any] = {"error": {"code": code, "message": message}}
    if details:
        body["error"]["details"] = details
    response = jsonify(body)
    response.status_code = status
    if status == 401:
        response.headers["WWW-Authenticate"] = 'Bearer realm="NexaOps Automation API"'
    return response


def worker_error(exc: AgentError):
    """How a worker's answer reaches the API caller."""
    if exc.kind == "rejected":
        return error(400, "invalid_request", exc.message)
    if exc.kind == "unavailable":
        return error(503, "service_unavailable", exc.message)
    return error(502, "upstream_error", exc.message)


# ------------------------------------------------------------------------------------------------ bodies
def media_type() -> str:
    return (request.mimetype or "").lower()


def _xml_to_dict(element) -> Any:
    children = list(element)
    if not children:
        return (element.text or "").strip()
    out: dict[str, Any] = {}
    for child in children:
        tag = child.tag.rsplit("}", 1)[-1]
        value = _xml_to_dict(child)
        if tag in out:
            out[tag] = out[tag] if isinstance(out[tag], list) else [out[tag]]
            out[tag].append(value)
        else:
            out[tag] = value
    return out


def read_body(content_types: tuple[str, ...]):
    """The request body as the route accepts it: a dict (JSON object, form, XML) or bytes (raw)."""
    kind = media_type()
    if kind not in content_types:
        raise ApiError(415, "unsupported_media_type",
                       f"Send the body as {' or '.join(content_types)}.")
    if kind in JSON_TYPES:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ApiError(400, "invalid_json", "The body must be a JSON object.")
        return data
    if kind in FORM_TYPES:
        return {key: request.form.get(key) for key in request.form}
    if kind in XML_TYPES:
        try:
            root = SafeET.fromstring(request.get_data(), forbid_dtd=True)
        except (SafeET.ParseError, StdET.ParseError, ValueError) as exc:
            raise ApiError(400, "invalid_xml", f"The XML body could not be read: {exc}") from None
        data = _xml_to_dict(root)
        return data if isinstance(data, dict) else {}
    return request.get_data()


# ------------------------------------------------------------------------------------------------ validation
def validate(schema: dict, value: Any, path: str = "body") -> list[str]:
    """The subset of JSON Schema the API's documents use: type, required, properties, items, enum,
    pattern, minLength/maxLength, minimum/maximum, additionalProperties."""
    problems: list[str] = []
    kind = schema.get("type")
    types = {"object": dict, "array": list, "string": str, "boolean": bool}
    if kind == "integer":
        ok = isinstance(value, int) and not isinstance(value, bool)
    elif kind == "number":
        ok = isinstance(value, (int, float)) and not isinstance(value, bool)
    else:
        ok = kind is None or isinstance(value, types[kind])
    if not ok:
        return [f"{path} must be of type {kind}"]
    if "enum" in schema and value not in schema["enum"]:
        problems.append(f"{path} must be one of {', '.join(map(str, schema['enum']))}")
    if isinstance(value, str):
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            problems.append(f"{path} does not match {schema['pattern']}")
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", 1 << 30):
            problems.append(f"{path} has an invalid length")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value < schema.get("minimum", float("-inf")) or value > schema.get("maximum", float("inf")):
            problems.append(f"{path} is out of range")
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                problems.append(f"{path}.{key} is required")
        props = schema.get("properties", {})
        for key, item in value.items():
            if key in props:
                problems += validate(props[key], item, f"{path}.{key}")
            elif schema.get("additionalProperties") is False:
                problems.append(f"{path}.{key} is not allowed")
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            problems += validate(schema["items"], item, f"{path}[{index}]")
    return problems


def wire_method() -> str:
    """The method the client sent, before any X-HTTP-Method-Override."""
    return request.environ.get("nexaops.wire_method", request.method)


# ------------------------------------------------------------------------------------------------ routes
def route(rule: str, methods: list[str], *, summary: str, tags: list[str], description: str = "",
          parameters: list[dict] | None = None, body: dict | None = None, responses: dict | None = None,
          deprecated: bool = False, documented: bool = True, public: bool = False, spec: str | None = None):
    """Register an API route and document it.

    ``rule`` is relative to /api (``/v2/diagnostics/ping/<target>``). ``body`` describes the request body:
    ``{"schema": {...}, "content_types": ("application/json",), "required": True}``; raw bodies use
    ``{"content_types": ("application/octet-stream",)}``. The view receives the parsed body as ``g.api_body``.
    """
    version = spec or rule.strip("/").split("/", 1)[0]

    def decorator(view: Callable):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            if not public and authenticate_key() is None:
                return error(401, "unauthorized", "Send your NexaOps API key as `Authorization: Bearer <key>`.")
            try:
                g.api_body = None
                if body is not None and (request.content_length or request.mimetype):
                    g.api_body = read_body(tuple(body.get("content_types", JSON_TYPES)))
                    schema = body.get("schema")
                    # The documented schema describes JSON bodies sent with the documented method.
                    if schema and media_type() in JSON_TYPES and wire_method() == request.method:
                        problems = validate(schema, g.api_body)
                        if problems:
                            return error(422, "validation_failed", "The request body is not valid.", problems)
                elif body is not None and body.get("required", True):
                    raise ApiError(400, "missing_body", "This operation needs a request body.")
                return view(*args, **kwargs)
            except ApiError as exc:
                return error(exc.status, exc.code, exc.message, exc.details)
            except AgentError as exc:
                return worker_error(exc)

        endpoint = f"{version}_{view.__name__}"
        bp.add_url_rule(rule, endpoint=endpoint, view_func=wrapped, methods=methods)
        if documented:
            _document(version, rule, methods, summary, tags, description, parameters, body, responses,
                      deprecated, public, endpoint)
        return wrapped

    return decorator


def _openapi_path(rule: str) -> str:
    return re.sub(r"<(?:[a-z]+:)?([a-zA-Z_]+)>", r"{\1}", rule)


def _document(version, rule, methods, summary, tags, description, parameters, body, responses, deprecated,
              public, endpoint):
    item = SPECS[version]["paths"].setdefault(_openapi_path(rule), {})
    for method in methods:
        operation: dict[str, Any] = {"operationId": endpoint, "summary": summary, "tags": tags,
                                     "responses": responses or {"200": {"description": "OK"}}}
        if description:
            operation["description"] = description
        if parameters:
            operation["parameters"] = parameters
        if body is not None:
            content = {}
            for ctype in body.get("content_types", JSON_TYPES):
                content[ctype] = {"schema": body["schema"]} if "schema" in body and ctype in JSON_TYPES else (
                    {"schema": {"type": "string", "format": "binary"}} if ctype in RAW_TYPES else {})
            operation["requestBody"] = {"required": body.get("required", True), "content": content}
        if deprecated:
            operation["deprecated"] = True
        if public:
            operation["security"] = []
        item[method.lower()] = operation


def path_param(name: str, description: str, example: str | None = None) -> dict:
    param = {"name": name, "in": "path", "required": True, "description": description, "schema": {"type": "string"}}
    if example is not None:
        param["example"] = example
    return param


def query_param(name: str, description: str, schema: dict | None = None, required: bool = False) -> dict:
    return {"name": name, "in": "query", "required": required, "description": description,
            "schema": schema or {"type": "string"}}


# ------------------------------------------------------------------------------------------------ base routes
@bp.get("/openapi.json")
def openapi_v2():
    return jsonify(SPECS["v2"])


@bp.get("/v1/openapi.json")
def openapi_v1():
    return jsonify(SPECS["v1"])


@bp.get("")
@bp.get("/")
def index():
    return jsonify({"name": "NexaOps Automation API", "version": API_VERSION, "current": "/api/v2",
                    "documentation": "/api/openapi.json", "authentication": "Authorization: Bearer <API key>"})


class MethodOverride:
    """POST + X-HTTP-Method-Override: PUT|PATCH|DELETE is routed as that method (Automation API only). The
    original method is kept in the WSGI environ as ``nexaops.wire_method``."""

    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        override = environ.get("HTTP_X_HTTP_METHOD_OVERRIDE", "").upper()
        if (environ.get("PATH_INFO", "").startswith("/api/") and environ.get("REQUEST_METHOD") == "POST"
                and override in OVERRIDABLE):
            environ["nexaops.wire_method"] = "POST"
            environ["REQUEST_METHOD"] = override
        return self.wsgi_app(environ, start_response)


def register(app: Flask) -> None:
    load_feature_modules(__name__, __path__)
    app.register_blueprint(bp)
    app.wsgi_app = MethodOverride(app.wsgi_app)
