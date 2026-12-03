"""NexaOps legacy monitoring-agent integration (SOAP) — framework.

Each service is a module of this package that creates a :class:`Service` with its operations and its WSDL
(``wsdl/<Service>.wsdl`` beside it; ``{address}`` in the file becomes the service's URL). The framework:

* serves ``GET /soap/<Service>?wsdl``;
* reads SOAP 1.1 (``text/xml`` + ``SOAPAction`` header) and SOAP 1.2 (``application/soap+xml; action=…``)
  envelopes with ``defusedxml``: no DTD, no entities, no external references; character references and CDATA
  sections are ordinary XML;
* authenticates the WS-Security ``UsernameToken`` (NexaOps user name, API key as the password);
* dispatches on the body element (or on the SOAP action, for services that work that way) and answers with a
  response element or a SOAP Fault of the envelope's version.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as StdET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from xml.sax.saxutils import escape

from defusedxml import DefusedXmlException
from defusedxml import ElementTree as SafeET
from flask import Blueprint, Flask, Response, abort, g, request

from .. import load_feature_modules
from ..common import AgentError
from ...apikeys import user_for_credentials

bp = Blueprint("soap", __name__, url_prefix="/soap")

SOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
SOAP12 = "http://www.w3.org/2003/05/soap-envelope"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
WSDL_DIR = Path(__file__).parent / "wsdl"

SERVICES: dict[str, "Service"] = {}


class SoapFault(Exception):
    """Raised by an operation. ``code`` is "Client" or "Server" (Sender / Receiver in SOAP 1.2)."""

    def __init__(self, code: str, message: str, detail: str = ""):
        super().__init__(message)
        self.code, self.message, self.detail = code, message, detail


@dataclass
class Call:
    """One SOAP request, as an operation sees it."""
    service: "Service"
    operation: str
    version: str                     # "1.1" or "1.2"
    action: str                      # SOAPAction (1.1) or the action parameter (1.2)
    body: object                     # the operation element (ElementTree)
    header: object | None
    security: dict                   # UsernameToken fields: username, password, nonce, created
    user: object = None

    def text(self, name: str, default: str = "") -> str:
        """Text of the first child element named `name` (any namespace)."""
        for child in self.body:
            if local(child.tag) == name:
                return child.text or ""
        return default

    def items(self, name: str) -> list[str]:
        """The item texts of an array parameter: <name><item>a</item><item>b</item></name>."""
        for child in self.body:
            if local(child.tag) == name:
                return [item.text or "" for item in child]
        return []


@dataclass
class Service:
    name: str
    namespace: str
    title: str
    description: str
    operations: dict[str, Callable[[Call], dict]] = field(default_factory=dict)
    dispatch: str = "body"            # "body": the body element names the operation; "action": SOAPAction does
    versions: tuple[str, ...] = ("1.1",)
    request_filter: Callable[[bytes], str | None] | None = None   # raw-body check; returns a reason to refuse

    def __post_init__(self):
        SERVICES[self.name] = self

    def operation(self, name: str):
        def decorator(func):
            self.operations[name] = func
            return func
        return decorator

    def action_for(self, operation: str) -> str:
        return f"{self.namespace}/{operation}"

    def wsdl(self) -> str:
        return (WSDL_DIR / f"{self.name}.wsdl").read_text(encoding="utf-8")


def local(tag) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _ns(tag) -> str:
    return tag[1:].split("}", 1)[0] if isinstance(tag, str) and tag.startswith("{") else ""


# ------------------------------------------------------------------------------------------------ responses
def _envelope(version: str, body_xml: str, extra_ns: str = "") -> str:
    env = SOAP12 if version == "1.2" else SOAP11
    return (f'<?xml version="1.0" encoding="utf-8"?>\n<soap:Envelope xmlns:soap="{env}"{extra_ns}>'
            f"<soap:Body>{body_xml}</soap:Body></soap:Envelope>")


def _reply(version: str, xml: str, status: int = 200) -> Response:
    ctype = "application/soap+xml; charset=utf-8" if version == "1.2" else "text/xml; charset=utf-8"
    return Response(xml, status=status, content_type=ctype)


def fault_response(version: str, code: str, message: str, detail: str = "") -> Response:
    detail_xml = escape(detail)
    if version == "1.2":
        value = {"Client": "soap:Sender", "Server": "soap:Receiver",
                 "VersionMismatch": "soap:VersionMismatch"}.get(code, "soap:Receiver")
        body = (f"<soap:Fault><soap:Code><soap:Value>{value}</soap:Value></soap:Code>"
                f'<soap:Reason><soap:Text xml:lang="en">{escape(message)}</soap:Text></soap:Reason>'
                + (f"<soap:Detail><message>{detail_xml}</message></soap:Detail>" if detail else "")
                + "</soap:Fault>")
    else:
        body = (f"<soap:Fault><faultcode>soap:{code}</faultcode><faultstring>{escape(message)}</faultstring>"
                + (f"<detail><message>{detail_xml}</message></detail>" if detail else "") + "</soap:Fault>")
    return _reply(version, _envelope(version, body), 500)


def _value_xml(name: str, value) -> str:
    if isinstance(value, (list, tuple)):
        return f"<{name}>" + "".join(_value_xml("item", v) for v in value) + f"</{name}>"
    if isinstance(value, dict):
        return f"<{name}>" + "".join(_value_xml(k, v) for k, v in value.items()) + f"</{name}>"
    if isinstance(value, bool):
        value = "true" if value else "false"
    return f"<{name}>{escape('' if value is None else str(value))}</{name}>"


def response_xml(service: Service, operation: str, version: str, fields: dict) -> Response:
    inner = "".join(_value_xml(k, v) for k, v in fields.items())
    body = f'<tns:{operation}Response xmlns:tns="{service.namespace}">{inner}</tns:{operation}Response>'
    return _reply(version, _envelope(version, body))


# ------------------------------------------------------------------------------------------------ requests
def _version_and_action() -> tuple[str, str]:
    mime = (request.mimetype or "").lower()
    if mime == "application/soap+xml":
        action = request.mimetype_params.get("action", "")
        return "1.2", action.strip('"')
    if mime == "text/xml":
        return "1.1", request.headers.get("SOAPAction", "").strip().strip('"')
    return "", ""


def _security(header) -> dict:
    out = {"username": "", "password": "", "nonce": "", "created": ""}
    if header is None:
        return out
    token = header.find(f"{{{WSSE}}}Security/{{{WSSE}}}UsernameToken")
    if token is None:
        return out
    for child in token:
        name = local(child.tag)
        if name == "Username":
            out["username"] = (child.text or "").strip()
        elif name == "Password":
            out["password"] = (child.text or "").strip()
        elif name == "Nonce":
            out["nonce"] = (child.text or "").strip()
        elif name == "Created" and _ns(child.tag) == WSU:
            out["created"] = (child.text or "").strip()
    return out


@bp.route("/<name>", methods=["GET", "POST"])
def endpoint(name: str):
    service = SERVICES.get(name)
    if service is None:
        abort(404)
    if request.method == "GET":
        if "wsdl" in {k.lower() for k in request.args}:
            address = request.host_url.rstrip("/") + f"/soap/{service.name}"
            return Response(service.wsdl().replace("{address}", escape(address)),
                            content_type="text/xml; charset=utf-8")
        return Response(f"{service.title}\n\n{service.description}\n\nWSDL: {request.base_url}?wsdl\n",
                        content_type="text/plain; charset=utf-8")

    version, action = _version_and_action()
    if not version:
        return fault_response("1.1", "Client",
                              "Send a SOAP 1.1 (text/xml) or SOAP 1.2 (application/soap+xml) envelope.")
    if version not in service.versions:
        return fault_response(version, "VersionMismatch",
                              f"{service.name} accepts SOAP {' and '.join(service.versions)} only.")
    raw = request.get_data()
    if service.request_filter is not None:
        reason = service.request_filter(raw)
        if reason:
            return fault_response(version, "Client", "The request was blocked by XML threat protection.", reason)
    try:
        root = SafeET.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException:
        return fault_response(version, "Client", "DTDs and entity declarations are not accepted.")
    except (SafeET.ParseError, StdET.ParseError, ValueError) as exc:
        return fault_response(version, "Client", f"The request is not well-formed XML: {exc}")
    expected_env = SOAP12 if version == "1.2" else SOAP11
    if local(root.tag) != "Envelope":
        return fault_response(version, "Client", "The request is not a SOAP envelope.")
    if _ns(root.tag) != expected_env:
        return fault_response(version, "VersionMismatch",
                              f"The envelope namespace does not match SOAP {version}.")
    header = root.find(f"{{{expected_env}}}Header")
    body = root.find(f"{{{expected_env}}}Body")
    if body is None or len(body) == 0:
        return fault_response(version, "Client", "The SOAP Body is empty.")
    element = body[0]

    if service.dispatch == "action":
        operation = next((op for op in service.operations
                          if action in (service.action_for(op), op)), "")
        if not operation:
            return fault_response(version, "Client",
                                  f"No operation is bound to SOAPAction '{action}'. See the WSDL.")
    else:
        operation = local(element.tag)
        if _ns(element.tag) != service.namespace:
            return fault_response(version, "Client",
                                  f"Unknown element {{{_ns(element.tag)}}}{operation}: the operations of "
                                  f"{service.name} are in the namespace {service.namespace}.")
        if operation not in service.operations:
            return fault_response(version, "Client", f"{service.name} has no operation {operation}.")

    call = Call(service, operation, version, action, element, header, _security(header))
    call.user = user_for_credentials(call.security["username"], call.security["password"])
    g.user = call.user
    if call.user is None:
        return fault_response(version, "Client", "Authentication failed: send a WS-Security UsernameToken with "
                              "your NexaOps user name and API key.")
    try:
        fields = service.operations[operation](call)
    except SoapFault as exc:
        return fault_response(version, exc.code, exc.message, exc.detail)
    except AgentError as exc:
        code = "Client" if exc.kind == "rejected" else "Server"
        return fault_response(version, code, exc.message)
    return response_xml(service, operation, version, fields or {})


def required(call: Call, name: str, pattern: str | None = None) -> str:
    """A required string parameter (a Client fault if it is missing)."""
    value = call.text(name).strip()
    if not value:
        raise SoapFault("Client", f"{name} is required.")
    if pattern and not re.fullmatch(pattern, value):
        raise SoapFault("Client", f"{name} is not valid.")
    return value


def register(app: Flask) -> None:
    load_feature_modules(__name__, __path__)
    app.register_blueprint(bp)
