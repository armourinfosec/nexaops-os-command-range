"""Monitoring-agent SOAP service: AgentConfig (worker: config-agent-01)."""
from __future__ import annotations

from ..common import call_worker, record
from . import Call, Service, SoapFault, required

MAX_BASE64 = 90 * 1024          # 64 KB of configuration once decoded

service = Service(
    name="AgentConfig",
    namespace="urn:nexaops:agent:config:v1",
    title="NexaOps Agent Configuration service (SOAP 1.1)",
    description=("Stages monitoring-agent configuration files for the next fleet rollout. UploadConfig takes "
                 "the file name and the file itself as base64Binary, and returns the staging checks; ListConfigs "
                 "lists the staged files."),
)


@service.operation("UploadConfig")
def upload_config(call: Call) -> dict:
    name = required(call, "fileName")
    content = "".join(call.text("content").split())      # base64Binary may be wrapped over several lines
    if not content:
        raise SoapFault("Client", "content is required (the file as base64Binary).")
    if len(content) > MAX_BASE64:
        raise SoapFault("Client", "Configuration files up to 64 KB are accepted.")
    result = call_worker("soapconfig", "config.upload", {"fileName": name, "content_b64": content}, user=call.user)
    record("soap.config.upload", name, f"{result.get('size', 0)} bytes")
    return {key: result[key] for key in ("fileName", "size", "sha256", "settings", "preview", "stagedBy",
                                         "stagedAt") if key in result}


@service.operation("ListConfigs")
def list_configs(call: Call) -> dict:
    result = call_worker("soapconfig", "config.list", {}, user=call.user)
    return {"files": result.get("files", [])}
