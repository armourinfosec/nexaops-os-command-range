"""Ops console GraphQL: the TLS certificate store (worker: certs-gql-01).

``certificates`` lists the certificates of the internal services. ``uploadCertificate(file: Upload!, label)``
uploads a PEM certificate with a multipart request (the GraphQL multipart request specification: an
``operations`` field, a ``map`` field and the file part). Values given to ``uploadCertificate`` are screened for
shell characters before the store sees them (``_upload_screening``, a console request policy).
"""
from __future__ import annotations

import base64
import re

from graphql import GraphQLArgument, GraphQLError, GraphQLField, GraphQLList, GraphQLNonNull, GraphQLObjectType, GraphQLString

from ..common import record
from . import CONSOLE, Upload, string_arguments, worker

MAX_CERT = 64 * 1024
MAX_NAME = 100
SHELL_CHARACTERS = re.compile(r"[;&|$`'\"<>(){}\\\r\n]")
SCREENING_MESSAGE = ("Request screening: a value given to uploadCertificate contains a character that is not "
                     "allowed (; & | $ ` ' \" < > ( ) { } \\ or a line break).")
MULTIPART_MESSAGE = ("file must be a file part of a multipart/form-data request (GraphQL multipart request "
                     "specification: operations, map and the file part).")
NAME_MESSAGE = "The file must be a .crt or .pem certificate with a plain name of at most 100 characters."

Certificate = GraphQLObjectType("Certificate", {
    "name": GraphQLField(GraphQLNonNull(GraphQLString), description="The file name it was uploaded with."),
    "label": GraphQLField(GraphQLString, description="What the certificate is for."),
    "type": GraphQLField(GraphQLString, description="The file type the store detected."),
    "subject": GraphQLField(GraphQLString),
    "notAfter": GraphQLField(GraphQLString, description="Expiry (from the certificate)."),
    "fingerprint": GraphQLField(GraphQLString, description="SHA-256 fingerprint."),
    "uploadedBy": GraphQLField(GraphQLString),
    "uploadedAt": GraphQLField(GraphQLString, description="UTC, ISO 8601."),
}, description="A TLS certificate in the ops certificate store (certs-gql-01).")


def _certificate(item: dict) -> dict:
    return {"name": item.get("name", ""), "label": item.get("label"), "type": item.get("type"),
            "subject": item.get("subject"), "notAfter": item.get("not_after"), "fingerprint": item.get("fingerprint"),
            "uploadedBy": item.get("uploaded_by"), "uploadedAt": item.get("uploaded_at")}


def _certificates(_root, info):
    result = worker(info, "gqlcerts", "certs.list", {})
    return [_certificate(item) for item in result.get("certificates") or []]


def _upload(_root, info, file, label: str | None = None):
    if not isinstance(file, dict) or not isinstance(file.get("content"), bytes):
        raise GraphQLError(MULTIPART_MESSAGE)
    name, content = str(file.get("filename") or ""), file["content"]
    if not name.lower().endswith((".crt", ".pem")) or len(name) > MAX_NAME or "/" in name or "\\" in name:
        raise GraphQLError(NAME_MESSAGE)
    if len(content) > MAX_CERT:
        raise GraphQLError("A certificate file is at most 64 KB.")
    if not content.lstrip().startswith(b"-----BEGIN"):
        raise GraphQLError("The file is not PEM encoded (it must start with -----BEGIN).")
    result = worker(info, "gqlcerts", "certs.upload",
                    {"name": name, "label": label or "", "content_b64": base64.b64encode(content).decode()})
    record("graphql.certificate.upload", name, f"label={label or ''}")
    return _certificate(result)


def _upload_screening(operations: list[dict]) -> str | None:
    """Refuse shell characters in the values given to uploadCertificate, in every operation of the request."""
    for operation in operations:
        for value in string_arguments(operation["document"], operation["variables"], {"uploadCertificate"}):
            if SHELL_CHARACTERS.search(value):
                return SCREENING_MESSAGE
    return None


CONSOLE.policies.append(_upload_screening)

CONSOLE.query["certificates"] = GraphQLField(
    GraphQLNonNull(GraphQLList(GraphQLNonNull(Certificate))), resolve=_certificates,
    description="The certificates in the ops certificate store, newest first.")

CONSOLE.mutation["uploadCertificate"] = GraphQLField(
    GraphQLNonNull(Certificate),
    args={"file": GraphQLArgument(GraphQLNonNull(Upload),
                                  description="The PEM certificate (.crt or .pem), sent as a multipart file part."),
          "label": GraphQLArgument(GraphQLString, description="What the certificate is for (80 characters).")},
    resolve=_upload,
    description=("Upload a PEM certificate to the store. Send a multipart/form-data request: an operations field "
                 "(the query and variables, with the file variable set to null), a map field "
                 '({"0": ["variables.file"]}) and the file part 0.'))
