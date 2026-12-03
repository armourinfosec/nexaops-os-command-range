"""Ops console GraphQL: configuration templates from the file library (worker: templates-gql-01).

``renderConfigTemplate(documentId, host)`` renders a template kept in the file library (Files, Operations or
Network folder) for one managed host: ``{{host}}``, ``{{fqdn}}`` and ``{{site}}`` are filled in. The configuration
agents call it before they roll a file out; the console pages do not use it.
"""
from __future__ import annotations

from graphql import GraphQLArgument, GraphQLError, GraphQLField, GraphQLID, GraphQLInt, GraphQLNonNull, GraphQLObjectType, GraphQLString

from ... import library
from ...db import query
from ..common import record
from . import CONSOLE, worker

TEMPLATE_FOLDERS = ("Operations", "Network")
MAX_TEMPLATE = 64 * 1024

ConfigRendering = GraphQLObjectType("ConfigRendering", {
    "documentId": GraphQLField(GraphQLNonNull(GraphQLID), description="The template's document in the file library."),
    "template": GraphQLField(GraphQLString, description="The template's file name in the library."),
    "host": GraphQLField(GraphQLString),
    "output": GraphQLField(GraphQLString, description="The rendered file, or the renderer's messages."),
    "exitCode": GraphQLField(GraphQLInt, description="0 when the template was rendered."),
    "renderedAt": GraphQLField(GraphQLString, description="UTC, ISO 8601."),
}, description="A configuration template rendered for one host.")


def _render(_root, info, documentId: str, host: str):  # noqa: N803 - GraphQL argument name
    try:
        doc = library.get(int(str(documentId).strip()))
    except ValueError:
        doc = None
    if doc is None or doc["folder"] not in TEMPLATE_FOLDERS:
        raise GraphQLError("Unknown template: templates are documents in the Operations or Network folder of the "
                           "file library.")
    row = query("SELECT h.hostname, h.fqdn, s.code AS site FROM hosts h JOIN sites s ON s.id = h.site_id "
                "WHERE lower(h.hostname) = lower(?) OR lower(h.fqdn) = lower(?)", (host.strip(), host.strip()), one=True)
    if row is None:
        raise GraphQLError("Unknown host.")
    data = library.read(doc)
    if len(data) > MAX_TEMPLATE:
        raise GraphQLError("Templates are limited to 64 KB.")
    try:
        content = data.decode("utf-8")
    except UnicodeDecodeError:
        raise GraphQLError("The document is not a text template.") from None
    result = worker(info, "gqltemplates", "templates.render",
                    {"documentId": str(doc["id"]), "name": doc["name"], "content": content,
                     "host": row["hostname"], "fqdn": row["fqdn"], "site": row["site"]})
    record("graphql.config-template.render", f"{doc['folder']}/{doc['name']}"[:200], row["hostname"])
    return {"documentId": doc["id"], "template": result.get("template", doc["name"]), "host": row["hostname"],
            "output": result.get("output", ""), "exitCode": result.get("exitCode"),
            "renderedAt": result.get("renderedAt")}


CONSOLE.query["renderConfigTemplate"] = GraphQLField(
    ConfigRendering,
    args={"documentId": GraphQLArgument(GraphQLNonNull(GraphQLID),
                                        description="The template's document number in the file library (Files)."),
          "host": GraphQLArgument(GraphQLNonNull(GraphQLString), description="Managed host name or FQDN.")},
    resolve=_render,
    description=("Render a configuration template for a managed host. Templates come from the file library "
                 "(Files → Operations or Network): upload them there, as .tmpl or .conf files with {{host}}, "
                 "{{fqdn}} and {{site}} placeholders."))
