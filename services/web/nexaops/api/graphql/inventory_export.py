"""Ops console GraphQL: inventory exports (worker: export-gql-01).

``mutation exportInventory`` writes a site's server inventory as a CSV file for the CMDB sync; ``exportedFiles``
lists the files and ``exportedFile(name)`` returns one.
"""
from __future__ import annotations

from graphql import GraphQLArgument, GraphQLField, GraphQLInt, GraphQLList, GraphQLNonNull, GraphQLObjectType, GraphQLString

from ..common import record
from . import CONSOLE, worker

InventoryExport = GraphQLObjectType("InventoryExport", {
    "fileName": GraphQLField(GraphQLNonNull(GraphQLString), description="The file written in the export folder."),
    "site": GraphQLField(GraphQLNonNull(GraphQLString)),
    "rows": GraphQLField(GraphQLInt, description="Servers in the file."),
    "size": GraphQLField(GraphQLInt, description="File size in bytes."),
    "exportedAt": GraphQLField(GraphQLString),
}, description="An inventory export written for the CMDB sync.")

InventoryExportFile = GraphQLObjectType("InventoryExportFile", {
    "name": GraphQLField(GraphQLNonNull(GraphQLString)),
    "size": GraphQLField(GraphQLInt, description="File size in bytes."),
    "modified": GraphQLField(GraphQLString),
    "content": GraphQLField(GraphQLString, description="The file's text (exportedFile only)."),
}, description="A file in the inventory export folder.")


def _export_inventory(_root, info, site: str, fileName: str):  # noqa: N803 - GraphQL argument name
    result = worker(info, "gqlexport", "inventory.export", {"site": site, "fileName": fileName})
    record("graphql.inventory.export", fileName, f"site={site}")
    return {"fileName": result.get("fileName", fileName), "site": result.get("site", site), "rows": result.get("rows"),
            "size": result.get("size"), "exportedAt": result.get("exported_at")}


def _exported_files(_root, info):
    return worker(info, "gqlexport", "inventory.files", {}).get("files") or []


def _exported_file(_root, info, name: str):
    result = worker(info, "gqlexport", "inventory.file", {"name": name})
    record("graphql.inventory.download", name)
    return {"name": result.get("name", name), "size": result.get("size"), "content": result.get("content", "")}


CONSOLE.mutation["exportInventory"] = GraphQLField(
    InventoryExport,
    args={"site": GraphQLArgument(GraphQLNonNull(GraphQLString), description="Site code, e.g. FRA1."),
          "fileName": GraphQLArgument(GraphQLNonNull(GraphQLString), description="Name of the CSV file to write.")},
    resolve=_export_inventory,
    description="Export a site's server inventory as CSV into the export folder.")

CONSOLE.query["exportedFiles"] = GraphQLField(
    GraphQLNonNull(GraphQLList(GraphQLNonNull(InventoryExportFile))), resolve=_exported_files,
    description="Files in the inventory export folder.")

CONSOLE.query["exportedFile"] = GraphQLField(
    InventoryExportFile,
    args={"name": GraphQLArgument(GraphQLNonNull(GraphQLString), description="File name from exportedFiles.")},
    resolve=_exported_file,
    description="One file from the inventory export folder, with its content.")
