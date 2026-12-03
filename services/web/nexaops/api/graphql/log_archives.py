"""Ops console GraphQL: compressed log archives (worker: archive-gql-01).

``logArchives`` lists the daily archives; ``archiveInfo(name: ArchiveName!)`` shows one archive's sizes. The
``ArchiveName`` scalar keeps archive names to plain ``*.gz`` file names.
"""
from __future__ import annotations

import re

from graphql import (GraphQLArgument, GraphQLError, GraphQLField, GraphQLFloat, GraphQLInt, GraphQLList, GraphQLNonNull,
                     GraphQLObjectType, GraphQLScalarType, GraphQLString, StringValueNode)

from ..common import record
from . import CONSOLE, worker

ARCHIVE_NAME = re.compile(r"[A-Za-z0-9._-]+\.gz")
ARCHIVE_RULE = "ArchiveName must be a file name ending in .gz (letters, digits, dots, dashes and underscores)."


def _parse_literal(node, _variables=None):
    # Names written into the query document are checked here, during validation.
    if not isinstance(node, StringValueNode) or not ARCHIVE_NAME.fullmatch(node.value):
        raise GraphQLError(ARCHIVE_RULE)
    return node.value


def _parse_value(value):
    # Names sent as variables (JSON): only the JSON type is checked.
    if not isinstance(value, str):
        raise GraphQLError("ArchiveName must be a string.")
    return value


ArchiveName = GraphQLScalarType(
    "ArchiveName", serialize=str, parse_value=_parse_value, parse_literal=_parse_literal,
    description="The file name of a compressed log archive, for example `application-2026-11-30.log.gz`.")

LogArchive = GraphQLObjectType("LogArchive", {
    "name": GraphQLField(GraphQLNonNull(ArchiveName)),
    "compressedBytes": GraphQLField(GraphQLInt),
    "uncompressedBytes": GraphQLField(GraphQLInt),
    "ratio": GraphQLField(GraphQLFloat, description="Space saved, in percent."),
    "listing": GraphQLField(GraphQLList(GraphQLNonNull(GraphQLString)), description="The archive tool's listing."),
}, description="A compressed daily log archive.")


def _log_archives(_root, info):
    return [{"name": a["name"], "compressedBytes": a.get("compressed_bytes")}
            for a in worker(info, "gqlarchive", "archives.list", {}).get("archives") or []]


def _archive_info(_root, info, name: str):
    result = worker(info, "gqlarchive", "archives.info", {"name": name})
    record("graphql.archives.info", name)
    return {"name": result.get("name", name), "compressedBytes": result.get("compressed_bytes"),
            "uncompressedBytes": result.get("uncompressed_bytes"), "ratio": result.get("ratio"),
            "listing": result.get("listing") or []}


CONSOLE.query["logArchives"] = GraphQLField(
    GraphQLNonNull(GraphQLList(GraphQLNonNull(LogArchive))), resolve=_log_archives,
    description="The compressed daily log archives (application, auth and network logs).")

CONSOLE.query["archiveInfo"] = GraphQLField(
    LogArchive,
    args={"name": GraphQLArgument(GraphQLNonNull(ArchiveName), description="Archive file name from logArchives.")},
    resolve=_archive_info,
    description="Sizes and compression ratio of one log archive.")
