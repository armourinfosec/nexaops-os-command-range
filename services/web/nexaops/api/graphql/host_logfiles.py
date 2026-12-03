"""Ops console GraphQL: a host's log files (worker: files-gql-01).

``host(name) { logFiles(namePattern) }`` lists the collected log files of a managed host. Host and log file
lookups pass an argument check first: values may not start with ``-`` or contain whitespace, so they cannot be
read as command-line options by the tools behind them.
"""
from __future__ import annotations

from graphql import GraphQLArgument, GraphQLField, GraphQLList, GraphQLNonNull, GraphQLString

from ..common import record
from . import CONSOLE, string_arguments, worker

CHECKED_FIELDS = {"host", "hosts", "logFiles"}
ARGUMENT_MESSAGE = ("Argument check failed: values for host and log file lookups may not start with '-' or "
                    "contain whitespace.")


def _log_files(host: dict, info, namePattern: str = "*.log"):  # noqa: N803 - GraphQL argument name
    result = worker(info, "gqlfiles", "files.list", {"host": host["hostname"], "namePattern": namePattern})
    record("graphql.host.logfiles", host["hostname"], namePattern[:200])
    return result.get("files", [])


CONSOLE.host_fields["logFiles"] = GraphQLField(
    GraphQLNonNull(GraphQLList(GraphQLNonNull(GraphQLString))),
    args={"namePattern": GraphQLArgument(GraphQLString, default_value="*.log",
                                         description="File name pattern (shell-style wildcards), default *.log.")},
    resolve=_log_files,
    description="Collected log files of this host, relative to its log folder.")


def argument_check(operations: list[dict]) -> str | None:
    """Values given to host and log file lookups may not look like options."""
    for op in operations:
        for value in string_arguments(op["document"], op["variables"], field_names=CHECKED_FIELDS):
            if value.startswith("-") or any(ch.isspace() for ch in value):
                return ARGUMENT_MESSAGE
    return None


CONSOLE.policies.append(argument_check)
