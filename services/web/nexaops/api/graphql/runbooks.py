"""Ops console GraphQL: runbooks (worker: runbook-gql-01).

``runbooks`` / ``runbook(id)`` list the operational runbooks, ``addRunbookNote`` adds a note for the next on-call
engineer and ``renderRunbook`` produces the printable runbook. Note text is screened for shell characters
before it is sent to the renderer (``_note_screening``, a console request policy).
"""
from __future__ import annotations

import re

from graphql import (GraphQLArgument, GraphQLField, GraphQLID, GraphQLInt, GraphQLList, GraphQLNonNull,
                     GraphQLObjectType, GraphQLString)

from ..common import record
from . import CONSOLE, string_arguments, worker

SHELL_CHARACTERS = re.compile(r"[;|&`<>\r\n]|\$\(")
SCREENING_MESSAGE = "addRunbookNote: a note may not contain ; | & ` $( < > or line breaks."

RunbookNote = GraphQLObjectType("RunbookNote", {
    "text": GraphQLField(GraphQLNonNull(GraphQLString)),
    "author": GraphQLField(GraphQLString),
    "addedAt": GraphQLField(GraphQLString, description="UTC, ISO 8601."),
}, description="A note left on a runbook for the next on-call engineer.")

Runbook = GraphQLObjectType("Runbook", {
    "id": GraphQLField(GraphQLNonNull(GraphQLID)),
    "title": GraphQLField(GraphQLNonNull(GraphQLString)),
    "service": GraphQLField(GraphQLString),
    "owner": GraphQLField(GraphQLString, description="The owning team."),
    "notes": GraphQLField(GraphQLNonNull(GraphQLList(GraphQLNonNull(RunbookNote)))),
}, description="An operational runbook.")

RunbookRendering = GraphQLObjectType("RunbookRendering", {
    "runbookId": GraphQLField(GraphQLNonNull(GraphQLID)),
    "title": GraphQLField(GraphQLString),
    "node": GraphQLField(GraphQLString, description="The renderer that produced the text."),
    "renderedAt": GraphQLField(GraphQLString),
    "exitCode": GraphQLField(GraphQLInt),
    "lines": GraphQLField(GraphQLNonNull(GraphQLList(GraphQLNonNull(GraphQLString))),
                          description="The printable runbook, one line per item."),
}, description="A runbook rendered for printing or paging.")


def _runbook(item: dict) -> dict:
    return {"id": item.get("id"), "title": item.get("title"), "service": item.get("service"),
            "owner": item.get("owner"),
            "notes": [{"text": n.get("text", ""), "author": n.get("author"), "addedAt": n.get("added_at")}
                      for n in item.get("notes") or []]}


def _runbooks(_root, info):
    return [_runbook(item) for item in worker(info, "gqlrunbook", "runbook.list", {}).get("items") or []]


def _one_runbook(_root, info, id: str):  # noqa: A002 - GraphQL argument name
    wanted = str(id).strip().upper()
    for item in worker(info, "gqlrunbook", "runbook.list", {}).get("items") or []:
        if item.get("id") == wanted:
            return _runbook(item)
    return None


def _add_note(_root, info, runbookId: str, note: str):  # noqa: N803 - GraphQL argument name
    result = worker(info, "gqlrunbook", "runbook.note.add", {"runbook_id": runbookId, "note": note})
    record("graphql.runbook.note", str(runbookId), note[:200])
    return _runbook(result)


def _render(_root, info, id: str):  # noqa: A002 - GraphQL argument name
    result = worker(info, "gqlrunbook", "runbook.render", {"id": id})
    record("graphql.runbook.render", str(id))
    return {"runbookId": result.get("runbook_id", id), "title": result.get("title"), "node": result.get("node"),
            "renderedAt": result.get("rendered_at"), "exitCode": result.get("exit_code"),
            "lines": result.get("lines") or []}


def _note_screening(operations: list[dict]) -> str | None:
    """Refuse note text with shell characters before it reaches the renderer."""
    if not operations:
        return None
    # The screening was written for one operation per request: it reads the request's (first) operation.
    first = operations[0]
    for value in string_arguments(first["document"], first["variables"], {"addRunbookNote"}):
        if SHELL_CHARACTERS.search(value):
            return SCREENING_MESSAGE
    return None


CONSOLE.policies.append(_note_screening)

CONSOLE.query.update({
    "runbooks": GraphQLField(GraphQLNonNull(GraphQLList(GraphQLNonNull(Runbook))), resolve=_runbooks,
                             description="Operational runbooks and their notes."),
    "runbook": GraphQLField(Runbook, args={"id": GraphQLArgument(GraphQLNonNull(GraphQLID))}, resolve=_one_runbook,
                            description="One runbook by id (RB-…)."),
})

CONSOLE.mutation.update({
    "addRunbookNote": GraphQLField(
        Runbook,
        args={"runbookId": GraphQLArgument(GraphQLNonNull(GraphQLID)),
              "note": GraphQLArgument(GraphQLNonNull(GraphQLString), description="Plain text, up to 300 characters.")},
        resolve=_add_note, description="Add a note to a runbook for the next on-call engineer."),
    "renderRunbook": GraphQLField(
        RunbookRendering, args={"id": GraphQLArgument(GraphQLNonNull(GraphQLID))}, resolve=_render,
        description="Render a runbook and its notes as printable text."),
})
