"""NexaOps ops console GraphQL — framework (graphql-core).

Two endpoints, each with its own schema, assembled from the modules of this package:

* ``/graphql`` — the ops console backend. Introspection is on, as the console's tooling needs it.
* ``/graphql/fleet`` — the fleet-agent gateway. Introspection is off in production.

A feature module adds fields to a :class:`Registry` at import time: ``query``/``mutation`` fields, extra fields on
``Host`` and request policies (checks that run once per HTTP request before any operation executes).
Requests: ``POST`` with a JSON object ``{query, variables, operationName}`` or a JSON array of them (a batch, up to
10), or ``GET ?query=…&variables=…`` for queries. Authentication: ``Authorization: Bearer <API key>``.
"""
from __future__ import annotations

import json
from typing import Any, Callable

from flask import Blueprint, Flask, g, jsonify, request
from graphql import (GraphQLArgument, GraphQLBoolean, GraphQLError, GraphQLField, GraphQLInt, GraphQLList, GraphQLNonNull,
                     GraphQLObjectType, GraphQLSchema, GraphQLString, OperationDefinitionNode, OperationType,
                     execute, parse, specified_rules, validate)
from graphql.validation import NoSchemaIntrospectionCustomRule

from .. import load_feature_modules
from ..common import AgentError, authenticate_key, call_worker
from ...db import query

bp = Blueprint("graphql", __name__)

MAX_BATCH = 10

Policy = Callable[[list[dict]], "str | None"]   # [{"document", "variables", "operation_name"}] -> refusal


class Registry:
    def __init__(self, name: str, introspection: bool):
        self.name = name
        self.introspection = introspection
        self.query: dict[str, GraphQLField] = {}
        self.mutation: dict[str, GraphQLField] = {}
        self.host_fields: dict[str, GraphQLField] = {}
        self.policies: list[Policy] = []
        self._schema: GraphQLSchema | None = None

    def schema(self) -> GraphQLSchema:
        if self._schema is None:
            mutation = (GraphQLObjectType("Mutation", lambda: dict(self.mutation)) if self.mutation else None)
            self._schema = GraphQLSchema(query=GraphQLObjectType("Query", lambda: dict(self.query)),
                                         mutation=mutation)
        return self._schema

    def rules(self):
        return list(specified_rules) + ([] if self.introspection else [NoSchemaIntrospectionCustomRule])


CONSOLE = Registry("console", introspection=True)
FLEET = Registry("fleet", introspection=False)


# ------------------------------------------------------------------------------------------------ helpers
def worker(info, agent: str, operation: str, params: dict, timeout: float | None = None) -> dict:
    """Call the feature's worker for the signed-in key's user; worker errors become GraphQL errors."""
    try:
        return call_worker(agent, operation, params, user=info.context["user"], timeout=timeout)
    except AgentError as exc:
        raise GraphQLError(exc.message) from None


def string_arguments(document, variables: dict | None, field_names: set[str] | None = None,
                     top_level_only: bool = True) -> list[str]:
    """String values given to fields' arguments (literals, and variables they reference). Used by policies."""
    from graphql import FieldNode, StringValueNode, VariableNode, visit, Visitor

    values: list[str] = []
    variables = variables or {}

    class Collect(Visitor):
        def __init__(self):
            super().__init__()
            self.depth = 0

        def enter_selection_set(self, *_):
            self.depth += 1

        def leave_selection_set(self, *_):
            self.depth -= 1

        def enter_field(self, node: FieldNode, *_):
            if top_level_only and self.depth != 1:
                return
            if field_names is not None and node.name.value not in field_names:
                return
            for argument in node.arguments or ():
                value = argument.value
                if isinstance(value, StringValueNode):
                    values.append(value.value)
                elif isinstance(value, VariableNode) and isinstance(variables.get(value.name.value), str):
                    values.append(variables[value.name.value])

    visit(document, Collect())
    return values


# ------------------------------------------------------------------------------------------------ base schema
def _host_row(row) -> dict:
    return {"hostname": row["hostname"], "fqdn": row["fqdn"], "ipAddress": row["ip_address"], "os": row["os"],
            "role": row["role"], "status": row["status"], "site": row["site"], "managementPort": row["management_port"]}


HOST_SQL = ("SELECT h.*, s.code AS site FROM hosts h JOIN sites s ON s.id = h.site_id")

Host = GraphQLObjectType("Host", lambda: {
    "hostname": GraphQLField(GraphQLNonNull(GraphQLString)),
    "fqdn": GraphQLField(GraphQLString),
    "ipAddress": GraphQLField(GraphQLString),
    "os": GraphQLField(GraphQLString),
    "role": GraphQLField(GraphQLString),
    "status": GraphQLField(GraphQLString),
    "site": GraphQLField(GraphQLString),
    "managementPort": GraphQLField(GraphQLInt),
    **CONSOLE.host_fields,
}, description="A managed server.")

Site = GraphQLObjectType("Site", {
    "code": GraphQLField(GraphQLNonNull(GraphQLString)), "name": GraphQLField(GraphQLString),
    "city": GraphQLField(GraphQLString), "country": GraphQLField(GraphQLString)})

User = GraphQLObjectType("User", {
    "username": GraphQLField(GraphQLNonNull(GraphQLString)), "fullName": GraphQLField(GraphQLString),
    "role": GraphQLField(GraphQLString)})


def _hosts(_root, _info, site: str | None = None, status: str | None = None):
    sql, args = HOST_SQL + " WHERE 1=1", []
    if site:
        sql, args = sql + " AND UPPER(s.code) = UPPER(?)", args + [site]
    if status:
        sql, args = sql + " AND h.status = ?", args + [status]
    return [_host_row(r) for r in query(sql + " ORDER BY h.hostname", args)]


def _host(_root, _info, name: str):
    row = query(HOST_SQL + " WHERE h.hostname = ? OR h.fqdn = ?", (name, name), one=True)
    return _host_row(row) if row else None


CONSOLE.query.update({
    "me": GraphQLField(User, resolve=lambda _r, info: {"username": info.context["user"]["username"],
                                                        "fullName": info.context["user"]["full_name"],
                                                        "role": info.context["user"]["role"]}),
    "sites": GraphQLField(GraphQLList(GraphQLNonNull(Site)),
                          resolve=lambda *_: [dict(r) for r in query("SELECT * FROM sites ORDER BY id")]),
    "hosts": GraphQLField(GraphQLList(GraphQLNonNull(Host)),
                          args={"site": GraphQLArgument(GraphQLString), "status": GraphQLArgument(GraphQLString)},
                          resolve=_hosts, description="Servers, optionally filtered by site code and status."),
    "host": GraphQLField(Host, args={"name": GraphQLArgument(GraphQLNonNull(GraphQLString))}, resolve=_host,
                         description="One server by host name or FQDN."),
})


def _fleet_agents(_root, info):
    from ...config import AGENTS

    urls = info.context.get("agent_urls") or {}
    return [{"name": name, "description": label, "enrolled": bool(urls.get(name))} for name, label in AGENTS.items()]


FleetAgent = GraphQLObjectType("FleetAgent", {
    "name": GraphQLField(GraphQLNonNull(GraphQLString)), "description": GraphQLField(GraphQLString),
    "enrolled": GraphQLField(GraphQLNonNull(GraphQLBoolean))},
    description="A NexaOps worker agent known to the fleet gateway.")

FLEET.query["fleetAgents"] = GraphQLField(GraphQLList(GraphQLNonNull(FleetAgent)), resolve=_fleet_agents,
                                          description="Worker agents and whether they are enrolled.")


# ------------------------------------------------------------------------------------------------ requests
def _error(message: str, status: int = 400):
    response = jsonify({"errors": [{"message": message}]})
    response.status_code = status
    if status == 401:
        response.headers["WWW-Authenticate"] = 'Bearer realm="NexaOps GraphQL"'
    return response


def _operations() -> tuple[list[dict], bool]:
    """The request's operations and whether it was a batch."""
    if request.method == "GET":
        variables = request.args.get("variables") or "{}"
        try:
            variables = json.loads(variables)
        except ValueError:
            raise ValueError("variables must be a JSON object") from None
        return [{"query": request.args.get("query", ""), "variables": variables,
                 "operationName": request.args.get("operationName")}], False
    body = request.get_json(silent=True)
    if isinstance(body, list):
        if not body or len(body) > MAX_BATCH or not all(isinstance(op, dict) for op in body):
            raise ValueError(f"A batch is a JSON array of 1 to {MAX_BATCH} operations.")
        return body, True
    if isinstance(body, dict):
        return [body], False
    raise ValueError("Send a JSON object {\"query\": …, \"variables\": …} or an array of them.")


def _run(registry: Registry, op: dict, prepared: dict) -> dict:
    if "errors" in prepared:
        return {"errors": prepared["errors"]}
    from flask import current_app

    context = {"user": g.user, "agent_urls": current_app.extensions["agents"].urls}
    result = execute(registry.schema(), prepared["document"], variable_values=prepared["variables"],
                     operation_name=op.get("operationName"), context_value=context)
    out: dict[str, Any] = {"data": result.data}
    if result.errors:
        out["errors"] = [e.formatted for e in result.errors]
    return out


def _prepare(registry: Registry, op: dict) -> dict:
    text = op.get("query")
    variables = op.get("variables") or {}
    if not isinstance(text, str) or not text.strip():
        return {"errors": [{"message": "Must provide a query string."}]}
    if not isinstance(variables, dict):
        return {"errors": [{"message": "variables must be a JSON object."}]}
    try:
        document = parse(text)
    except GraphQLError as exc:
        return {"errors": [exc.formatted]}
    problems = validate(registry.schema(), document, registry.rules())
    if problems:
        return {"errors": [e.formatted for e in problems]}
    if request.method == "GET":
        for definition in document.definitions:
            if isinstance(definition, OperationDefinitionNode) and definition.operation != OperationType.QUERY:
                return {"errors": [{"message": "Only queries can be sent with GET; send mutations with POST."}]}
    return {"document": document, "variables": variables, "operation_name": op.get("operationName")}


def handle(registry: Registry):
    if authenticate_key() is None:
        return _error("Send your NexaOps API key as `Authorization: Bearer <key>`.", 401)
    try:
        operations, batch = _operations()
    except ValueError as exc:
        return _error(str(exc))
    prepared = [_prepare(registry, op) for op in operations]
    ready = [p for p in prepared if "document" in p]
    for policy in registry.policies:
        refusal = policy(ready)
        if refusal:
            return _error(refusal)
    results = [_run(registry, op, p) for op, p in zip(operations, prepared)]
    return jsonify(results if batch else results[0])


@bp.route("/graphql", methods=["GET", "POST"])
def console():
    return handle(CONSOLE)


@bp.route("/graphql/fleet", methods=["GET", "POST"])
def fleet():
    return handle(FLEET)


def register(app: Flask) -> None:
    load_feature_modules(__name__, __path__)
    app.register_blueprint(bp)
