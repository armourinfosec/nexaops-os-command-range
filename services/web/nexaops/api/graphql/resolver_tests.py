"""Ops console GraphQL: resolver tests (worker: resolve-gql-01).

``resolvers`` lists the data centre resolvers; ``resolverTest(input: {name, server, options, signed})`` asks one of
them a question with dig and returns dig's full answer. Engineers may add dig settings (``+tcp``, ``+dnssec``,
``-t MX``, …); the resolver node applies the resolver test policy to them.
"""
from __future__ import annotations

from graphql import (GraphQLArgument, GraphQLBoolean, GraphQLField, GraphQLInputField, GraphQLInputObjectType, GraphQLInt,
                     GraphQLList, GraphQLNonNull, GraphQLObjectType, GraphQLString)

from ..common import record
from . import CONSOLE, worker

Resolver = GraphQLObjectType("Resolver", {
    "name": GraphQLField(GraphQLNonNull(GraphQLString)),
    "address": GraphQLField(GraphQLNonNull(GraphQLString)),
    "description": GraphQLField(GraphQLString),
    "keyName": GraphQLField(GraphQLString, description="The TSIG key signed tests use."),
    "keyFile": GraphQLField(GraphQLString, description="Where the resolver test node keeps that key."),
}, description="A data centre resolver that resolver tests can ask.")

ResolverTestInput = GraphQLInputObjectType("ResolverTestInput", {
    "name": GraphQLInputField(GraphQLNonNull(GraphQLString), description="The name to look up."),
    "server": GraphQLInputField(GraphQLNonNull(GraphQLString), description="A resolver's name or address."),
    "options": GraphQLInputField(GraphQLList(GraphQLNonNull(GraphQLString)),
                                 description="Up to six dig settings, e.g. [\"+tcp\", \"-t\", \"MX\"]."),
    "signed": GraphQLInputField(GraphQLBoolean, default_value=False,
                                description="Sign the query with the resolver test key (TSIG)."),
}, description="A resolver test: one dig question to one resolver.")

ResolverTest = GraphQLObjectType("ResolverTest", {
    "command": GraphQLField(GraphQLNonNull(GraphQLString), description="The dig command that ran."),
    "server": GraphQLField(GraphQLString),
    "name": GraphQLField(GraphQLString),
    "signed": GraphQLField(GraphQLBoolean),
    "exitCode": GraphQLField(GraphQLInt),
    "durationMs": GraphQLField(GraphQLInt),
    "node": GraphQLField(GraphQLString, description="The resolver test node."),
    "output": GraphQLField(GraphQLNonNull(GraphQLList(GraphQLNonNull(GraphQLString))), description="dig's answer."),
}, description="The answer of a resolver test.")


def _resolvers(_root, info):
    result = worker(info, "gqlresolve", "resolver.list", {})
    return [{"name": r.get("name", ""), "address": r.get("address", ""), "description": r.get("description"),
             "keyName": r.get("key_name"), "keyFile": r.get("key_file")} for r in result.get("resolvers") or []]


def _resolver_test(_root, info, input):  # noqa: A002 - GraphQL argument name
    params = {"name": input.get("name"), "server": input.get("server"), "options": input.get("options") or [],
              "signed": bool(input.get("signed"))}
    result = worker(info, "gqlresolve", "resolver.test", params, timeout=30)
    record("graphql.resolver.test", params["name"] or "", f"server={params['server']}")
    return {"command": result.get("command", ""), "server": result.get("server"), "name": result.get("name"),
            "signed": result.get("signed"), "exitCode": result.get("exit_code"),
            "durationMs": result.get("duration_ms"), "node": result.get("node"), "output": result.get("output") or []}


CONSOLE.query["resolvers"] = GraphQLField(
    GraphQLNonNull(GraphQLList(GraphQLNonNull(Resolver))), resolve=_resolvers,
    description="The resolvers resolver tests can ask.")

CONSOLE.query["resolverTest"] = GraphQLField(
    GraphQLNonNull(ResolverTest),
    args={"input": GraphQLArgument(GraphQLNonNull(ResolverTestInput))},
    resolve=_resolver_test,
    description="Ask a resolver one question with dig and return dig's full answer (DNS debugging).")
