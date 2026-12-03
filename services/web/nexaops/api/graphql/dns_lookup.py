"""Ops console GraphQL: ``Query.dnsLookup`` (worker: dns-gql-01).

The runbook tooling resolves names through the console backend; the console's own pages do not use this field.
"""
from __future__ import annotations

from graphql import GraphQLArgument, GraphQLField, GraphQLInt, GraphQLList, GraphQLNonNull, GraphQLObjectType, GraphQLString

from ..common import record
from . import CONSOLE, worker

DnsLookupResult = GraphQLObjectType("DnsLookupResult", {
    "name": GraphQLField(GraphQLNonNull(GraphQLString), description="The name that was looked up."),
    "type": GraphQLField(GraphQLNonNull(GraphQLString), description="The record type."),
    "resolver": GraphQLField(GraphQLString, description="The resolver that answered."),
    "node": GraphQLField(GraphQLString, description="The resolver node that ran the lookup."),
    "exitCode": GraphQLField(GraphQLInt, description="0 when the resolver answered."),
    "durationMs": GraphQLField(GraphQLInt),
    "answers": GraphQLField(GraphQLNonNull(GraphQLList(GraphQLNonNull(GraphQLString))),
                            description="The resolver's answer, one line per item."),
}, description="The answer of the core datacenter resolver.")


def _dns_lookup(_root, info, name: str, type: str = "A"):  # noqa: A002 - GraphQL argument name
    result = worker(info, "gqldns", "gql.dns", {"name": name, "type": type})
    record("graphql.dns.lookup", name, f"type={type}")
    return {"name": result.get("name", name), "type": result.get("type", type), "resolver": result.get("resolver"),
            "node": result.get("node"), "exitCode": result.get("exit_code"), "durationMs": result.get("duration_ms"),
            "answers": result.get("answers") or []}


CONSOLE.query["dnsLookup"] = GraphQLField(
    DnsLookupResult,
    args={"name": GraphQLArgument(GraphQLNonNull(GraphQLString), description="Host name or IP address."),
          "type": GraphQLArgument(GraphQLString, default_value="A",
                                  description="Record type: A, AAAA, CNAME, MX, NS, TXT, SOA, PTR or SRV.")},
    resolve=_dns_lookup,
    description="Resolve a name with the core datacenter resolver (used by the runbook tooling).")
