"""Ops console GraphQL: audit trail export jobs (worker: exportjobs-gql-01). Administrators only.

``mutation createExportJob(input: {format, fileName})`` exports the access audit trail into the export folder for
auditors and the SIEM; ``query exportJobs`` lists the jobs. The files themselves are downloaded from the Automation
API (``GET /api/v2/exports/{file}``).
"""
from __future__ import annotations

from graphql import (GraphQLArgument, GraphQLEnumType, GraphQLEnumValue, GraphQLError, GraphQLField, GraphQLID,
                     GraphQLInputField, GraphQLInputObjectType, GraphQLList, GraphQLNonNull, GraphQLObjectType,
                     GraphQLString)

from ...auth import ROLE_RANK
from ..common import record
from . import CONSOLE, worker

ADMIN_ONLY = "Export jobs are an administrator feature."

ExportFormat = GraphQLEnumType("ExportFormat", {
    "CSV": GraphQLEnumValue("csv", description="Comma-separated values, one event per line."),
    "JSON": GraphQLEnumValue("json", description="A JSON array of events, for the SIEM."),
}, description="File format of an export.")

ExportJob = GraphQLObjectType("ExportJob", {
    "id": GraphQLField(GraphQLNonNull(GraphQLID), description="The job, for example EXJ-3103."),
    "format": GraphQLField(ExportFormat),
    "fileName": GraphQLField(GraphQLString, description="The file the job writes in the export folder."),
    "status": GraphQLField(GraphQLNonNull(GraphQLString), description="completed or failed."),
    "createdBy": GraphQLField(GraphQLString),
    "createdAt": GraphQLField(GraphQLString, description="UTC, ISO 8601."),
    "download": GraphQLField(GraphQLString, description="Where the Automation API serves the file."),
}, description="An export of the access audit trail (the last 30 days) into the export folder.")

ExportJobInput = GraphQLInputObjectType("ExportJobInput", {
    "format": GraphQLInputField(GraphQLNonNull(ExportFormat)),
    "fileName": GraphQLInputField(GraphQLNonNull(GraphQLString),
                                  description="Name of the file to write in the export folder, with the format's "
                                              "suffix (.csv or .json)."),
}, description="What to export, and where.")


def _admin(info) -> None:
    if ROLE_RANK.get(info.context["user"]["role"], 0) < ROLE_RANK["Administrator"]:
        raise GraphQLError(ADMIN_ONLY)


def _job(job: dict) -> dict:
    out = dict(job)
    if job.get("fileName") and job.get("status") == "completed":
        out["download"] = f"/api/v2/exports/{job['fileName']}"
    return out


def _export_jobs(_root, info):
    _admin(info)
    return [_job(job) for job in worker(info, "gqlexports", "exports.jobs", {}).get("jobs") or []]


def _create_export_job(_root, info, input: dict):  # noqa: A002 - GraphQL argument name
    _admin(info)
    result = worker(info, "gqlexports", "exports.create",
                    {"format": input["format"], "fileName": input["fileName"]}, timeout=30)
    record("graphql.exports.job.create", str(input["fileName"])[:200], result.get("status", ""))
    return {"id": result.get("id", ""), "status": result.get("status", "")}


CONSOLE.query["exportJobs"] = GraphQLField(
    GraphQLNonNull(GraphQLList(GraphQLNonNull(ExportJob))), resolve=_export_jobs,
    description="Audit trail export jobs, oldest first. Administrators only.")

CONSOLE.mutation["createExportJob"] = GraphQLField(
    ExportJob,
    args={"input": GraphQLArgument(GraphQLNonNull(ExportJobInput))},
    resolve=_create_export_job,
    description=("Export the access audit trail into the export folder. Answers with the job and its status; "
                 "download the file from the Automation API. Administrators only."))
