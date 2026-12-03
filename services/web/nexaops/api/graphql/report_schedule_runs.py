"""Ops console GraphQL: run a report schedule now (worker: sched-api-01).

The console's "Run now" button on a report schedule sends ``mutation runReportSchedule(id)``; the scheduler packs
the schedule's archive at once instead of waiting for its nightly run. Only the run's status comes back — the
archive itself is downloaded from the Automation API (``GET /api/v2/reports/exports/{file}``).
"""
from __future__ import annotations

from graphql import GraphQLArgument, GraphQLField, GraphQLID, GraphQLNonNull, GraphQLObjectType, GraphQLString

from ..common import record
from . import CONSOLE, worker

ReportScheduleRun = GraphQLObjectType("ReportScheduleRun", {
    "id": GraphQLField(GraphQLNonNull(GraphQLID), description="The schedule (RS-…)."),
    "status": GraphQLField(GraphQLNonNull(GraphQLString), description="ok or failed."),
    "archiveName": GraphQLField(GraphQLString, description="The archive written in the export folder."),
    "finishedAt": GraphQLField(GraphQLString, description="UTC, ISO 8601."),
}, description="The result of running a report schedule now.")


def _run_report_schedule(_root, info, id: str):  # noqa: A002 - GraphQL argument name
    result = worker(info, "apisched", "schedules.run", {"id": id}, timeout=30)
    record("graphql.reports.schedule.run", str(id), result.get("status", ""))
    return {"id": result.get("id", id), "status": result.get("status", ""),
            "archiveName": result.get("archiveName"), "finishedAt": result.get("finishedAt")}


CONSOLE.mutation["runReportSchedule"] = GraphQLField(
    ReportScheduleRun,
    args={"id": GraphQLArgument(GraphQLNonNull(GraphQLID), description="Schedule id, e.g. RS-2041.")},
    resolve=_run_report_schedule,
    description="Run a report schedule now: pack its archive into the export folder.")
