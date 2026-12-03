"""Ops console GraphQL: the job runner's jobs, their notes and on-demand runs (worker: jobs-gql-01).

``jobs`` lists the runner's jobs with their settings and the operator's notes, ``saveJobNotes`` keeps notes with a
job, and ``runJob`` runs a job now. A run may override the job's settings for that run only: the jobs read their
settings from environment variables, so an override is a variable name and a value. The runner checks them.
"""
from __future__ import annotations

from graphql import (GraphQLArgument, GraphQLBoolean, GraphQLField, GraphQLInputField, GraphQLInputObjectType,
                     GraphQLInt, GraphQLList, GraphQLNonNull, GraphQLObjectType, GraphQLString)

from ..common import record
from . import CONSOLE, worker

JobLastRun = GraphQLObjectType("JobLastRun", {
    "startedAt": GraphQLField(GraphQLString),
    "exitCode": GraphQLField(GraphQLInt),
    "durationMs": GraphQLField(GraphQLInt),
    "overrides": GraphQLField(GraphQLList(GraphQLNonNull(GraphQLString)), description="Overridden variable names."),
    "startedBy": GraphQLField(GraphQLString),
}, description="The latest run of a job.")

Job = GraphQLObjectType("Job", {
    "id": GraphQLField(GraphQLNonNull(GraphQLString)),
    "name": GraphQLField(GraphQLNonNull(GraphQLString)),
    "description": GraphQLField(GraphQLString),
    "settings": GraphQLField(GraphQLList(GraphQLNonNull(GraphQLString)),
                             description="The job's settings and their defaults, as NAME=value."),
    "notes": GraphQLField(GraphQLString, description="The operator's notes about the job."),
    "lastRun": GraphQLField(JobLastRun),
}, description="A job on the ops console's job runner.")

JobNotes = GraphQLObjectType("JobNotes", {
    "job": GraphQLField(GraphQLNonNull(GraphQLString)),
    "saved": GraphQLField(GraphQLNonNull(GraphQLBoolean)),
    "path": GraphQLField(GraphQLString, description="Where the runner keeps the notes."),
    "size": GraphQLField(GraphQLInt),
    "updatedAt": GraphQLField(GraphQLString),
}, description="Saved job notes.")

JobRun = GraphQLObjectType("JobRun", {
    "job": GraphQLField(GraphQLNonNull(GraphQLString)),
    "exitCode": GraphQLField(GraphQLInt, description="0 when the job succeeded."),
    "durationMs": GraphQLField(GraphQLInt),
    "startedAt": GraphQLField(GraphQLString),
    "overrides": GraphQLField(GraphQLList(GraphQLNonNull(GraphQLString))),
    "runner": GraphQLField(GraphQLString),
    "output": GraphQLField(GraphQLNonNull(GraphQLList(GraphQLNonNull(GraphQLString))),
                           description="The job's output, one line per item."),
}, description="A finished job run.")

JobEnvOverride = GraphQLInputObjectType("JobEnvOverride", {
    "name": GraphQLInputField(GraphQLNonNull(GraphQLString), description="The variable, for example NXO_JOB_DAYS."),
    "value": GraphQLInputField(GraphQLNonNull(GraphQLString)),
}, description="One setting overridden for one run.")

JobRunInput = GraphQLInputObjectType("JobRunInput", {
    "job": GraphQLInputField(GraphQLNonNull(GraphQLString), description="The job id, for example disk-report."),
    "env": GraphQLInputField(GraphQLList(GraphQLNonNull(JobEnvOverride)),
                             description="Settings to override for this run (at most 8)."),
}, description="A job to run now.")


def _last_run(run):
    if not run:
        return None
    return {"startedAt": run.get("started_at"), "exitCode": run.get("exit_code"),
            "durationMs": run.get("duration_ms"), "overrides": run.get("overrides") or [],
            "startedBy": run.get("started_by")}


def _jobs(_root, info):
    result = worker(info, "gqljobs", "jobs.list", {})
    return [{"id": j.get("id"), "name": j.get("name"), "description": j.get("description"),
             "settings": j.get("settings") or [], "notes": j.get("notes"), "lastRun": _last_run(j.get("last_run"))}
            for j in result.get("jobs") or []]


def _save_notes(_root, info, job: str, notes: str):
    result = worker(info, "gqljobs", "jobs.notes", {"job": job, "notes": notes})
    record("graphql.jobs.notes", job, f"{len(notes)} characters")
    return {"job": result.get("job", job), "saved": bool(result.get("saved")), "path": result.get("path"),
            "size": result.get("size"), "updatedAt": result.get("updated_at")}


def _run_job(_root, info, input: dict):  # noqa: A002 - GraphQL argument name
    params = {"job": input.get("job"),
              "env": [{"name": item["name"], "value": item["value"]} for item in input.get("env") or []]}
    result = worker(info, "gqljobs", "jobs.run", params, timeout=40)
    record("graphql.jobs.run", params["job"] or "", "overrides=" + ",".join(e["name"] for e in params["env"]))
    return {"job": result.get("job", params["job"]), "exitCode": result.get("exit_code"),
            "durationMs": result.get("duration_ms"), "startedAt": result.get("started_at"),
            "overrides": result.get("overrides") or [], "runner": result.get("runner"),
            "output": result.get("output") or []}


CONSOLE.query["jobs"] = GraphQLField(
    GraphQLNonNull(GraphQLList(GraphQLNonNull(Job))), resolve=_jobs,
    description="The job runner's jobs, with their settings and notes.")

CONSOLE.mutation["saveJobNotes"] = GraphQLField(
    GraphQLNonNull(JobNotes),
    args={"job": GraphQLArgument(GraphQLNonNull(GraphQLString)),
          "notes": GraphQLArgument(GraphQLNonNull(GraphQLString), description="Free text, up to 2000 characters.")},
    resolve=_save_notes,
    description=("Save the operator's notes about a job. The runner keeps them with the job, in "
                 "jobs/<job>/notes.txt."))

CONSOLE.mutation["runJob"] = GraphQLField(
    GraphQLNonNull(JobRun),
    args={"input": GraphQLArgument(GraphQLNonNull(JobRunInput))},
    resolve=_run_job,
    description=("Run a job now. Jobs read their settings from environment variables; `env` overrides some of "
                 "them for this run only."))
