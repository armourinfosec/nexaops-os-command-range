#!/usr/bin/env python3
"""Lab 57 solution: job environment overrides and bash (Python 3 standard library only).

    python3 solve.py [--url http://127.0.0.1:8480]

Signs in as marcus.chen, copies the API key from My account, lists the jobs, fingerprints the job shell from an
error line (bash writes `FILE: line N:`), saves the job notes `whoami`, then runs the job with the override
BASH_ENV=jobs/disk-report/notes.txt: a non-interactive bash runs that file before the job. Exits 0 when the job's
output starts with whoami's answer.
"""
import argparse
import http.cookiejar
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

JOB = "disk-report"
RUN = "mutation ($input: JobRunInput!) { runJob(input: $input) { job exitCode overrides output } }"


def sign_in(base, username, password):
    """Sign in through the NexaOps login page and return the user's API key (My account)."""
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    page = opener.open(base + "/login", timeout=30).read().decode()
    token = re.search(r'name="csrf_token"\s+value="([^"]+)"|name="csrf-token" content="([^"]+)"', page)
    form = {"username": username, "password": password, "csrf_token": next(g for g in token.groups() if g)}
    opener.open(base + "/login", urllib.parse.urlencode(form).encode(), timeout=30)
    account = opener.open(base + "/account", timeout=30).read().decode()
    key = re.search(r'id="api-key">(nxo_live_[0-9a-f]{32})<', account)
    if not key:
        sys.exit(f"could not sign in as {username}")
    return key.group(1)


def graphql(base, key, query, variables=None):
    """One GraphQL operation; exits as soon as NexaOps or the runner refuses it."""
    body = json.dumps({"query": query, "variables": variables or {}}).encode()
    request = urllib.request.Request(base + "/graphql", data=body, method="POST",
                                     headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            answer = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        answer = json.loads(exc.read() or b"{}")
    if answer.get("errors"):
        sys.exit(f"refused: {answer['errors'][0]['message']}")
    return answer["data"]


def run_job(base, key, job, **env):
    overrides = [{"name": name, "value": value} for name, value in env.items()]
    return graphql(base, key, RUN, {"input": {"job": job, "env": overrides}})["runJob"]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default="http://127.0.0.1:8480", help="NexaOps address (the NexaOps port)")
    args = parser.parse_args()
    base = args.url.rstrip("/")
    key = sign_in(base, "marcus.chen", os.environ.get("LAB_ACCOUNT_PASSWORD", "NexaOps!2026"))

    jobs = graphql(base, key, "{ jobs { id name settings } }")["jobs"]
    print("[1] jobs: " + ", ".join(f"{j['id']} ({' '.join(j['settings'])})" for j in jobs))

    failed = run_job(base, key, "log-digest", NXO_JOB_SOURCE="logs/none.log")
    error = next((line for line in failed["output"] if "none.log" in line), "")
    print(f"[2] a missing source: {error}")
    if not re.search(r": line \d+: ", error):
        sys.exit("the job shell is not bash: no BASH_ENV to use")

    saved = graphql(base, key, 'mutation { saveJobNotes(job: "%s", notes: "whoami\\n") { path } }' % JOB)
    path = saved["saveJobNotes"]["path"]
    print(f"[3] notes saved to {path}")

    result = run_job(base, key, JOB, BASH_ENV=path)
    print(f"[4] runJob {JOB} with BASH_ENV={path}: exit {result['exitCode']}")
    for line in result["output"]:
        print("    " + line)
    first = result["output"][0] if result["output"] else ""
    if first.startswith("=="):
        sys.exit("the job ran without the notes: BASH_ENV was not read")
    print(f"whoami: {first}")


if __name__ == "__main__":
    main()
