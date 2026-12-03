"""Lab catalog: loads and validates labs/<id>/lab-manifest.yaml and walkthrough.md."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

REQUIRED_KEYS = (
    "id", "number", "title", "category", "techniques", "difficulty", "summary", "objective",
    "application", "execution", "cwe", "learning_objectives", "prerequisites", "completion",
    "reset", "secure_implementation", "code", "source_to_sink", "root_cause", "remediation",
    "hints", "regression_test", "availability",
)
REQUIRED_NESTED = {
    "application": ("feature", "route", "method", "vulnerable_parameter", "other_parameters", "account"),
    "execution": ("agent", "agent_hostname", "environment", "operating_system", "shell", "invocation"),
    "cwe": ("primary", "related"),
    "completion": ("type", "condition"),
    "reset": ("procedure", "web_datasets"),
    "secure_implementation": ("reference", "summary"),
    "code": ("module", "vulnerable", "secure"),
    "availability": ("requires",),
}

CATEGORIES = {
    "basic": ("Basic command injection", "Visible output, separators, chaining and substitution."),
    "blind": ("Blind command injection", "Execution without output: timing, boolean and asynchronous signals."),
    "output-redirection": ("Output redirection", "Redirecting command output into files the application serves."),
    "file-based": ("File-based injection", "File names and processing options reaching a shell."),
    "argument-injection": ("Argument injection", "No shell involved: attacker-controlled options and argument boundaries."),
    "second-order": ("Second-order injection", "Input stored safely today, executed by a later operation."),
    "environment-specific": ("Environment-specific behaviour", "Bash, POSIX sh, Linux and Windows interpreters."),
    # API labs (templates/api-labs.md): the payload arrives through an API; `technique` names the category above
    # whose technique the lab uses.
    "rest-api": ("REST API", "The NexaOps Automation API: paths, bodies, versions, cursors, batches."),
    "soap-api": ("SOAP API", "The legacy monitoring-agent integration: WSDL, SOAPAction, WS-Security, faults."),
    "graphql-api": ("GraphQL API", "The ops console and fleet GraphQL: introspection, suggestions, variables, aliases, batches, uploads."),
}
CATEGORY_ORDER = list(CATEGORIES)
API_CATEGORIES = {"rest-api": "rest", "soap-api": "soap", "graphql-api": "graphql"}
TECHNIQUES = [key for key in CATEGORY_ORDER if key not in API_CATEGORIES]
API_LABELS = {"rest": "REST", "soap": "SOAP", "graphql": "GraphQL"}
DIFFICULTIES = ("beginner", "intermediate", "advanced", "very-hard", "insane")
DIFFICULTY_LABELS = {"beginner": "Beginner", "intermediate": "Intermediate", "advanced": "Advanced",
                     "very-hard": "Very Hard", "insane": "Insane"}
# The two levels above Advanced (templates/hard-labs.md): their lab page does not name the vulnerable input.
HIDDEN_INPUT_LEVELS = ("very-hard", "insane")
COMPLETION_TYPES = ("audit-command", "returned-value", "marker-file", "served-file", "job-state", "timing")
ACCOUNTS = ("operator", "admin")
ACCOUNT_USERS = {"operator": "marcus.chen", "admin": "dana.whitfield"}


class ManifestError(ValueError):
    pass


@dataclass
class Lab:
    data: dict
    walkthrough_md: str
    path: Path

    def __getattr__(self, item):  # convenient template access: lab.title, lab.hints, ...
        try:
            return self.data[item]
        except KeyError as exc:
            raise AttributeError(item) from exc

    @property
    def category_title(self) -> str:
        return CATEGORIES.get(self.data["category"], (self.data["category"], ""))[0]

    @property
    def agent(self) -> str:
        return self.data["execution"]["agent"]

    @property
    def account_user(self) -> str:
        return ACCOUNT_USERS.get(self.data["application"]["account"], "marcus.chen")

    @property
    def is_api(self) -> bool:
        return self.data["category"] in API_CATEGORIES

    @property
    def technique_title(self) -> str:
        """For an API lab: the title of the category whose technique it uses ("" for the other labs)."""
        return CATEGORIES[self.data["technique"]][0] if self.is_api else ""

    @property
    def api_label(self) -> str:
        return API_LABELS.get(self.data.get("api", ""), "")

    @property
    def difficulty_label(self) -> str:
        return DIFFICULTY_LABELS.get(self.data["difficulty"], self.data["difficulty"])

    @property
    def hides_input(self) -> bool:
        """Very Hard and Insane labs leave finding the vulnerable input to the learner."""
        return self.data["difficulty"] in HIDDEN_INPUT_LEVELS

    @property
    def requires_windows(self) -> bool:
        return self.data["availability"]["requires"] == "windows-containers"


def validate_manifest(data: dict, source: str = "manifest") -> None:
    if not isinstance(data, dict):
        raise ManifestError(f"{source}: not a mapping")
    missing = [key for key in REQUIRED_KEYS if key not in data]
    if missing:
        raise ManifestError(f"{source}: missing keys {missing}")
    for section, keys in REQUIRED_NESTED.items():
        value = data[section]
        if not isinstance(value, dict):
            raise ManifestError(f"{source}: {section} must be a mapping")
        absent = [key for key in keys if key not in value]
        if absent:
            raise ManifestError(f"{source}: {section} missing {absent}")
    if data["category"] not in CATEGORIES:
        raise ManifestError(f"{source}: unknown category {data['category']!r}")
    if data["difficulty"] not in DIFFICULTIES:
        raise ManifestError(f"{source}: unknown difficulty {data['difficulty']!r}")
    if data["completion"]["type"] not in COMPLETION_TYPES:
        raise ManifestError(f"{source}: unknown completion type {data['completion']['type']!r}")
    if data["application"]["account"] not in ACCOUNTS:
        raise ManifestError(f"{source}: unknown account {data['application']['account']!r}")
    if not str(data["cwe"]["primary"]).startswith("CWE-"):
        raise ManifestError(f"{source}: cwe.primary must look like CWE-78")
    for key in ("hints", "learning_objectives", "prerequisites", "source_to_sink", "remediation", "techniques"):
        if not isinstance(data[key], list) or not data[key]:
            raise ManifestError(f"{source}: {key} must be a non-empty list")
    if len(data["hints"]) < 3:
        raise ManifestError(f"{source}: at least three hints are required")
    if data["category"] in API_CATEGORIES:
        if data.get("api") != API_CATEGORIES[data["category"]]:
            raise ManifestError(f"{source}: api must be {API_CATEGORIES[data['category']]!r} for {data['category']}")
        if data.get("technique") not in TECHNIQUES:
            raise ManifestError(f"{source}: technique must be one of {TECHNIQUES}")
        if not str(data["application"].get("entry_point", "")).startswith("/"):
            raise ManifestError(f"{source}: application.entry_point (base URL, WSDL or GraphQL endpoint) is required")
    elif "api" in data or "technique" in data:
        raise ManifestError(f"{source}: api and technique belong to API labs only")


class Catalog:
    def __init__(self, labs_dir: Path):
        self.labs_dir = Path(labs_dir)
        self.labs: list[Lab] = []
        self.by_id: dict[str, Lab] = {}
        self.reload()

    def reload(self) -> None:
        labs: list[Lab] = []
        if self.labs_dir.is_dir():
            for manifest in sorted(self.labs_dir.glob("*/lab-manifest.yaml")):
                data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
                validate_manifest(data, str(manifest))
                if data["id"] != manifest.parent.name:
                    raise ManifestError(f"{manifest}: id {data['id']!r} does not match folder name")
                walkthrough = manifest.parent / "walkthrough.md"
                text = walkthrough.read_text(encoding="utf-8") if walkthrough.is_file() else ""
                labs.append(Lab(data=data, walkthrough_md=text, path=manifest.parent))
        labs.sort(key=lambda lab: lab.data["number"])
        self.labs = labs
        self.by_id = {lab.data["id"]: lab for lab in labs}

    def get(self, lab_id: str) -> Lab | None:
        return self.by_id.get(lab_id)

    def agents(self) -> list[str]:
        seen: list[str] = []
        for lab in self.labs:
            if lab.agent not in seen:
                seen.append(lab.agent)
        return seen

    def grouped(self, labs: list[Lab] | None = None) -> list[tuple[str, str, str, list[Lab]]]:
        labs = self.labs if labs is None else labs
        groups = []
        for key in CATEGORY_ORDER:
            members = [lab for lab in labs if lab.data["category"] == key]
            if members:
                title, blurb = CATEGORIES[key]
                groups.append((key, title, blurb, members))
        return groups
