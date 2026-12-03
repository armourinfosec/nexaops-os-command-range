#!/usr/bin/env python3
"""Generate docs/lab-catalog.md from labs/*/lab-manifest.yaml.

    python3 services/academy/tools/generate_lab_catalog.py            # writes docs/lab-catalog.md
    python3 services/academy/tools/generate_lab_catalog.py --check    # exit 1 if the file is stale
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "services" / "academy"))

from academy.catalog import CATEGORIES, DIFFICULTY_LABELS, Catalog  # noqa: E402

COMPLETION = {
    "audit-command": "Designated command executed (audit wrapper)",
    "returned-value": "Lab-specific value returned",
    "marker-file": "Marker file created",
    "served-file": "Exfiltrated file served",
    "job-state": "Scheduled job completion state",
    "timing": "Observable time delay",
}


def cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def parameter(lab) -> str:
    """Very Hard and Insane labs leave finding the vulnerable input to the learner (see the walkthrough)."""
    return "found during the lab (walkthrough)" if lab.hides_input else cell(lab.data["application"]["vulnerable_parameter"])


def category(d: dict) -> str:
    """The category title; an API lab adds the command injection category it teaches."""
    title = CATEGORIES[d["category"]][0]
    return f"{title} · {CATEGORIES[d['technique']][0]}" if d.get("technique") else title


def render(catalog: Catalog) -> str:
    out = [
        "# Lab catalog",
        "",
        "> Generated from `labs/*/lab-manifest.yaml` by `services/academy/tools/generate_lab_catalog.py`.",
        "> Do not edit by hand. Full walkthroughs live in `labs/<lab-id>/walkthrough.md` and in the Academy.",
        "",
        f"The range contains **{len(catalog.labs)} labs**. Each runs in its own worker container. Accounts: operator",
        "`marcus.chen`, administrator `dana.whitfield`, password from `LAB_ACCOUNT_PASSWORD` (default `NexaOps!2026`).",
        "",
        "| # | Lab | Category | Level | Route · parameter | Shell · OS | CWE | Completion |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for lab in catalog.labs:
        d = lab.data
        cwe = ", ".join([d["cwe"]["primary"], *d["cwe"]["related"]])
        out.append(
            f"| {d['number']} | [{cell(d['title'])}](#{d['id']}) | {category(d)} | "
            f"{DIFFICULTY_LABELS[d['difficulty']]} | `{d['application']['route']}` · {parameter(lab)} | "
            f"{cell(d['execution']['shell'])} · {d['execution']['operating_system']} | {cwe} | "
            f"{COMPLETION[d['completion']['type']]} |")
    out += ["", "## Coverage", ""]
    for key, (title, blurb) in CATEGORIES.items():
        members = [lab for lab in catalog.labs if lab.category == key]
        names = ", ".join(f"{lab.number}" for lab in members) or "—"
        taught = [lab for lab in catalog.labs if lab.data.get("technique") == key]
        api = f"; through an API: labs {', '.join(str(lab.number) for lab in taught)}" if taught else ""
        out.append(f"- **{title}** ({blurb.rstrip('.')}) — labs {names}{api}")
    out.append("")
    for lab in catalog.labs:
        d = lab.data
        out += [
            f'<a id="{d["id"]}"></a>',
            f"## {d['number']}. {d['title']}",
            "",
            f"`{d['id']}` · {category(d)} · **{DIFFICULTY_LABELS[d['difficulty']]}** · "
            f"{d['cwe']['primary']}{''.join(', ' + r for r in d['cwe']['related'])}",
            "",
            d["summary"],
            "",
            f"**Objective:** {d['objective']}",
            "",
            "| | |",
            "|---|---|",
            f"| Feature | {d['application']['feature']} (`{d['application']['method']} {d['application']['route']}`) |",
            *([f"| API | {lab.api_label} · entry point `{d['application']['entry_point']}` |"] if lab.is_api else []),
            f"| Vulnerable parameter | {parameter(lab)} |",
            f"| Account | `{lab.account_user}` ({d['application']['account']}) |",
            f"| Worker | `{d['execution']['agent']}` ({d['execution']['agent_hostname']}) |",
            f"| Environment | {cell(d['execution']['environment'])} |",
            f"| Shell / invocation | {cell(d['execution']['shell'])} / {d['execution']['invocation']} |",
            f"| Completion | {cell(d['completion']['condition'])} |",
            f"| Secure implementation | `{d['secure_implementation']['reference']}` |",
            f"| Regression test | `{d['regression_test']}` |",
            f"| Availability | {d['availability']['requires']} |",
            "",
            "**Learning objectives**",
            "",
            *[f"- {item}" for item in d["learning_objectives"]],
            "",
            "**Prerequisites**",
            "",
            *[f"- {item}" for item in d["prerequisites"]],
            "",
            "**Source to sink**",
            "",
            *[f"{i}. {step}" for i, step in enumerate(d["source_to_sink"], 1)],
            "",
            f"**Root cause.** {d['root_cause']}",
            "",
            "**Remediation**",
            "",
            *[f"- {item}" for item in d["remediation"]],
            "",
            "**Reset procedure**",
            "",
            *[f"- {item}" for item in d["reset"]["procedure"]],
            f"- NexaOps datasets restored: {', '.join(f'`{x}`' for x in d['reset']['web_datasets']) or 'none'}",
            "",
            f"Walkthrough: [`labs/{d['id']}/walkthrough.md`](../labs/{d['id']}/walkthrough.md)",
            "",
        ]
    return "\n".join(out).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    target = ROOT / "docs" / "lab-catalog.md"
    text = render(Catalog(ROOT / "labs"))
    if args.check:
        current = target.read_text(encoding="utf-8") if target.exists() else ""
        if current != text:
            print("docs/lab-catalog.md is out of date", file=sys.stderr)
            return 1
        return 0
    target.write_text(text, encoding="utf-8")
    print(f"wrote {target.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
