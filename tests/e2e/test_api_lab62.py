"""Lab 62 graphql-config-template-upload-chain, end to end through the NexaOps port (the gateway).

Checks the way in (renderConfigTemplate is in the schema, which names the file library as the templates' source),
that a template uploaded on the Files page renders for a host, the document and host checks, and that the
library keeps an uploaded file's name as the browser sent it. Runs the walkthrough's solution script — template
uploads whose names hold a $( ), rendered through GraphQL — and waits for the solve. Then runs the script against
the secure build, where it must fail without solving, checks that rendering still works, removes its uploads and
leaves the lab reset in vulnerable mode.
"""
from __future__ import annotations

import html
import re

from conftest import run_solution, secure_then_restore

LAB = "graphql-config-template-upload-chain"
RENDER = ("query($d: ID!, $h: String!) { renderConfigTemplate(documentId: $d, host: $h) "
          "{ documentId template host output exitCode } }")
TEMPLATE = b"server {\n  server_name {{fqdn}};\n  # {{host}} at {{site}}\n}\n"


def documents(operator, folder: str = "Operations") -> dict[int, str]:
    page = operator.get("/files", params={"folder": folder}).text
    return {int(doc): html.unescape(name) for doc, name in re.findall(r'href="/files/(\d+)/download">([^<]*)</a>', page)}


def upload(operator, name: str, content: bytes = TEMPLATE, folder: str = "Operations", kept: str | None = None) -> int:
    """Upload on the Files page; the new document's id (the library keeps `kept`, the name minus any directory)."""
    operator.upload(folder, name, content, "text/plain")
    return max(doc for doc, shown in documents(operator, folder).items() if shown == (kept or name))


def render(api, doc, host="app-01"):
    return api.graphql(RENDER, {"d": str(doc), "h": host}).json()


def test_lab62_graphql_config_template_upload_chain(operator, api, academy):
    academy.fresh(LAB)
    state = academy.status(LAB)
    assert state["deployed"] is True and state["agent_online"] is True
    uploads = []
    try:
        # The way in: the field is in the schema (introspection), and its description names the file library.
        fields = api.graphql('{ __type(name: "Query") { fields { name description } } }').json()["data"]["__type"]["fields"]
        field = next(f for f in fields if f["name"] == "renderConfigTemplate")
        assert "file library" in field["description"] and "Files" in field["description"]

        # A template from the Files page, rendered for a host.
        doc = upload(operator, "e2e-nginx-site.tmpl")
        uploads.append(doc)
        rendered = render(api, doc)["data"]["renderConfigTemplate"]
        assert rendered["exitCode"] == 0 and rendered["host"] == "app-01" and rendered["template"] == "e2e-nginx-site.tmpl"
        assert rendered["output"] == "server {\n  server_name app-01.nexaops.internal;\n  # app-01 at FRA1\n}\n"

        # Documents and hosts are checked first; the file name keeps everything but a directory.
        media = upload(operator, "e2e-media.tmpl", folder="Media")
        uploads.append(media)
        for doc_id, host, message in ((media, "app-01", "Unknown template"), (999999, "app-01", "Unknown template"),
                                      (doc, "nope-99", "Unknown host.")):
            assert message in render(api, doc_id, host)["errors"][0]["message"]
        odd = upload(operator, "configs/t$HOME.tmpl", kept="t$HOME.tmpl")
        uploads.append(odd)
        expanded = render(api, odd)["data"]["renderConfigTemplate"]
        assert expanded["exitCode"] != 0 and "templates/t/srv/agent.tmpl: No such file" in expanded["output"]
        assert not academy.status(LAB)["agent_solved"]

        proc = run_solution(LAB)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert re.search(r"template signing key: tpk-[0-9a-f]{24}", proc.stdout), proc.stdout
        academy.wait_solved(LAB, 30)
        assert not [name for name in documents(operator).values() if name.startswith("t$(")]   # cleaned up

        def replay():
            blocked = run_solution(LAB)
            assert blocked.returncode != 0 and "no key file in conf" in blocked.stdout, blocked.stdout
            assert "tpk-" not in blocked.stdout

        def still_works():
            again = render(api, doc)["data"]["renderConfigTemplate"]
            assert again["exitCode"] == 0 and "server_name app-01.nexaops.internal;" in again["output"]
            named = render(api, odd)["data"]["renderConfigTemplate"]
            assert named["exitCode"] == 0 and named["template"] == "t$HOME.tmpl" and "/srv/agent" not in named["output"]

        secure_then_restore(academy, LAB, replay, still_works=still_works)
    finally:
        for doc_id in uploads:
            operator.post(f"/files/{doc_id}/delete")
