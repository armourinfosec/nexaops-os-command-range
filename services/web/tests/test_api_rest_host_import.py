"""Lab 42 routes: POST /api/v2/inventory/imports (multipart ZIP) and GET /api/v2/inventory/imports (import-api-01)."""
import base64
import io
import zipfile

from nexaops.apikeys import api_key_for


def headers(app):
    with app.app_context():
        return {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}


def zip_bytes(*names) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name in names:
            zf.writestr(name, "hostname,site,role\napp-02.nexaops.internal,FRA1,application\n")
    return buffer.getvalue()


def upload(app, data, name="hosts.zip", field="archive"):
    return app.test_client().post("/api/v2/inventory/imports", headers=headers(app),
                                  data={field: (io.BytesIO(data), name)}, content_type="multipart/form-data")


def test_import_forwards_the_archive_as_uploaded(app, agents):
    agents.responses[("apiimport", "imports.process")] = {
        "importId": "IMP-1002", "archive": "hosts.zip", "entries": [{"name": "a", "type": "text/csv", "rows": 1}],
        "output": ["text/csv"]}
    data = zip_bytes("fra1.csv", "a'\nwhoami\n'.csv")
    response = upload(app, data)
    assert response.status_code == 201, response.get_data(as_text=True)
    assert response.get_json()["importId"] == "IMP-1002"
    call = agents.last("imports.process")
    assert call["agent"] == "apiimport" and call["user"] == "marcus.chen"
    assert call["params"] == {"archive": "hosts.zip", "content_b64": base64.b64encode(data).decode()}
    spec = app.test_client().get("/api/openapi.json").get_json()
    post = spec["paths"]["/v2/inventory/imports"]["post"]
    assert "multipart/form-data" in post["requestBody"]["content"] and "get" in spec["paths"]["/v2/inventory/imports"]


def test_the_upload_checks(app, agents):
    client = app.test_client()
    assert client.post("/api/v2/inventory/imports", data={"archive": (io.BytesIO(zip_bytes("a.csv")), "h.zip")},
                       content_type="multipart/form-data").status_code == 401
    as_json = client.post("/api/v2/inventory/imports", json={"archive": "x"}, headers=headers(app))
    assert as_json.status_code == 415
    for name in ("hosts.tar", "a b.zip", "x;id.zip", "../h.zip"):
        response = upload(app, zip_bytes("a.csv"), name=name)
        assert response.status_code == 400 and response.get_json()["error"]["code"] == "invalid_file_name", name
    missing = upload(app, zip_bytes("a.csv"), field="file")
    assert missing.status_code == 400 and missing.get_json()["error"]["code"] == "missing_file"
    not_zip = upload(app, b"hostname,site\n")
    assert not_zip.status_code == 400 and not_zip.get_json()["error"]["code"] == "not_a_zip"
    assert upload(app, b"PK\x03\x04" + b"x" * (1024 * 1024)).status_code == 413
    assert agents.last("imports.process") is None


def test_list_and_worker_refusals(app, agents):
    from nexaops.agents import AgentError

    agents.responses[("apiimport", "imports.list")] = {"imports": [{"importId": "IMP-1001", "rows": 3}]}
    listed = app.test_client().get("/api/v2/inventory/imports", headers=headers(app))
    assert listed.get_json()["imports"][0]["importId"] == "IMP-1001"
    message = "Entry 'a b.csv' is not allowed."
    agents.errors[("apiimport", "imports.process")] = AgentError(message, "rejected")
    refused = upload(app, zip_bytes("a b.csv"))
    assert refused.status_code == 400 and refused.get_json()["error"] == {"code": "invalid_request", "message": message}
