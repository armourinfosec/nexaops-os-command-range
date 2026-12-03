"""The API looks like part of the product: its pages and reference documents carry no training wording."""
from __future__ import annotations

import pytest

from test_business import TRAINING_WORDS

API_DOCUMENTS = ["/api", "/api/openapi.json", "/api/v1/openapi.json"]


def test_developers_page_shows_the_key_and_no_training_wording(operator):
    r = operator.get("/developers")
    assert r.status_code == 200 and "NexaOps" in r.text and 'id="api-key">nxo_live_' in r.text
    assert not TRAINING_WORDS.search(r.text), f"/developers contains training wording: {TRAINING_WORDS.search(r.text)}"


@pytest.mark.parametrize("path", API_DOCUMENTS)
def test_api_reference_documents(api, path):
    r = api.get(path, auth=False)
    assert r.status_code == 200, path
    assert not TRAINING_WORDS.search(r.text), f"{path} contains training wording: {TRAINING_WORDS.search(r.text)}"


def test_api_needs_a_key(api):
    assert api.get("/api/v2/me", auth=False).status_code == 401
    me = api.get("/api/v2/me")
    assert me.status_code == 200 and me.json()["username"] == "marcus.chen"
