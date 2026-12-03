"""Lab 33 fields: the ArchiveName scalar refuses bad literals during validation, but not the same value as a variable."""
from nexaops.apikeys import api_key_for

PAYLOAD = 'application-2026-11-30.log.gz"; id; echo "'


def gql(app, query, variables=None):
    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}
    return app.test_client().post("/graphql", json={"query": query, "variables": variables or {}}, headers=headers)


def test_archive_info_with_a_valid_literal(app, agents):
    agents.responses[("gqlarchive", "archives.info")] = {"name": "a.log.gz", "compressed_bytes": 10,
                                                         "uncompressed_bytes": 40, "ratio": 75.0, "listing": ["x"]}
    data = gql(app, '{ archiveInfo(name: "application-2026-11-30.log.gz") { name ratio listing } }').get_json()
    assert data["data"]["archiveInfo"] == {"name": "a.log.gz", "ratio": 75.0, "listing": ["x"]}
    assert agents.last("archives.info")["params"] == {"name": "application-2026-11-30.log.gz"}


def test_a_bad_literal_is_refused_during_validation(app, agents):
    query = '{ archiveInfo(name: "application-2026-11-30.log.gz\\"; id; echo \\"") { listing } }'
    data = gql(app, query).get_json()
    assert "data" not in data or data.get("data") is None
    assert "ArchiveName must be a file name ending in .gz" in data["errors"][0]["message"]
    assert agents.last("archives.info") is None


def test_the_same_value_as_a_variable_reaches_the_worker(app, agents):
    agents.responses[("gqlarchive", "archives.info")] = {"name": PAYLOAD, "listing": ["uid=10001(svc-agent)"]}
    data = gql(app, "query($n: ArchiveName!) { archiveInfo(name: $n) { listing } }", {"n": PAYLOAD}).get_json()
    assert "errors" not in data and data["data"]["archiveInfo"]["listing"] == ["uid=10001(svc-agent)"]
    assert agents.last("archives.info")["params"] == {"name": PAYLOAD}
    wrong_type = gql(app, "query($n: ArchiveName!) { archiveInfo(name: $n) { name } }", {"n": 7}).get_json()
    assert "ArchiveName must be a string." in wrong_type["errors"][0]["message"]


def test_log_archives_and_introspection(app, agents):
    agents.responses[("gqlarchive", "archives.list")] = {"archives": [{"name": "auth-2026-11-24.log.gz",
                                                                       "compressed_bytes": 900}]}
    data = gql(app, "{ logArchives { name compressedBytes } }").get_json()
    assert data["data"]["logArchives"] == [{"name": "auth-2026-11-24.log.gz", "compressedBytes": 900}]
    scalar = gql(app, '{ __type(name: "ArchiveName") { kind description } }').get_json()
    assert scalar["data"]["__type"]["kind"] == "SCALAR"
