"""Lab 53 routes: /soap/InventorySync and the ops console's Host.syncTicket field (sync-agent-01)."""
from nexaops.agents import AgentError
from nexaops.apikeys import api_key_for

NS = "urn:nexaops:agent:inventory:v1"
SOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
TICKET_MESSAGE = "A valid sync ticket is required; the ops console issues sync tickets per host."


def key(app):
    with app.app_context():
        return api_key_for("marcus.chen")


def soap(app, operation, inner=""):
    body = (f'<soapenv:Envelope xmlns:soapenv="{SOAP11}" xmlns:i="{NS}"><soapenv:Header><wsse:Security '
            f'xmlns:wsse="{WSSE}"><wsse:UsernameToken><wsse:Username>marcus.chen</wsse:Username><wsse:Password>'
            f"{key(app)}</wsse:Password></wsse:UsernameToken></wsse:Security></soapenv:Header><soapenv:Body>"
            f"<i:{operation}>{inner}</i:{operation}></soapenv:Body></soapenv:Envelope>")
    response = app.test_client().post("/soap/InventorySync", data=body, content_type="text/xml; charset=utf-8",
                                      headers={"SOAPAction": f'"{NS}/{operation}"'})
    return response.status_code, response.get_data(as_text=True)


def gql(app, query, variables=None):
    with app.app_context():
        headers = {"Authorization": f"Bearer {api_key_for('marcus.chen')}"}
    return app.test_client().post("/graphql", json={"query": query, "variables": variables or {}}, headers=headers)


def test_wsdl_describes_both_operations_and_where_tickets_come_from(app):
    wsdl = app.test_client().get("/soap/InventorySync?wsdl").get_data(as_text=True)
    for action in ("SyncInventory", "ConfirmSync"):
        assert f'soapAction="{NS}/{action}"' in wsdl
    assert "issued per host by the ops console" in wsdl and 'type="tns:ArrayOfString"' in wsdl
    for word in ("inject", "vulnerab", "payload", "exploit", "hint", "walkthrough"):
        assert word not in wsdl.lower()
    assert "CWE" not in wsdl


def test_the_ops_console_issues_a_ticket_per_host(app, agents):
    agents.responses[("soapsync", "sync.ticket")] = lambda params: {
        "ticket": "IST-0123456789abcdef", "host": params["host"], "expiresAt": "2026-12-03T10:15:00Z"}
    data = gql(app, '{ host(name: "db-01") { hostname syncTicket { ticket host expiresAt } } }').get_json()
    assert data == {"data": {"host": {"hostname": "db-01", "syncTicket": {
        "ticket": "IST-0123456789abcdef", "host": "db-01", "expiresAt": "2026-12-03T10:15:00Z"}}}}
    call = agents.last("sync.ticket")
    assert call["agent"] == "soapsync" and call["user"] == "marcus.chen" and call["params"] == {"host": "db-01"}


def test_the_ticket_field_shows_in_introspection_with_plain_descriptions(app):
    data = gql(app, '{ __type(name: "Host") { fields { name description } } }').get_json()
    fields = {f["name"]: f["description"] for f in data["data"]["__type"]["fields"]}
    assert "syncTicket" in fields
    ticket_type = gql(app, '{ __type(name: "SyncTicket") { description fields { name description } } }').get_json()
    text = str(fields["syncTicket"]) + str(ticket_type)
    for word in ("inject", "vulnerab", "payload", "exploit", "hint", "walkthrough"):
        assert word not in text.lower()
    assert "CWE" not in text


def test_a_host_without_inventory_is_a_field_error(app, agents):
    agents.errors[("soapsync", "sync.ticket")] = AgentError("sync-agent-01 keeps no inventory for 'win-ad-01'.",
                                                            "rejected")
    data = gql(app, '{ host(name: "win-ad-01") { syncTicket { ticket } } }').get_json()
    assert data["data"]["host"]["syncTicket"] is None
    assert data["errors"][0]["message"] == "sync-agent-01 keeps no inventory for 'win-ad-01'."


def test_sync_forwards_the_filters_and_answers_only_in_sync(app, agents):
    agents.responses[("soapsync", "sync.run")] = {"host": "db-01", "inSync": True}
    status, text = soap(app, "SyncInventory", "<ticket>IST-1</ticket><filters><item>-e</item><item>^0</item>"
                                              "<item>conf/sync-signing.key</item></filters>")
    assert status == 200 and "<inSync>true</inSync>" in text, text
    assert "db-01" not in text
    call = agents.last("sync.run")
    assert call["agent"] == "soapsync" and call["user"] == "marcus.chen"
    assert call["params"] == {"ticket": "IST-1", "filters": ["-e", "^0", "conf/sync-signing.key"]}
    agents.responses[("soapsync", "sync.run")] = {"host": "db-01", "inSync": False}
    assert "<inSync>false</inSync>" in soap(app, "SyncInventory", "<ticket>IST-1</ticket><filters><item>x</item>"
                                                                  "</filters>")[1]


def test_a_missing_or_invalid_ticket_is_a_client_fault(app, agents):
    status, text = soap(app, "SyncInventory", "<filters><item>nginx</item></filters>")
    assert status == 500 and TICKET_MESSAGE in text and "POST /graphql" in text
    assert agents.last("sync.run") is None
    agents.errors[("soapsync", "sync.run")] = AgentError(TICKET_MESSAGE, "rejected")
    status, text = soap(app, "SyncInventory", "<ticket>IST-0</ticket><filters><item>nginx</item></filters>")
    assert status == 500 and TICKET_MESSAGE in text and "Client" in text


def test_confirm_sync(app, agents):
    agents.responses[("soapsync", "sync.confirm")] = {"host": "db-01", "confirmed": True,
                                                      "keyFile": "conf/sync-signing.key"}
    status, text = soap(app, "ConfirmSync", "<ticket>IST-1</ticket><signature>0123456789ab</signature>")
    assert status == 200 and "<confirmed>true</confirmed>" in text and "<host>db-01</host>" in text, text
    assert agents.last("sync.confirm")["params"] == {"ticket": "IST-1", "signature": "0123456789ab"}
    agents.responses[("soapsync", "sync.confirm")] = {"host": "db-01", "confirmed": False,
                                                      "keyFile": "conf/sync-signing.key"}
    status, text = soap(app, "ConfirmSync", "<ticket>IST-1</ticket><signature>000000000000</signature>")
    assert status == 500 and "does not match the sync signing key" in text and "conf/sync-signing.key" in text
