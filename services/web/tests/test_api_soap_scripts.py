"""Lab 30 service: /soap/CheckScripts forwards checks to scripts-agent-01; a failed check becomes a fault."""
from nexaops.apikeys import api_key_for

SOAP11_ENV = "http://schemas.xmlsoap.org/soap/envelope/"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
NS = "urn:nexaops:agent:checkscripts:v1"


def post(app, body, action):
    with app.app_context():
        key = api_key_for("marcus.chen")
    data = (f'<s:Envelope xmlns:s="{SOAP11_ENV}" xmlns:c="{NS}"><s:Header><wsse:Security xmlns:wsse="{WSSE}">'
            f"<wsse:UsernameToken><wsse:Username>marcus.chen</wsse:Username><wsse:Password>{key}</wsse:Password>"
            f"</wsse:UsernameToken></wsse:Security></s:Header><s:Body>{body}</s:Body></s:Envelope>")
    return app.test_client().post("/soap/CheckScripts", data=data, content_type="text/xml; charset=utf-8",
                                  headers={"SOAPAction": f'"{NS}/{action}"'})


def validate(app, name, arguments):
    return post(app, f"<c:ValidateCheck><c:checkName>{name}</c:checkName><c:arguments>{arguments}</c:arguments>"
                     "</c:ValidateCheck>", "ValidateCheck")


def test_wsdl_documents_the_fault(app):
    text = app.test_client().get("/soap/CheckScripts?wsdl").get_data(as_text=True)
    assert '<wsdl:fault name="CheckFailure" message="tns:CheckFailureFault"/>' in text
    assert '<soap:address location="http://localhost/soap/CheckScripts"/>' in text


def test_list_and_valid_check(app, agents):
    agents.responses[("soapscripts", "checks.list")] = {"checks": [
        {"name": "log-errors", "description": "Error lines", "arguments": "<log file> <max errors>"}]}
    listed = post(app, "<c:ListChecks/>", "ListChecks").get_data(as_text=True)
    assert "<checks><item><name>log-errors</name>" in listed
    agents.responses[("soapscripts", "checks.validate")] = {"checkName": "log-errors", "valid": True}
    ok = validate(app, "log-errors", "application.log 5")
    assert ok.status_code == 200 and "<valid>true</valid>" in ok.get_data(as_text=True)
    assert agents.last("checks.validate")["params"] == {"checkName": "log-errors", "arguments": "application.log 5"}


def test_failed_check_is_a_server_fault_with_the_error_lines(app, agents):
    agents.responses[("soapscripts", "checks.validate")] = {
        "checkName": "log-errors", "valid": False, "exitCode": 3, "errors": ["first line", "csk-0123 <x>"]}
    response = validate(app, "log-errors", "application.log 5; cat conf/scripts-signing.key &gt;&amp;2; exit 3")
    text = response.get_data(as_text=True)
    assert response.status_code == 500 and "<faultcode>soap:Server</faultcode>" in text
    assert "<faultstring>Check log-errors failed validation (exit status 3).</faultstring>" in text
    assert "<detail><message>first line\ncsk-0123 &lt;x&gt;</message></detail>" in text
    assert agents.last("checks.validate")["params"]["arguments"] == \
        "application.log 5; cat conf/scripts-signing.key >&2; exit 3"


def test_failed_check_without_error_lines_has_no_detail(app, agents):
    agents.responses[("soapscripts", "checks.validate")] = {
        "checkName": "log-errors", "valid": False, "exitCode": 2, "errors": []}
    text = validate(app, "log-errors", "application.log 1").get_data(as_text=True)
    assert "failed validation (exit status 2)." in text and "<detail>" not in text
