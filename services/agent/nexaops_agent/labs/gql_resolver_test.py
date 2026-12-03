"""Ops console GraphQL: resolver tests (resolve-gql-01, Debian, dig with an argument vector).

``resolverTest(input: {name, server, options, signed})`` asks one of the data centre resolvers a question with
``dig`` and returns dig's full answer, so engineers can debug DNS from the console. Engineers may add dig settings
(``+tcp``, ``+dnssec``, ``-t MX``, …). dig runs from an argument vector, without a shell. Signed tests use the
node's TSIG key (``-k conf/resolver.tsig``); a resolver test policy keeps callers from bringing their own keys or
batch files.
"""
from __future__ import annotations

import base64
import re
import secrets as _secrets
import shlex

from ..core import str_param
from ..errors import UserError

LAB_ID = "graphql-resolver-test-dig-options"

OPERATIONS = {
    "resolver.list": ("list_resolvers", "list_resolvers"),
    "resolver.test": ("vulnerable_test", "secure_test"),
}

KEY_FILE = "conf/resolver.tsig"
KEY_NAME = "resolver-test"
DEFAULTS = ["+time=1", "+tries=1"]          # every test: one try, one second
MAX_OPTIONS = 6
MAX_OPTION = 64
MAX_LINES = 400
NAME_RE = re.compile(r"(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*"
                     r"[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.?")
NAME_RULE = "name must be a DNS name, for example web-01.nexaops.internal."
OPTIONS_RULE = (f"options holds at most {MAX_OPTIONS} dig settings of up to {MAX_OPTION} characters, each starting "
                "with + or -, without spaces.")
# The resolver test policy (vulnerable build): the shape of a setting, then the settings that read files or keys,
# compared as whole arguments. Settings that take a value (-t MX) get it as the next item.
DENIED = frozenset({"-f", "-k", "-y"})
DENIED_RULE = ("Resolver test policy: {option} is not allowed: tests may not read batch files (-f) or bring their "
               "own TSIG keys (-k, -y). Use signed: true to sign with the node's key.")
VALUE_OPTIONS = frozenset({"-t", "-c", "-p", "-b", "-q", "-x"})
VALUE_RE = re.compile(r"[A-Za-z0-9._:#-]{1,64}")
# Secure build: exact spellings only.
ALLOWED_FLAGS = frozenset({"+short", "+tcp", "+notcp", "+dnssec", "+norecurse", "+recurse", "+noall", "+answer",
                           "+authority", "+additional", "+comments", "+nocomments", "+stats", "+nostats",
                           "+multiline", "+nocookie", "-4", "-6"})
RECORD_TYPES = frozenset({"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "CAA", "DS", "DNSKEY"})
SECURE_RULE = ("Unsupported setting {option!r}. Allowed: " + ", ".join(sorted(ALLOWED_FLAGS))
               + ", -t TYPE and -c IN|CH.")


def _nameserver() -> str:
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        pass
    return "127.0.0.1"


def _resolvers() -> list[dict]:
    return [{"name": "core-fra1", "address": _nameserver(),
             "description": "Core data centre resolver (FRA1), recursive for nexaops.internal",
             "key_name": KEY_NAME, "key_file": KEY_FILE}]


def _inputs(params) -> tuple[str, str, list[str], bool]:
    name = str_param(params, "name").strip()
    if not NAME_RE.fullmatch(name):
        raise UserError(NAME_RULE)
    server = str_param(params, "server").strip()
    known = {r["name"]: r["address"] for r in _resolvers()}
    address = known.get(server) or (server if server in known.values() else None)
    if address is None:
        raise UserError("server must be one of the resolvers listed by resolvers: "
                        + ", ".join(f"{n} ({a})" for n, a in known.items()) + ".")
    options = params.get("options")
    if options in (None, ""):
        options = []
    if not isinstance(options, list) or len(options) > MAX_OPTIONS:
        raise UserError(OPTIONS_RULE)
    options = [str(o) for o in options]
    signed = params.get("signed") is True
    return name, address, options, signed


def _check_policy(options: list[str]) -> None:
    """The resolver test policy, setting by setting. A setting that takes a value (-t MX) gets it as the next item."""
    expect_value = False
    for option in options:
        if expect_value:
            if not VALUE_RE.fullmatch(option):
                raise UserError(f"The value {option[:40]!r} is not allowed.")
            expect_value = False
            continue
        if not option or len(option) > MAX_OPTION or any(ch.isspace() for ch in option) or option[0] not in "+-":
            raise UserError(OPTIONS_RULE)
        if option in DENIED:                                 # compared as a whole argument
            raise UserError(DENIED_RULE.format(option=option))
        expect_value = option in VALUE_OPTIONS
    if expect_value:
        raise UserError(f"{options[-1]} needs a value as the next setting.")


def _test(ctx, name: str, address: str, options: list[str], signed: bool) -> dict:
    argv = ["dig", *DEFAULTS, *(["-k", KEY_FILE] if signed else []), *options, f"@{address}", name]
    # SINK: the caller's settings go into dig's argument vector. No shell parses them, but dig reads a file of
    # queries with -f, and it accepts an option's value attached to the letter (-fFILE), which the policy's
    # whole-argument comparison never sees.
    res = ctx.run(argv, timeout=15, merge_stderr=True)
    lines = res.output.splitlines()
    return {"command": shlex.join(argv), "server": address, "name": name, "signed": signed,
            "exit_code": res.returncode, "duration_ms": res.duration_ms, "node": ctx.agent_name,
            "output": lines[:MAX_LINES]}


def list_resolvers(params, ctx):
    return {"resolvers": _resolvers(), "node": ctx.agent_name}


def vulnerable_test(params, ctx):
    name, address, options, signed = _inputs(params)
    _check_policy(options)
    return _test(ctx, name, address, options, signed)


def secure_test(params, ctx):
    name, address, options, signed = _inputs(params)
    expect = None
    for option in options:
        if expect == "type":
            if option.upper() not in RECORD_TYPES:
                raise UserError(f"-t needs a record type: {', '.join(sorted(RECORD_TYPES))}.")
        elif expect == "class":
            if option.upper() not in ("IN", "CH"):
                raise UserError("-c needs the class IN or CH.")
        elif option in ("-t", "-c"):
            expect = "type" if option == "-t" else "class"
            continue
        elif option not in ALLOWED_FLAGS:                    # exact spellings: nothing attached, nothing else
            raise UserError(SECURE_RULE.format(option=option[:40]))
        expect = None
    if expect:
        raise UserError(f"{options[-1]} needs a value as the next setting.")
    return _test(ctx, name, address, options, signed)


def seed(ws):
    conf = ws / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    secret = base64.b64encode(_secrets.token_bytes(32)).decode()
    (conf / "resolver.tsig").write_text(
        f'key "{KEY_NAME}" {{\n\talgorithm hmac-sha256;\n\tsecret "{secret}";\n}};\n')
    (conf / "resolvers.conf").write_text(
        "# NexaOps resolver tests\nresolver core-fra1 nameserver-from=/etc/resolv.conf\n"
        f"tsig-key {KEY_NAME} file={KEY_FILE}\ndefaults {' '.join(DEFAULTS)}\n")
    return {"tsig_secret": secret}


def evaluate(record, ev):
    secret = ev.secrets.get("tsig_secret")
    if record["operation"] == "resolver.test" and secret and any(
            secret in line for line in (record.get("result") or {}).get("output") or []):
        return (f"the TSIG secret of {ev.agent.name} came back in a resolver test (a dig setting with an attached "
                "file name)")
    return None
