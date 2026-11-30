"""DNS lookup (dns-resolver-01, Debian, /bin/sh = dash).

NexaOps "DNS lookup" resolves a host name with nslookup on the resolver node
and shows the answer. The resolver node also holds the zone-transfer key that
secures replication between the NexaOps name servers.
"""
from __future__ import annotations

import secrets as _secrets

from ..core import str_param
from ..errors import UserError
from ..validators import is_ip, require_host

LAB_ID = "basic-dns-substitution"

OPERATIONS = {"dns.lookup": ("vulnerable_lookup", "secure_lookup")}

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR")


def _record_type(params):
    rtype = (str_param(params, "record_type") or "A").upper()
    if rtype not in RECORD_TYPES:
        raise UserError("Unsupported record type.")
    return rtype


def _resolver():
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        pass
    return "unknown"


def _result(res):
    return {"output": res.output, "exit_code": res.returncode,
            "duration_ms": res.duration_ms, "resolver": _resolver()}


def vulnerable_lookup(params, ctx):
    rtype = _record_type(params)
    hostname = str_param(params, "hostname").strip()
    if not hostname or len(hostname) > 255:
        raise UserError("Enter a host name to look up.")
    # Denylist "protection": blocks the usual command separators...
    if any(ch in hostname for ch in ";&|\r\n"):
        raise UserError("Hostname contains invalid characters.")
    # SINK: ...but the value is still pasted into a shell command line. Double
    # quotes do not stop $(...) or `...` command substitution.
    command = f'nslookup -type={rtype} "{hostname}"'
    res = ctx.shell(command, timeout=10, merge_stderr=True)
    return _result(res)


def secure_lookup(params, ctx):
    rtype = _record_type(params)
    hostname = str_param(params, "hostname").strip()
    # Allowlist validation: host names (or IP addresses for reverse lookups) only.
    if rtype == "PTR" and is_ip(hostname):
        pass
    else:
        hostname = require_host(hostname, "Enter a valid host name.")
    # Argument vector, no shell. (For A/AAAA records the native resolver,
    # socket.getaddrinfo(), avoids running a program at all.)
    res = ctx.run(["nslookup", f"-type={rtype}", hostname], timeout=10, merge_stderr=True)
    return _result(res)


def seed(ws):
    key = "nxo-" + _secrets.token_hex(6)
    conf = ws / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    (conf / "resolver.key").write_text(key + "\n")
    (conf / "named.conf.local").write_text(
        "// NexaOps internal resolver - managed by nexaops-dns, do not edit by hand\n"
        "key \"nexaops-xfer\" {\n"
        "    algorithm hmac-sha256;\n"
        "    secret-file \"/srv/agent/conf/resolver.key\";\n"
        "};\n\n"
        "zone \"nexaops.internal\" {\n"
        "    type secondary;\n"
        "    primaries { 10.20.1.53 key nexaops-xfer; };\n"
        "    file \"/var/cache/bind/db.nexaops.internal\";\n"
        "};\n\n"
        "options {\n"
        "    forwarders { 10.20.1.53; 10.20.2.53; };\n"
        "    allow-query { 10.20.0.0/16; };\n"
        "};\n"
    )
    return {"resolver_key": key}


def evaluate(record, ev):
    key = ev.secrets.get("resolver_key")
    output = (record.get("result") or {}).get("output") or ""
    if record["operation"] == "dns.lookup" and key and key in output:
        return "The resolver's zone-transfer key was returned in a DNS lookup response"
    return None
