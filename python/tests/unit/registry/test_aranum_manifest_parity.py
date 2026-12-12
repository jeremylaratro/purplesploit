"""Parity drift gate for the vendored aranum dispatcher manifest (ADR-ARANUM-...11DEC2026).

aranum publishes dispatchers.json as the machine-readable capability manifest
purplesploit's network-enum consumes. This test PINS the vendored manifest's
dispatcher set + tool_version so a re-sync that adds/removes a dispatcher (i.e. a
change in what aranum features purplesploit exposes) is a VISIBLE, reviewed delta
here rather than silent drift. When you re-vendor aranum, update EXPECTED below in
the same commit -- that diff is the parity record.
"""
import json
from pathlib import Path

EXPECTED_TOOL_VERSION = '0.35.6'

EXPECTED_DISPATCHERS = [
    "activemq",
    "afp",
    "ajp",
    "artifact",
    "backup",
    "bambu",
    "cassandra",
    "clickhouse",
    "consul",
    "couchbase",
    "couchdb",
    "dns",
    "docker",
    "elastic",
    "etcd",
    "finger",
    "flexnet",
    "ftp",
    "giop",
    "git",
    "hpc",
    "http",
    "https",
    "ike",
    "imap",
    "influxdb",
    "ipmi",
    "ipp",
    "irc",
    "jabber",
    "jmx",
    "jsonrpc",
    "kafka",
    "kerberos",
    "kubernetes",
    "ldap",
    "mdns",
    "memcached",
    "mongo",
    "monitoring",
    "mqtt",
    "msrpc",
    "mssql",
    "mysql",
    "nats",
    "neo4j",
    "netbios-ns",
    "nfs",
    "ntp",
    "oracle",
    "platform",
    "pop3",
    "postgres",
    "print",
    "rabbitmq",
    "radius",
    "rdp",
    "redis",
    "rethinkdb",
    "rsync",
    "sip",
    "slp",
    "smb",
    "smtp",
    "snmp",
    "solr",
    "squid",
    "ssdp",
    "ssh",
    "storage",
    "telnet",
    "tftp",
    "unknown",
    "vault",
    "vnc",
    "voisus",
    "winrm",
    "x11",
    "xmlrpc",
    "xmpp",
    "zookeeper"
]


def _manifest():
    root = Path(__file__).resolve().parents[3]
    p = root / "purplesploit" / "vendor" / "aranum" / "aranumtoolkit" / "network" / "dispatchers.json"
    return json.loads(p.read_text())


def test_vendored_dispatcher_set_matches_reviewed_snapshot():
    m = _manifest()
    names = sorted(d["name"] for d in m["dispatchers"])
    assert names == EXPECTED_DISPATCHERS, (
        "aranum dispatcher set drifted from the reviewed snapshot; re-audit the "
        "re-vendor and update EXPECTED_DISPATCHERS in this file in the same commit"
    )


# The upstream VERSION file (release anchor) is regenerated on every release; the
# manifest's tool_version is stamped only when gen-dispatchers.py re-runs, so it can
# legitimately LAG VERSION (e.g. manifest 0.35.6 under VERSION 0.36.0). Both are pinned
# here independently so either moving is a reviewed delta, without asserting they match.
EXPECTED_VERSION_FILE = "0.36.0"


def test_vendored_manifest_and_version_file_are_pinned():
    m = _manifest()
    root = Path(__file__).resolve().parents[3]
    version_file = (root / "purplesploit" / "vendor" / "aranum" / "VERSION").read_text().strip()
    assert m["tool_version"] == EXPECTED_TOOL_VERSION
    assert version_file == EXPECTED_VERSION_FILE
