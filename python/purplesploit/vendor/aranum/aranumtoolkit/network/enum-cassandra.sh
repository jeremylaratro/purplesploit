#!/usr/bin/env bash
# enum-cassandra.sh — Apache Cassandra enumeration.
#
# Cassandra native transport (CQL) on 9042; Thrift legacy on 9160.
# Unauthenticated CQL access is the default in many configurations — any
# client can read all keyspaces without credentials.
# Default credential: cassandra / cassandra.

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/_lib.sh"
parse_common_args "$@" || exit 1
log "cassandra: $(wc -l < "$TARGETS") targets -> $OUT"

cat > "$OUT/_hints.txt" <<'EOF'
Cassandra follow-ups:
  * List all keyspaces (CQL):
      DESCRIBE KEYSPACES;
  * List tables in a keyspace:
      DESCRIBE TABLES;   -- (after USE <keyspace>)
  * Sample table data:
      SELECT * FROM <keyspace>.<table> LIMIT 50;
  * Default cred shortlist: cassandra/cassandra
  * cassandra-brute nmap script runs automatically above — check
    cassandra_<port>.txt for credential results.
  * Thrift port 9160 (legacy): use cassandra-py or thrift clients;
    mostly deprecated in Cassandra 4.x.
EOF

if ! have nmap; then
    miss "nmap not installed — cassandra dispatcher cannot probe"
    log "cassandra dispatcher done."
    exit 0
fi

while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    mkdir -p "$OUT/$ip"

    # ---------- nmap scripts ----------
    # cassandra-info / cassandra-brute target the legacy Thrift port 9160
    # (shortport.port_or_service({9160}, {"cassandra"})). On the native-
    # transport port (9042, Cassandra 2.1+) nmap identifies the service
    # as `tcpwrapped` and the scripts never run — see dispatcher
    # validation matrix 11DEC2026-rev2 for the full history. The CQL
    # OPTIONS wire probe below is the authoritative detection path for
    # 9042-only deployments (Cassandra 4.x onward).
    nmap -sT -p "$port" \
        --script cassandra-info,cassandra-brute \
        --script-timeout 30 \
        "${THROTTLE_NMAP_ARGS[@]}" \
        "$ip" \
        -oN "$OUT/$ip/cassandra_${port}.txt" 2>/dev/null || true

    # ---------- parse cluster info ----------
    if grep -qi 'cluster:' "$OUT/$ip/cassandra_${port}.txt" 2>/dev/null; then
        cluster=$(grep -i 'cluster:' "$OUT/$ip/cassandra_${port}.txt" \
            | head -1 | sed 's/.*cluster:[[:space:]]*//' | tr -d '\r')
        hit "Cassandra cluster info exposed: $ip:$port — $cluster"
    fi

    # ---------- CQL native-transport OPTIONS probe (port 9042 + variants) ----------
    # The CQL binary protocol replies to a 9-byte OPTIONS request
    # (opcode 0x05, body length 0) with a SUPPORTED frame (opcode 0x06)
    # containing PROTOCOL_VERSIONS, COMPRESSION, and CQL_VERSION string
    # multimaps. This is a definitive Cassandra wire-protocol fingerprint
    # that works without any CQL client and on any native-transport port.
    if have python3; then
        python3 - "$ip" "$port" "$OUT/$ip/cql_options_${port}.bin" <<'PY' \
            > "$OUT/$ip/cql_options_${port}.txt" 2>&1 || true
import socket, sys, struct
ip, port, out_bin = sys.argv[1], int(sys.argv[2]), sys.argv[3]
# Try protocol versions 5 (4.0+), 4 (2.2+), 3 (2.1+) in order of preference.
for ver in (5, 4, 3):
    frame = bytes([ver, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00])
    try:
        with socket.create_connection((ip, port), timeout=5) as s:
            s.sendall(frame)
            s.settimeout(5)
            hdr = s.recv(9)
            if len(hdr) < 9:
                continue
            resp_ver, flags, stream, opcode, length = struct.unpack(">BBhBI", hdr)
            if opcode != 0x06:    # SUPPORTED
                continue
            body = b""
            while len(body) < length:
                chunk = s.recv(length - len(body))
                if not chunk:
                    break
                body += chunk
            with open(out_bin, "wb") as fh:
                fh.write(hdr + body)
            # Extract CQL_VERSION from the string multimap.
            txt = body.decode("latin-1", errors="replace")
            cql_pos = txt.find("CQL_VERSION")
            cql_version = "?"
            if cql_pos >= 0:
                # Shape after "CQL_VERSION": u16 list-length, u16 str-length, str.
                raw = body[cql_pos + len("CQL_VERSION"):]
                if len(raw) >= 4:
                    n = int.from_bytes(raw[0:2], "big")
                    sl = int.from_bytes(raw[2:4], "big")
                    if sl and 4 + sl <= len(raw):
                        cql_version = raw[4:4 + sl].decode("latin-1", errors="replace")
            print("hit v{} CQL_VERSION={}".format(ver, cql_version))
            sys.exit(0)
    except Exception:
        continue
PY
        if grep -q '^hit ' "$OUT/$ip/cql_options_${port}.txt" 2>/dev/null; then
            cqlv=$(awk -F'CQL_VERSION=' '{print $2}' "$OUT/$ip/cql_options_${port}.txt" | head -1 | tr -d '\r\n ')
            protov=$(awk '{for(i=1;i<=NF;i++) if($i~/^v[0-9]+$/){print $i; exit}}' "$OUT/$ip/cql_options_${port}.txt")
            hit "Cassandra CQL native-transport responds: $ip:$port — proto=${protov:-?} cql=${cqlv:-?}"
        fi
    fi

    # ---------- cqlsh anonymous query (optional) ----------
    if have cqlsh; then
        timeout 8 cqlsh "$ip" "$port" \
            -e "SELECT cluster_name, release_version FROM system.local;" \
            > "$OUT/$ip/cqlsh_version_${port}.txt" 2>&1 || true

        if [ -s "$OUT/$ip/cqlsh_version_${port}.txt" ] \
            && ! grep -qi 'AuthenticationFailed\|Connection error\|Unable to connect' \
                "$OUT/$ip/cqlsh_version_${port}.txt" 2>/dev/null \
            && grep -q '|' "$OUT/$ip/cqlsh_version_${port}.txt" 2>/dev/null; then
            hit "Cassandra UNAUTH CQL: $ip:$port"
        fi
    fi

    throttle_sleep
done < "$TARGETS"

log "cassandra dispatcher done."
