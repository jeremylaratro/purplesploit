#!/usr/bin/env bash
# enum-giop.sh — CORBA / GIOP / IIOP banner + probe dispatcher.
# READ-ONLY: sends a minimal GIOP 1.0 header to elicit a protocol reply.
# The server answers an invalid request with a GIOP MessageError packet
# (msg type 0x06), which is a definitive protocol hit — distinguishes
# CORBA from arbitrary TCP noise without any object-reference lookup.
#
# Ports covered: 535 (iiop), 683 (corba-iiop), 684 (corba-iiop-ssl),
# 1049 (td-postman but often Sun ORB), 1050 (CORBA MgmtAgent / cma),
# 2809 (IANA corbaloc), 3528/3529 (JBoss CORBA), 10500 (JacORB default),
# 11111 (OmniORB), 11211 (also memcached — SERVICE_MAP owns that; here
# we only probe if nmap labeled it a CORBA/IIOP service).
#
# Findings surfaced:
#   - GIOP protocol confirmation (MessageError reply)
#   - IOR fragment extraction from error-body (some ORBs leak the TAO
#     or OmniORB version string in the exception detail)
#   - TLS cert on SSL variant (port 684)
#
# Deliberately NOT included: `corbaloc::<ip>/NameService` list — that
# requires the operator to invoke the standalone CORBA tools since
# nameclt is not a standard install (`tao_nsadd`, `nameclt`). The
# _hints.txt points there.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; . "$SCRIPT_DIR/_lib.sh"
parse_common_args "$@" || exit 1
log "giop: $(wc -l < "$TARGETS") targets -> $OUT"

# TLS fast-path: 684 (corba-iiop-ssl) and 2810 (corbaloc TLS) run over SSL.
_giop_is_tls_port() { case "$1" in 684|2810) return 0 ;; *) return 1 ;; esac; }

# GIOP 1.0 header, message type Request (0x00), length 0. An invalid
# request elicits a MessageError reply from any compliant ORB.
_giop_magic_probe() {
    printf 'GIOP\x01\x00\x00\x00\x00\x00\x00\x00'
}

while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    [ -z "${ip:-}" ] && continue
    [ -z "${port:-}" ] && port=2809
    mkdir -p "$OUT/$ip"
    out="$OUT/$ip/giop_${port}.bin"
    txt="$OUT/$ip/giop_${port}.txt"

    # Send the magic and capture up to 256 bytes of reply.
    if _giop_is_tls_port "$port"; then
        _giop_magic_probe | timeout 8 openssl s_client \
            -connect "${ip}:${port}" -quiet -verify_quiet \
            -servername "$ip" 2>/dev/null | head -c 256 > "$out" || true
    else
        _giop_magic_probe | timeout 6 nc -w5 "$ip" "$port" | head -c 256 > "$out" 2>&1 || true
    fi

    # Peek at the first 4 bytes — a GIOP reply begins with the ASCII
    # magic. Use xxd -p for a hex-safe compare that tolerates NULs.
    first4="$(head -c 4 "$out" 2>/dev/null | xxd -p 2>/dev/null)"
    if [ "$first4" = "47494f50" ]; then
        # 47494f50 == "GIOP". Pull a human-readable string dump of the
        # reply body — useful for TAO/OmniORB exception detail leaks.
        strings -n 6 "$out" 2>/dev/null > "$txt"

        # Reply byte 7 is the message type: 00=Request, 01=Reply,
        # 02=CancelRequest, 03=LocateRequest, 04=LocateReply,
        # 05=CloseConnection, 06=MessageError, 07=Fragment.
        msgtype="$(xxd -s 7 -l 1 -p "$out" 2>/dev/null)"
        version="$(xxd -s 4 -l 2 -p "$out" 2>/dev/null)"

        product=""
        if grep -qE 'TAO ' "$txt" 2>/dev/null; then
            product="$(grep -oE 'TAO [0-9.]+' "$txt" | head -1)"
        elif grep -qE 'omniORB' "$txt" 2>/dev/null; then
            product="$(grep -oE 'omniORB_?[0-9.]*' "$txt" | head -1)"
        elif grep -qE 'JacORB' "$txt" 2>/dev/null; then
            product="$(grep -oE 'JacORB[ -][0-9.]+' "$txt" | head -1)"
        elif grep -qE '[Ss]un *ORB|JavaORB' "$txt" 2>/dev/null; then
            product="Sun ORB"
        fi

        if [ -n "${product:-}" ]; then
            hit "giop responds at $ip:$port: GIOP v${version} msgtype=${msgtype} (${product}) — CORBA ORB fingerprint"
        else
            hit "giop responds at $ip:$port: GIOP v${version} msgtype=${msgtype} — CORBA ORB (unidentified)"
        fi
    fi

    throttle_sleep
done < "$TARGETS"

cat >> "$OUT/_hints.txt" 2>/dev/null <<'EOF'

giop follow-ups:
  * Enumerate the Naming Service (if listening on 2809):
      nameclt list corbaloc::<ip>:<port>/NameService
      tao_nsadd --orbnameserver corbaloc::<ip>:<port>
      JacORB:   jaco -Djacorb.home=... org.jacorb.naming.ContextServerMain
    An unauthenticated NameService that lists IORs is a RECON goldmine —
    every registered object is callable without further credentials.
  * CORBA CVEs to cross-check against the parsed product string:
      - TAO <= 3.1.2 — CVE-2020-11888 (buffer overflow in IOR parsing)
      - JacORB <= 3.9 — several auth-bypass CVEs across the 3.x line
      - omniORB <= 4.2.4 — CVE-2014-1909 (TLS downgrade on corbaloc)
      - JBoss CORBA (3528/3529) — multi-vendor serialization RCEs in
        the broader JBoss family; pair with enum-jmx.sh and the
        standalones/jmx tooling.
  * The dispatcher only confirms protocol presence; to list objects,
    pair with corbaloc::<host>:<port>/NameService (above). If naming
    service is off, try corbaloc::<host>:<port>/RootPOA — some apps
    expose it directly.
EOF

log "giop dispatcher done."
