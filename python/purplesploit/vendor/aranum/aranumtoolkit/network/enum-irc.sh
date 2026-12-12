#!/usr/bin/env bash
# enum-irc.sh — IRC / IRCd banner + capability enumeration.
# READ-ONLY: connects, sends NICK+USER (RFC 1459 §4.1 — these are the
# minimum lines a server needs to emit a 001/NOTICE reply) and records
# any RPL_WELCOME (001), RPL_MYINFO (004), RPL_ISUPPORT (005), CAP LS,
# and NOTICE/ERROR lines. No PRIVMSG, no channel JOIN — pure handshake.
#
# Ports: 194, 529, 994 (ircs), 6660-6669, 6697 (ircs-tls defacto),
# 7000, 7001. 994 and 6697 are wrapped through `openssl s_client`.
#
# Findings surfaced: daemon product + version (UnrealIRCd, InspIRCd,
# ngIRCd, ircd-hybrid, ircu, Charybdis, etc.) and declared capabilities
# (SASL mechanism list, CHANMODES, NETWORK) — all of which are
# fingerprinting primitives for known IRCd CVEs.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; . "$SCRIPT_DIR/_lib.sh"
parse_common_args "$@" || exit 1
log "irc: $(wc -l < "$TARGETS") targets -> $OUT"

# TLS-port fast-path: 994 and 6697 speak TLS from byte one.
_irc_is_tls_port() { case "$1" in 994|6697) return 0 ;; *) return 1 ;; esac; }

# RFC 1459 + IRCv3 handshake. Order matters:
#   1. CAP LS 302    — ask server for capabilities (IRCv3 negotiation start)
#   2. NICK/USER     — submit registration credentials
#   3. CAP END       — explicitly end capability negotiation so the server
#                      completes registration and emits 001/004/005
#                      (without CAP END an IRCv3-aware server holds the
#                      connection open waiting for more CAP REQ messages)
#   4. QUIT :bye     — ordered disconnect
# We sleep a half second between the CAP block and QUIT so slow servers
# (ngIRCd, hybrid) have time to emit MYINFO before we close.
_irc_handshake() {
    printf 'CAP LS 302\r\nNICK aranum\r\nUSER a 0 * :aranum-probe\r\nCAP END\r\n'
    sleep 0.5
    printf 'QUIT :bye\r\n'
}

while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    [ -z "${ip:-}" ] && continue
    [ -z "${port:-}" ] && port=6667
    mkdir -p "$OUT/$ip"
    out="$OUT/$ip/irc_${port}.txt"

    if _irc_is_tls_port "$port"; then
        _irc_handshake | timeout 12 openssl s_client \
            -connect "${ip}:${port}" -quiet -verify_quiet \
            -servername "$ip" 2>/dev/null > "$out" || true
    else
        _irc_handshake | timeout 8 nc -w6 "$ip" "$port" > "$out" 2>&1 || true
    fi

    # Server accepted the handshake if we see a 001 welcome, a 004 MYINFO,
    # a 005 ISUPPORT, a NOTICE AUTH message, or a CAP LS line. Any one of
    # these is a definitive IRC-protocol hit.
    if grep -qE '^:[^ ]+ (001|004|005) |NOTICE AUTH|^CAP .* LS |^:[^ ]+ CAP ' "$out" 2>/dev/null; then
        # Try to pull a product/version string. Order of precedence:
        #   004 MYINFO <server> <version>
        #   002 YOURHOST message
        #   NOTICE AUTH *** version
        version="$(awk '/^:[^ ]+ 004 /{print $5; exit}' "$out" 2>/dev/null)"
        if [ -z "${version:-}" ]; then
            version="$(grep -oE 'Unreal[0-9.]+|InspIRCd-[0-9.]+|ngIRCd [0-9.]+|ircd-hybrid-[0-9.]+|ircu-[0-9.]+|charybdis-[0-9.]+' "$out" 2>/dev/null | head -1)"
        fi
        if [ -n "${version:-}" ]; then
            hit "ircd responds with banner: $ip:$port ($version) — IRC daemon fingerprint"
        else
            hit "ircd responds to IRC handshake: $ip:$port — unversioned IRC daemon"
        fi
    fi

    # Op-block leakage: some IRCds reveal operator-block presence via
    # error 491 (NOBODYSYSOPSMESSAGE) on an unauth OPER probe without
    # exposing credentials. We deliberately do NOT send OPER here —
    # that crosses into password-brute territory. A separate helper
    # can issue it if the operator explicitly opts in.

    throttle_sleep
done < "$TARGETS"

cat >> "$OUT/_hints.txt" 2>/dev/null <<'EOF'

irc follow-ups:
  * Match the parsed `version` against the IRCd CVE list:
      - UnrealIRCd 3.2.8.1 — CVE-2010-2075 (backdoored release)
      - InspIRCd <= 2.0.17 — CVE-2012-1836 (DNS-reply buffer overflow)
      - ircd-hybrid <= 8.2.10 — CVE-2016-9013 (SSL/TLS cert bypass)
  * On 994/6697, inspect the TLS cert for a CN that leaks hostnames of
    linked servers (IRC networks commonly embed federated hostnames).
  * CAP LS output enumerates SASL mechanisms; if `sasl=PLAIN` without
    TLS (non-ircs port), note the credential-exposure risk in the write-up.
  * If the daemon silently drops the connection AFTER the CAP LS, try
    a straight NICK/USER without CAP (some pre-IRCv3 daemons reject
    unknown negotiation and never send 001).
EOF

log "irc dispatcher done."
