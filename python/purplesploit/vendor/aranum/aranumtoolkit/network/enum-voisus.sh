#!/usr/bin/env bash
# enum-voisus.sh — ASTi Voisus communications platform fingerprinting.
#
# STATUS: LAB-UNTESTED. No Voisus instance is available in our test
# harness. Port set and probe shape are derived from publicly available
# ASTi deployment documentation and vendor integration guides, not
# from a live reference. Live findings from this dispatcher SHOULD be
# graded `confidence=low` until a Voisus deployment is on hand to
# validate against.
#
# Voisus is a military / simulation communications platform built on
# ASTi's ACE Studio. Common ports:
#   - TCP 4000          ACE Studio control channel (proprietary)
#   - TCP 4040          Voisus admin web UI (HTTP; HTTPS on 4443 in
#                       some deployments)
#   - UDP 10001         Audio mux (not probed here — UDP dispatchers
#                       follow a different path; see enum-radius.sh
#                       for the pattern when we add one)
#   - UDP 17500         DIS-like radio sim traffic (also not probed
#                       here, same reason)
#
# Enumeration-only per §9: HTTP banner grab on 4040 (+ its TLS peer),
# and a 64-byte opaque banner grab on 4000. No ACE Studio handshake
# is sent — the handshake is a proprietary binary that could be
# interpreted as attempting to subscribe to a live radio net, which
# is a side effect we never want.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; . "$SCRIPT_DIR/_lib.sh"
parse_common_args "$@" || exit 1
log "voisus: $(wc -l < "$TARGETS") targets -> $OUT [LAB-UNTESTED — findings low-confidence]"

while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    [ -z "${ip:-}" ] && continue
    [ -z "${port:-}" ] && port=4040
    mkdir -p "$OUT/$ip"

    case "$ip" in *:*) host="[$ip]";; *) host="$ip";; esac

    case "$port" in
        4040|4443)
            # ---------- Voisus admin web UI ----------
            have curl || { miss "curl missing — skipping voisus admin probe"; continue; }
            v_file="$OUT/$ip/voisus_admin_${port}.html"
            scheme="http"; [ "$port" = "4443" ] && scheme="https"
            timeout 10 curl -sSk -m 8 \
                -D "$v_file.headers" \
                -A 'aranum-voisus-probe/1.0' \
                "${scheme}://${host}:${port}/" > "$v_file" 2>/dev/null || true

            # Positive markers: "ASTi" or "Voisus" in the page title/body;
            # Server: Voisus-* or ASTi-* header; favicon/asset path /ace/*.
            if grep -qiE '(ASTi|Voisus|ACE Studio|ace-ui|/voisus)' "$v_file" 2>/dev/null \
               || grep -qiE '^(server|x-powered-by): .*(voisus|asti)' "$v_file.headers" 2>/dev/null; then
                title="$(grep -oE '<title>[^<]+</title>' "$v_file" 2>/dev/null \
                        | head -1 | sed 's,<title>,,; s,</title>,,')"
                hit "Voisus admin UI detected: ${scheme}://$ip:$port${title:+ — title: $title} [LAB-UNTESTED]"
            fi

            # Try /api/v1/status — some Voisus versions expose it without auth.
            timeout 8 curl -sSk -m 6 \
                -D "$v_file.api.headers" \
                "${scheme}://${host}:${port}/api/v1/status" > "$v_file.api" 2>/dev/null || true
            if grep -qiE '(voisus|asti|ace|firmware|exercise|net_name)' "$v_file.api" 2>/dev/null; then
                hit "Voisus /api/v1/status returned data without auth: $ip:$port [LAB-UNTESTED — manual confirm]"
            fi
            ;;

        4000)
            # ---------- ACE Studio control channel ----------
            # Opaque proprietary; we send NOTHING and just grab 64 bytes
            # of any unsolicited banner. ACE Studio is known to emit a
            # short status frame on connect in some firmware versions.
            have nc || { miss "nc missing — skipping voisus ACE probe"; continue; }
            a_file="$OUT/$ip/voisus_ace_${port}.bin"
            timeout 6 nc -w5 "$ip" "$port" | head -c 64 > "$a_file" 2>&1 < /dev/null || true
            if [ -s "$a_file" ]; then
                # Any non-empty reply is presumptive evidence; vendor
                # confirmation requires the live lab.
                hex="$(xxd -p -c 16 "$a_file" 2>/dev/null | head -1)"
                strings="$(strings -n 4 "$a_file" 2>/dev/null | head -3 | tr '\n' ' ')"
                hit "Voisus ACE-channel banner at $ip:$port: ${strings:-<binary>}${hex:+ (hex: $hex)} [LAB-UNTESTED]"
            fi
            ;;

        *)
            log "voisus: unsupported port $ip:$port (expected 4000/4040/4443)"
            ;;
    esac

    throttle_sleep
done < "$TARGETS"

cat >> "$OUT/_hints.txt" 2>/dev/null <<'EOF'

voisus follow-ups (ASTi Voisus communications platform):
  * STATUS: dispatcher is LAB-UNTESTED. Validate every hit against a
    known Voisus admin page before claiming the finding. The port set
    and probe shape are from public documentation, not from a reference
    deployment.
  * If /api/v1/status returns a JSON body without authentication, the
    `exercise` / `net_name` / `ace_version` fields are high-value
    metadata — they tell you which radio net is active and let a
    follow-up operator subscribe (do not subscribe from this dispatcher).
  * Admin UI on 4040/4443 — verify the authentication posture:
      - default creds (admin/admin, voisus/voisus) are an ASTi
        hardening-guide check; do NOT attempt them without explicit
        engagement scope.
      - session tokens in URL query strings are a legacy pattern on
        pre-6.x firmware.
  * ACE Studio on 4000 — the protocol is proprietary. Do NOT fuzz
    or send structured probes without written authorization from the
    customer; the simulation-exercise side effects are non-trivial.
  * No public CVE DB for Voisus at time of writing (2026-12-11);
    consult the customer's vulnerability feed and ASTi's own advisory
    page for current notices.
EOF

log "voisus dispatcher done. [reminder: LAB-UNTESTED]"
