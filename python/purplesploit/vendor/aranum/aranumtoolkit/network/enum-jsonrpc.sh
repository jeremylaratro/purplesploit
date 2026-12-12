#!/usr/bin/env bash
# enum-jsonrpc.sh — JSON-RPC-over-HTTP and over-TCP method enumeration.
# READ-ONLY: POSTs the OpenRPC introspection call `rpc.discover` (and,
# as a fallback, the XML-RPC-style `system.listMethods`) to a known
# set of HTTP endpoints, and for the well-known blockchain TCP ports
# issues a raw JSON-RPC payload matching the chain's convention.
#
# Dedicated TCP ports covered:
#   - 8332, 8333 — Bitcoin Core RPC / P2P
#   - 8545, 8546 — Ethereum geth/erigon JSON-RPC over HTTP + WS
#   - 8899       — Solana JSON-RPC
#   - 9933       — Polkadot (Substrate) JSON-RPC
#   - 30303      — Ethereum devp2p peer (included for fingerprinting
#                  only — raw devp2p isn't JSON-RPC but a node on
#                  30303 is a strong signal the operator will want to
#                  check 8545 too)
#
# HTTP endpoints tried: /rpc, /jsonrpc, /json-rpc, /api/jsonrpc,
# /api/v1/rpc, /, and WebSocket `/ws` is NOT probed here (would need a
# distinct handshake; a future dispatcher can add it).
#
# Findings surfaced:
#   - JSON-RPC endpoint responded + method count (via rpc.discover OR
#     system.listMethods fallback)
#   - Chain client identity (`web3_clientVersion`, `getnetworkinfo`,
#     `getVersion`, `system_version`) when the node is a chain client
#   - Unauth admin methods when present (`admin_nodeInfo`,
#     `personal_listAccounts`, `miner_start` — Ethereum nodes
#     with unlocked JSON-RPC in production are a known-bad config)
#
# Enumeration-only per §9 — no stateful chain-write methods are called
# (no `eth_sendRawTransaction`, no `personal_unlockAccount`, no
# `miner_start` even though their detection would prove the vuln);
# listing the method is enough.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; . "$SCRIPT_DIR/_lib.sh"
parse_common_args "$@" || exit 1
log "jsonrpc: $(wc -l < "$TARGETS") targets -> $OUT"

_JSONRPC_HTTP_PATHS=(
    "/rpc"
    "/jsonrpc"
    "/json-rpc"
    "/api/jsonrpc"
    "/api/v1/rpc"
    "/"
)

# OpenRPC canonical discovery call.
_jsonrpc_discover='{"jsonrpc":"2.0","method":"rpc.discover","id":1}'
# Fallback: XML-RPC-ism some JSON-RPC servers still answer.
_jsonrpc_listmethods='{"jsonrpc":"2.0","method":"system.listMethods","id":1,"params":[]}'
# Chain-specific identity probes.
_jsonrpc_eth_version='{"jsonrpc":"2.0","method":"web3_clientVersion","id":1}'
_jsonrpc_btc_netinfo='{"jsonrpc":"1.0","method":"getnetworkinfo","id":1}'
_jsonrpc_sol_version='{"jsonrpc":"2.0","method":"getVersion","id":1}'

_jsonrpc_scheme_for_port() {
    case "$1" in
        443|4443|8443|9443|10443|8546) echo "https" ;;
        *) echo "http" ;;
    esac
}

# Returns 0 if this is a known chain TCP port.
_jsonrpc_is_chain_tcp_port() {
    case "$1" in 8332|8333|8545|8546|8899|9933|30303) return 0 ;; *) return 1 ;; esac
}

# Pick the identity probe for a given port. Echo the payload.
_jsonrpc_identity_for_port() {
    case "$1" in
        8332|8333) printf '%s' "$_jsonrpc_btc_netinfo" ;;
        8545|8546) printf '%s' "$_jsonrpc_eth_version" ;;
        8899)      printf '%s' "$_jsonrpc_sol_version" ;;
        *)         printf '%s' "$_jsonrpc_eth_version" ;;   # best-effort
    esac
}

_jsonrpc_post_http() {
    # $1=url  $2=payload
    timeout 10 curl -sSk -m 8 \
        -X POST \
        -H 'Content-Type: application/json' \
        -H 'User-Agent: aranum-jsonrpc-probe/1.0' \
        --data-binary "$2" \
        "$1" 2>/dev/null
}

_jsonrpc_count_methods() {
    # Count method entries from either rpc.discover (OpenRPC methods array)
    # or system.listMethods (JSON array of strings). Both JSON-structured,
    # so grep for distinct method-name keys.
    #   rpc.discover result shape: { "methods": [ { "name": "x", ... }, ... ] }
    #   system.listMethods result: [ "a", "b", ... ]
    local body="$1"
    # Count "name": occurrences first (OpenRPC); fall back to list length.
    local n
    n="$(printf '%s' "$body" | grep -oE '"name" *: *"[^"]+"' | wc -l)"
    if [ "$n" -eq 0 ]; then
        n="$(printf '%s' "$body" | grep -oE '"[A-Za-z_][A-Za-z0-9_.]*"' | wc -l)"
    fi
    echo "$n"
}

while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    [ -z "${ip:-}" ] && continue
    [ -z "${port:-}" ] && port=80
    mkdir -p "$OUT/$ip"

    case "$ip" in *:*) host="[$ip]";; *) host="$ip";; esac

    found_any=0

    # ------------------------------------------------------------------
    # Branch 1: known chain TCP ports — issue identity + discover probes.
    # ------------------------------------------------------------------
    if _jsonrpc_is_chain_tcp_port "$port"; then
        scheme="$(_jsonrpc_scheme_for_port "$port")"
        url="${scheme}://${host}:${port}/"

        identity_payload="$(_jsonrpc_identity_for_port "$port")"
        id_body="$(_jsonrpc_post_http "$url" "$identity_payload")"

        # A JSON-RPC answer contains "jsonrpc" OR a top-level "result"/"error".
        if printf '%s' "$id_body" | grep -qE '"jsonrpc"|"result"|"error"'; then
            out="$OUT/$ip/jsonrpc_${port}_identity.json"
            printf '%s' "$id_body" > "$out"
            found_any=1

            # Pull a client-version string (Geth, bitcoin-core, Solana, etc.)
            client="$(printf '%s' "$id_body" \
                | grep -oE '"(result|subversion|user_agent|solana-core|version)" *: *"[^"]+"' \
                | head -1 | sed 's/.*: *//; s/^"//; s/"$//' )"
            if [ -n "${client:-}" ]; then
                hit "jsonrpc at $ip:$port answered chain-identity probe — client=${client}"
            else
                hit "jsonrpc at $ip:$port answered chain-identity probe — JSON-RPC alive"
            fi

            # Follow with rpc.discover to list exposed methods.
            dc_body="$(_jsonrpc_post_http "$url" "$_jsonrpc_discover")"
            if printf '%s' "$dc_body" | grep -qE '"jsonrpc"|"result"|"methods"'; then
                dcout="$OUT/$ip/jsonrpc_${port}_discover.json"
                printf '%s' "$dc_body" > "$dcout"
                n="$(_jsonrpc_count_methods "$dc_body")"
                hit "jsonrpc at $ip:$port rpc.discover returned $n method entries"

                # Call out the Ethereum unauth-admin red flags by name.
                case "$dc_body" in
                    *admin_nodeInfo*) hit "jsonrpc at $ip:$port exposes admin_nodeInfo — Ethereum admin surface" ;;
                esac
                case "$dc_body" in
                    *personal_listAccounts*) hit "jsonrpc at $ip:$port exposes personal_* — Ethereum unlocked-account surface" ;;
                esac
                case "$dc_body" in
                    *miner_start*) hit "jsonrpc at $ip:$port exposes miner_start — control-plane RPC on a live node" ;;
                esac
            fi
        fi
    fi

    # ------------------------------------------------------------------
    # Branch 2: HTTP path enumeration — tried for EVERY target port
    # that routes here, including the chain ports (an Ethereum JSON-RPC
    # at /rpc is legitimate; an admin node at port 80 /api/jsonrpc is
    # also legitimate).
    # ------------------------------------------------------------------
    scheme="$(_jsonrpc_scheme_for_port "$port")"
    for path in "${_JSONRPC_HTTP_PATHS[@]}"; do
        slug="$(printf '%s' "$path" | tr '/.' '__' | sed 's/^_//')"
        [ -z "${slug:-}" ] && slug="root"
        url="${scheme}://${host}:${port}${path}"
        out="$OUT/$ip/jsonrpc_${port}_${slug}.json"

        body="$(_jsonrpc_post_http "$url" "$_jsonrpc_discover")"
        if ! printf '%s' "$body" | grep -qE '"methods"|"jsonrpc"'; then
            # try system.listMethods fallback
            body="$(_jsonrpc_post_http "$url" "$_jsonrpc_listmethods")"
        fi
        if printf '%s' "$body" | grep -qE '"jsonrpc"|"methods"|"result"'; then
            printf '%s' "$body" > "$out"
            found_any=1
            n="$(_jsonrpc_count_methods "$body")"
            hit "jsonrpc at $ip:$port$path answered introspection: $n method entries"
            break
        fi
    done

    if [ "$found_any" = "0" ]; then
        : > "$OUT/$ip/jsonrpc_${port}_no_match.txt"
    fi

    throttle_sleep
done < "$TARGETS"

cat >> "$OUT/_hints.txt" 2>/dev/null <<'EOF'

jsonrpc follow-ups:
  * Ethereum (8545/8546): if admin_* or personal_* appear in the method
    list, the node is misconfigured — these should NEVER be exposed on
    a public-reachable RPC. `admin_nodeInfo` reveals enode URL,
    `personal_listAccounts` lists managed wallet addresses,
    `miner_start` lets anyone kick a local miner. CVE-sleeping set
    for pre-Shanghai geth.
  * Bitcoin Core (8332): `getnetworkinfo` returns subversion + protocol
    version; unauthenticated RPC on a mainnet node is rare — most
    deployments wall it behind rpcauth or Tor. If it answers, the
    rpcauth line was forgotten.
  * Solana (8899): `getVersion` + `getIdentity` are the identity
    probes; a validator leaking cluster/version info is low-risk
    but still fingerprintable.
  * Non-chain JSON-RPC (e.g. Django-RPC, python-jsonrpcserver, Rust
    `jsonrpsee`): system.methodHelp / rpc.describe are the follow-up
    introspection calls — the OpenRPC spec at the `rpc.discover` URL
    documents every exposed method including its parameter schema.
  * Record the method list in the writeup; it's a cheap, high-value
    primitive for later authenticated-replay testing.
EOF

log "jsonrpc dispatcher done."
