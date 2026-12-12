#!/usr/bin/env bash
# _rpc_classify.sh — shared safety classifier for XML-RPC / JSON-RPC
# method names. Used by enum-xmlrpc.sh and enum-jsonrpc.sh to decide
# which introspected methods are safe to invoke during "smart fuzzing".
#
# Contract: `rpc_classify <method_name>` prints exactly one of:
#   SAFE      — pure read/introspection surface; may be invoked
#   UNSAFE    — mutates state (write/create/delete/stop/send/...); never invoked
#   CRITICAL  — admin / credential / exec surface; never invoked, raise alert
#   UNKNOWN   — did not match any pattern; treated as UNSAFE for invocation
#
# OPSEC: SAFE methods are invoked ONLY when the operator sets
# ARANUM_RPC_INVOKE_SAFE=1. Default is read-only enumeration
# (project §9 invariant #1).
#
# Matching strategy — avoid substring false-positives (e.g. `block`
# containing `lock`, `settings` containing `set`, `signature` containing
# `sign`) by normalizing the name to snake_case first, then anchoring
# every mutator pattern to a dot-or-underscore word boundary.
#
# Source once from a dispatcher:
#   . "$SCRIPT_DIR/_rpc_classify.sh"
# Then call `rpc_classify <name>` for each discovered method.

# --- CRITICAL literals (exact-match on lowercased name) -----------------
_RPC_CRITICAL_LITERALS=(
    "pingback.ping"
    "wp.getusersblogs"
    "supervisor.readprocessstderrlog"
    "supervisor.readprocessstdoutlog"
    "supervisor.tailprocessstderrlog"
    "supervisor.tailprocessstdoutlog"
    "supervisor.startprocess"
    "supervisor.stopprocess"
    "supervisor.restartprocess"
    "supervisor.addprocessgroup"
    "supervisor.removeprocessgroup"
    "supervisor.sendremotecommevent"
    "supervisor.reloadconfig"
    "supervisor.shutdown"
    "supervisor.clearprocesslog"
    "supervisor.clearalllogs"
    "supervisor.clearlog"
    "supervisor.signalprocess"
    "system.multicall"
    "eth_sendtransaction"
    "eth_sendrawtransaction"
    "eth_sign"
    "eth_signtransaction"
    "eth_signtypeddata"
    "eth_signtypeddata_v4"
    "admin_addpeer"
    "admin_removepeer"
    "admin_startrpc"
    "admin_stoprpc"
    "admin_startws"
    "admin_stopws"
    "admin_sleep"
    "admin_sleepblocks"
    "debug_setblockprofilerate"
    "debug_writeblockprofile"
    "debug_writememprofile"
    "debug_writemutexprofile"
)

# --- CRITICAL segment patterns (admin/credential/wallet/exec words) -----
_RPC_CRITICAL_SEGMENTS='(^|_|\.)(admin|personal|miner|wallet|private|secret|password|credential|cred|ssh|root|sudo|su|txpool|debug|trace|rce|shell|eval|exec|loadclass|classloader|runtime|__import__|__builtin__|setattr|getattr)(_|\.|$)'

# --- SAFE literals (exact match; introspection + chain-read identity) ---
_RPC_SAFE_LITERALS=(
    "system.listmethods"
    "system.methodhelp"
    "system.methodsignature"
    "system.getcapabilities"
    "rpc.discover"
    "rpc.describe"
    "web3_clientversion"
    "web3_sha3"
    "net_version"
    "net_listening"
    "net_peercount"
    "eth_protocolversion"
    "eth_syncing"
    "eth_chainid"
    "eth_gasprice"
    "eth_blocknumber"
    "eth_mining"
    "eth_hashrate"
    "eth_accounts"
    "eth_coinbase"
    "getnetworkinfo"
    "getblockchaininfo"
    "getmininginfo"
    "getnettotals"
    "getpeerinfo"
    "getbestblockhash"
    "getdifficulty"
    "uptime"
    "getversion"
    "getidentity"
    "getcluster"
    "getepochinfo"
    "getslot"
    "getblockheight"
    "getleader"
    "getfirstavailableblock"
    "gethealth"
    "system_version"
    "system_name"
    "system_chain"
    "system_health"
    "system_properties"
    "system_peers"
    "chain_getheader"
    "chain_getblockhash"
    "chain_getfinalizedhead"
)

# --- SAFE prefix word-list (applied to the snake-case name) -------------
# Each entry matched as `(^|[._])prefix([._]|$)` for whole-token form,
# AND as `^prefix` for all-lowercase run-on names like `listmethods`.
_RPC_SAFE_WORDS='get|list|status|version|info|show|describe|desc|count|exists|has|is|test|query|read|fetch|load|discover|peek|poll|dump|about|help|ping|echo|hello|hostinfo|serverinfo|lookup|search|find|resolve|validate|verify|check|inspect|examine|probe|stat|current|which|what|who|when|last|first|all|total|size|length|view|see|watch|observe|enumerate|browse|snapshot'

# --- UNSAFE mutator word-list (applied to the snake-case name) ----------
# Matched ONLY as whole tokens via `(^|_|\.)word(_|\.|$)` — so `block`
# won't false-match "lock", `settings` won't false-match "set", and
# `signature` won't false-match "sign". Nouns that overlap with verbs
# ("block" the noun, "clock" the noun) are safe here.
_RPC_UNSAFE_WORDS='set|create|delete|remove|update|insert|append|prepend|replace|modify|edit|rename|move|copy|stop|start|restart|kill|terminate|sign|send|transfer|withdraw|deposit|post|put|patch|destroy|drop|truncate|reset|write|install|uninstall|enable|disable|login|logout|register|unregister|invoke|run|eval|exec|execute|save|upload|download|export|import|migrate|rollback|compile|build|deploy|publish|unpublish|promote|demote|grant|revoke|allow|deny|ban|unban|mute|unmute|freeze|unfreeze|activate|deactivate|lock|unlock|close|open|disconnect|connect|reload|refresh|clear|flush|wipe|restore|backup|archive|unarchive|commit|abort|cancel|accept|reject|approve|confirm|init|setup|configure|provision|mount|unmount|attach|detach|bind|unbind|associate|disassociate|add'

# Normalize to snake_case: insert `_` before each uppercase letter,
# then lowercase. Dots are preserved as segment boundaries.
_rpc_snake_case() {
    local s="$1"
    local out=""
    local i c
    for ((i=0; i<${#s}; i++)); do
        c="${s:i:1}"
        case "$c" in
            [A-Z]) out+="_${c,}" ;;
            *)     out+="${c,,}" ;;
        esac
    done
    # Trim a leading underscore the loop may have inserted.
    out="${out#_}"
    printf '%s' "$out"
}

rpc_classify() {
    local name="$1"
    if [ -z "$name" ]; then
        echo UNKNOWN
        return 0
    fi

    local lc="${name,,}"
    local snake
    snake="$(_rpc_snake_case "$name")"

    # 1. CRITICAL literals.
    local lit
    for lit in "${_RPC_CRITICAL_LITERALS[@]}"; do
        if [ "$lc" = "$lit" ]; then
            echo CRITICAL
            return 0
        fi
    done

    # 2. CRITICAL segments (applied to snake form so a dotted name and
    #    an underscored name are classified the same way).
    if [[ "$snake" =~ $_RPC_CRITICAL_SEGMENTS ]]; then
        echo CRITICAL
        return 0
    fi

    # 3. SAFE literals.
    for lit in "${_RPC_SAFE_LITERALS[@]}"; do
        if [ "$lc" = "$lit" ]; then
            echo SAFE
            return 0
        fi
    done

    # Build the anchored regexes once per call (cheap; bash caches).
    local safe_token_pat="(^|_|\\.)($_RPC_SAFE_WORDS)(_|\\.|$)"
    local unsafe_token_pat="(^|_|\\.)($_RPC_UNSAFE_WORDS)(_|\\.|$)"

    # 4. SAFE prefix — matched as a WHOLE token on the snake form so
    #    `getFoo` → `get_foo` matches; `listening` does not (no boundary
    #    after "list"). Run-together names like `getnetworkinfo` are
    #    covered by _RPC_SAFE_LITERALS above. If a mutator token is
    #    also present (`getOrCreateUser`, `listAndDelete`), demote to
    #    UNSAFE.
    if [[ "$snake" =~ $safe_token_pat ]]; then
        if [[ "$snake" =~ $unsafe_token_pat ]]; then
            echo UNSAFE
            return 0
        fi
        echo SAFE
        return 0
    fi

    # 5. UNSAFE mutator token anywhere in the name.
    if [[ "$snake" =~ $unsafe_token_pat ]]; then
        echo UNSAFE
        return 0
    fi

    # 6. No pattern matched.
    echo UNKNOWN
}

# Returns 0 if SAFE invocation is enabled for this run.
rpc_invoke_safe_enabled() {
    [ "${ARANUM_RPC_INVOKE_SAFE:-0}" = "1" ]
}
