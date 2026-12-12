#!/usr/bin/env bash
# enum-xmlrpc.sh — XML-RPC-over-HTTP method enumeration + smart fuzzing.
#
# READ-ONLY by default:
#   1. POST `system.listMethods` to each known endpoint path.
#   2. For every method the server lists, POST `system.methodSignature`
#      and `system.methodHelp` to collect its typed parameter signature
#      and human description.
#   3. Classify every method via the shared `rpc_classify` helper into
#      SAFE / UNSAFE / CRITICAL / UNKNOWN.
#   4. Surface CRITICAL methods as findings (admin / credential / exec
#      surface), including specific well-known primitives (pingback.ping,
#      wp.getUsersBlogs, supervisor.*).
#
# OPT-IN INVOCATION (project §9 invariant #1 — never writes by default):
#   When `ARANUM_RPC_INVOKE_SAFE=1`, every SAFE method whose signature
#   declares a zero-argument form is invoked, response captured.
#   CRITICAL and UNSAFE methods are NEVER invoked regardless of opt-in.
#   UNKNOWN is treated as UNSAFE for the invocation gate.
#
# Env knobs:
#   ARANUM_RPC_INVOKE_SAFE=1   — enable SAFE-method invocation (default: off)
#   ARANUM_RPC_FUZZ_LIMIT=N    — max SAFE invocations per endpoint (default: 25)
#   ARANUM_RPC_FUZZ_TIMEOUT=S  — per-invocation seconds (default: 6)
#
# Dedicated ports covered: 602 (XML-RPC over BEEP, nmap label), 8834
# (Nessus XML-RPC). On HTTP/HTTPS ports owned by http/https SERVICE_MAP,
# the http dispatcher handles base enumeration; xmlrpc runs in addition
# only when auto-enum dispatches the xmlrpc category.
#
# Findings surfaced per endpoint:
#   - endpoint path that answered + method count
#   - per-method classification (SAFE=a, UNSAFE=b, CRITICAL=c, UNKNOWN=d)
#   - one crit-level finding per CRITICAL method (admin/exec/pwd surface)
#   - under opt-in: invoked-method count + per-method response files
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/_lib.sh"
. "$SCRIPT_DIR/_rpc_classify.sh"
parse_common_args "$@" || exit 1
log "xmlrpc: $(wc -l < "$TARGETS") targets -> $OUT"

_XMLRPC_FUZZ_LIMIT="${ARANUM_RPC_FUZZ_LIMIT:-25}"
_XMLRPC_FUZZ_TIMEOUT="${ARANUM_RPC_FUZZ_TIMEOUT:-6}"

# Endpoint paths to try in order. WordPress's xmlrpc.php is the most
# common legitimate XML-RPC endpoint on the public Web; /RPC2 is the
# Unix cron-approved convention; /xmlrpc is the Apache XML-RPC default.
_XMLRPC_PATHS=(
    "/xmlrpc.php"
    "/xmlrpc"
    "/RPC2"
    "/api/xmlrpc"
    "/openserver/xml-rpc.cgi"
    "/"
)

_XMLRPC_LISTMETHODS='<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params/></methodCall>'

# TLS detection: 443, 4443, 8443, 9443, 10443 → https. Anything else http.
_xmlrpc_scheme_for_port() {
    case "$1" in
        443|4443|8443|9443|10443) echo "https" ;;
        *) echo "http" ;;
    esac
}

# Build a methodCall XML body for ($1=method_name, $2...=string params).
# For the introspection calls we only ever pass a single string arg.
_xmlrpc_call_body() {
    local name="$1"; shift
    local body='<?xml version="1.0"?><methodCall><methodName>'
    body+="$(printf '%s' "$name" | _xmlrpc_xml_escape)"
    body+='</methodName><params>'
    while [ $# -gt 0 ]; do
        body+='<param><value><string>'
        body+="$(printf '%s' "$1" | _xmlrpc_xml_escape)"
        body+='</string></value></param>'
        shift
    done
    body+='</params></methodCall>'
    printf '%s' "$body"
}

_xmlrpc_xml_escape() {
    sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'
}

_xmlrpc_post() {
    # $1=url  $2=payload-stdin
    local url="$1" payload="$2"
    printf '%s' "$payload" | \
        timeout "$((_XMLRPC_FUZZ_TIMEOUT + 2))" curl -sSk -m "$_XMLRPC_FUZZ_TIMEOUT" \
            -X POST \
            -H 'Content-Type: text/xml; charset=UTF-8' \
            -H 'User-Agent: aranum-xmlrpc-probe/1.0' \
            --data-binary @- \
            "$url" 2>/dev/null
}

# Parser scripts are embedded as string constants so `python3 -I -c` can
# run them while stdin stays free to carry the XML body. The earlier
# `python3 -I - <<'PY'` shape makes python read its script from stdin —
# which conflicts with piping the XML in, so `sys.stdin.read()` silently
# returned an empty string.
_XMLRPC_PY_METHOD_LIST='
import sys, xml.etree.ElementTree as ET
body = sys.stdin.read()
try:
    root = ET.fromstring(body)
except ET.ParseError:
    sys.exit(0)
# response/params/param/value/array/data/value/string
for s in root.iter("string"):
    t = (s.text or "").strip()
    if t:
        print(t)
'

_XMLRPC_PY_SIGNATURES='
import sys, xml.etree.ElementTree as ET
body = sys.stdin.read()
try:
    root = ET.fromstring(body)
except ET.ParseError:
    sys.exit(0)
# A valid signature set is response/params/param/value/array/data/value/array/...
params = root.find("./params/param/value")
if params is None:
    sys.exit(0)
outer = params.find("./array/data")
if outer is None:
    # Some servers return <string>undef</string> or a fault — no signatures.
    sys.exit(0)
for sig in outer.findall("./value/array/data"):
    types = []
    for v in sig.findall("./value"):
        inner = next(iter(v), None)
        if inner is None:
            types.append("unknown")
        else:
            types.append(inner.tag or "unknown")
    if types:
        print("\t".join(types))
'

_XMLRPC_PY_HELP='
import sys, xml.etree.ElementTree as ET
body = sys.stdin.read()
try:
    root = ET.fromstring(body)
except ET.ParseError:
    sys.exit(0)
s = root.find("./params/param/value/string")
if s is not None and s.text:
    # One-line it so the TSV stays single-row.
    print(" ".join(s.text.split())[:200])
'

# Parse method names out of a system.listMethods response.
# STDIN: XML body. STDOUT: one method name per line.
_xmlrpc_parse_method_list() {
    python3 -I -c "$_XMLRPC_PY_METHOD_LIST"
}

# Parse a methodSignature response.
# STDIN: XML body. STDOUT: one signature per line, TAB-separated types
#         (first column is the return type, rest are args).
_xmlrpc_parse_signatures() {
    python3 -I -c "$_XMLRPC_PY_SIGNATURES"
}

# Extract a methodHelp string.
# STDIN: XML body. STDOUT: one-line, truncated to 200 chars.
_xmlrpc_parse_help() {
    python3 -I -c "$_XMLRPC_PY_HELP"
}

while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    [ -z "${ip:-}" ] && continue
    [ -z "${port:-}" ] && port=80
    mkdir -p "$OUT/$ip"
    scheme="$(_xmlrpc_scheme_for_port "$port")"

    # IPv6 target host needs brackets.
    case "$ip" in *:*) host="[$ip]";; *) host="$ip";; esac

    found_any=0
    for path in "${_XMLRPC_PATHS[@]}"; do
        # Sanitize the path for the filename.
        slug="$(printf '%s' "$path" | tr '/.' '__' | sed 's/^_//')"
        [ -z "${slug:-}" ] && slug="root"
        base_prefix="$OUT/$ip/xmlrpc_${port}_${slug}"
        url="${scheme}://${host}:${port}${path}"

        body="$(_xmlrpc_post "$url" "$_XMLRPC_LISTMETHODS")"

        # A real XML-RPC server replies with <methodResponse>.
        if ! printf '%s' "$body" | grep -q '<methodResponse>'; then
            continue
        fi

        printf '%s' "$body" > "${base_prefix}.xml"
        found_any=1

        # Parse the method list robustly (python stdlib).
        methods_file="${base_prefix}_methods.txt"
        printf '%s' "$body" | _xmlrpc_parse_method_list | sort -u > "$methods_file"
        n_methods="$(wc -l < "$methods_file" | tr -d ' ')"

        hit "xmlrpc at $ip:$port$path answered system.listMethods: $n_methods method(s) returned — XML-RPC endpoint"

        # ----------------------------------------------------------------
        # Smart fuzz pass: introspect every method, classify, and (opt-in)
        # invoke every SAFE zero-arg method.
        # ----------------------------------------------------------------
        classified="${base_prefix}_methods-classified.tsv"
        printf 'method\tclass\tsignatures\thelp\n' > "$classified"

        safe_count=0; unsafe_count=0; critical_count=0; unknown_count=0
        invoked_count=0; invoked_ok=0
        fuzz_dir=""
        if rpc_invoke_safe_enabled; then
            fuzz_dir="${base_prefix}_fuzz"
            mkdir -p "$fuzz_dir"
        fi

        while IFS= read -r m; do
            [ -z "$m" ] && continue
            klass="$(rpc_classify "$m")"
            case "$klass" in
                SAFE)     safe_count=$((safe_count+1)) ;;
                UNSAFE)   unsafe_count=$((unsafe_count+1)) ;;
                CRITICAL) critical_count=$((critical_count+1)) ;;
                UNKNOWN)  unknown_count=$((unknown_count+1)) ;;
            esac

            # Fetch signature + help for every method (introspection reads
            # only — no state mutation).
            sig_body="$(_xmlrpc_post "$url" "$(_xmlrpc_call_body "system.methodSignature" "$m")")"
            help_body="$(_xmlrpc_post "$url" "$(_xmlrpc_call_body "system.methodHelp" "$m")")"
            sigs="$(printf '%s' "$sig_body" | _xmlrpc_parse_signatures | paste -sd ';' - || true)"
            helpd="$(printf '%s' "$help_body" | _xmlrpc_parse_help || true)"
            printf '%s\t%s\t%s\t%s\n' "$m" "$klass" "${sigs:-}" "${helpd:-}" >> "$classified"

            # Call out CRITICAL methods one-by-one so the operator sees
            # the specific surface (not just the count).
            case "$klass" in
                CRITICAL)
                    case "$m" in
                        pingback.ping)
                            crit "xmlrpc at $ip:$port$path exposes pingback.ping — WordPress SSRF primitive (CVE-2013-0235 class)" ;;
                        wp.getUsersBlogs)
                            crit "xmlrpc at $ip:$port$path exposes wp.getUsersBlogs — WordPress username-enum + credential-brute oracle" ;;
                        supervisor.*)
                            crit "xmlrpc at $ip:$port$path exposes $m — Supervisor XML-RPC admin surface" ;;
                        system.multicall)
                            crit "xmlrpc at $ip:$port$path exposes system.multicall — rate-limit bypass / pipelining primitive" ;;
                        *)
                            crit "xmlrpc at $ip:$port$path exposes $m — CRITICAL per rpc_classify (admin/exec/credential surface)" ;;
                    esac
                    ;;
            esac

            # Opt-in SAFE invocation: explicitly enabled AND one of:
            #   a) signature declares a zero-arg form (one typed column);
            #   b) signature is opaque or unimplemented (empty), in which
            #      case zero-arg is the safest attempt. A failed call on
            #      a method that needed args returns a <fault>, which we
            #      capture as a non-ok response without side effects.
            if [ -n "$fuzz_dir" ] && [ "$klass" = "SAFE" ] && \
               [ "$invoked_count" -lt "$_XMLRPC_FUZZ_LIMIT" ]; then
                _try_invoke=0
                if [ -z "${sigs:-}" ]; then
                    _try_invoke=1   # signature unavailable — attempt zero-arg
                elif printf '%s' "$sigs" | grep -qE '(^|;)[a-z]+(;|$)'; then
                    _try_invoke=1   # declared zero-arg form present
                fi
                if [ "$_try_invoke" = "1" ]; then
                    invoked_count=$((invoked_count+1))
                    safe_fname="$(printf '%s' "$m" | tr -c 'A-Za-z0-9._-' '_')"
                    resp="$(_xmlrpc_post "$url" "$(_xmlrpc_call_body "$m")")"
                    printf '%s' "$resp" > "$fuzz_dir/${safe_fname}.xml"
                    if printf '%s' "$resp" | grep -q '<methodResponse>' && \
                       ! printf '%s' "$resp" | grep -q '<fault>'; then
                        invoked_ok=$((invoked_ok+1))
                    fi
                fi
            fi
        done < "$methods_file"

        hit "xmlrpc at $ip:$port$path classified: SAFE=$safe_count UNSAFE=$unsafe_count CRITICAL=$critical_count UNKNOWN=$unknown_count"
        if [ -n "$fuzz_dir" ]; then
            hit "xmlrpc at $ip:$port$path smart-fuzz invoked $invoked_count SAFE zero-arg method(s), $invoked_ok returned data — see ${fuzz_dir#"$OUT/"}/"
        fi

        break   # first hit is enough per target; log the methods list and move on
    done

    if [ "$found_any" = "0" ]; then
        : > "$OUT/$ip/xmlrpc_${port}_no_match.txt"
    fi

    throttle_sleep
done < "$TARGETS"

cat >> "$OUT/_hints.txt" 2>/dev/null <<'EOF'

xmlrpc follow-ups:
  * WordPress /xmlrpc.php + pingback.ping — issue pingback to a
    controlled host to prove SSRF (RECON only; do NOT fire
    pingbacks at internal infra without authorization).
  * wp.getUsersBlogs with a candidate username/password is the
    canonical WordPress credential-stuffing surface — rate-limited
    per-IP by WAFs but often not at the application level.
  * Supervisor XML-RPC admin — supervisor.startProcess /
    supervisor.readProcessStderrLog can read arbitrary logs and
    start processes under the supervisor user.
  * The classified table (*methods-classified.tsv) lists every
    method's SAFE/UNSAFE/CRITICAL class plus its signature(s) and
    methodHelp text. UNKNOWN methods did not match the classifier's
    read/write pattern set — inspect the help column before invoking.
  * ARANUM_RPC_INVOKE_SAFE=1 re-runs this dispatcher with
    zero-arg SAFE methods invoked and responses captured in
    xmlrpc_<port>_<path>_fuzz/. CRITICAL and UNSAFE are never
    invoked, flag or no flag — invocation of those stays operator-
    driven per §9 invariant #1.
  * Any method whose name matches `/\.(system|admin|exec|shell)\./`
    is worth a manual follow-up with system.methodHelp and
    system.methodSignature — XML-RPC leaks argument types that
    tell you exactly how to craft a next call.
  * methods like `system.multicall` let you pipeline calls; attackers
    bypass per-method rate limits with it.
EOF

log "xmlrpc dispatcher done."
