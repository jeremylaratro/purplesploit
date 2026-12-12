#!/usr/bin/env bash
# enum-dns.sh — AXFR + SOA / NS / version.bind.
#
# Every `dig` here uses `+time=2 +retry=1` so a dead or filtered IP costs
# ~2s, not the dig default of ~15s (5s × 3 retries).  The outer per-host
# loop is fanned out across hosts via xargs -P, so a /24 of dead hosts
# costs max(ENUM_DNS_DIG_TIMEOUT · (1+retry) · 6queries) / parallelism
# ≈ 24s / 32 = ~1s wall, not 51 minutes.
#
# Env knobs (all optional, ENUM_DNS_* convention):
#   ENUM_DNS_DIG_TIMEOUT=2      per-dig +time= value (seconds)
#   ENUM_DNS_DIG_RETRY=1        per-dig +retry= value
#   ENUM_DNS_PARALLEL=32        per-host dig fan-out (clamped 1..128)
#   ENUM_DNS_RECON_TIMEOUT=300  wall-clock cap on dnsrecon per IP
#   ENUM_DNS_RECON_PARALLEL=8   dnsrecon fan-out (clamped 1..32)
#   ENUM_DNS_BRUTE_LIST=<path>  subdomain wordlist for dnsrecon brute
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/_lib.sh"
parse_common_args "$@" || exit 1
log "dns: $(wc -l < "$TARGETS") targets -> $OUT"

DIG_TIMEOUT="${ENUM_DNS_DIG_TIMEOUT:-${DNS_DIG_TIMEOUT:-2}}"
DIG_RETRY="${ENUM_DNS_DIG_RETRY:-${DNS_DIG_RETRY:-1}}"
DIG_ARGS=("+time=${DIG_TIMEOUT}" "+retry=${DIG_RETRY}")
DNS_RECON_TIMEOUT="${ENUM_DNS_RECON_TIMEOUT:-${DNS_RECON_TIMEOUT:-300}}"
DNS_PAR="${ENUM_DNS_PARALLEL:-32}"
if ! [[ "$DNS_PAR" =~ ^[1-9][0-9]*$ ]]; then DNS_PAR=32; fi
if [ "$DNS_PAR" -gt 128 ]; then DNS_PAR=128; fi
DNS_RECON_PAR="${ENUM_DNS_RECON_PARALLEL:-8}"
if ! [[ "$DNS_RECON_PAR" =~ ^[1-9][0-9]*$ ]]; then DNS_RECON_PAR=8; fi
if [ "$DNS_RECON_PAR" -gt 32 ]; then DNS_RECON_PAR=32; fi
BRUTE_LIST="${ENUM_DNS_BRUTE_LIST:-${DNS_BRUTE_LIST:-/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt}}"
# The 110k list is pathological on a slow resolver.  Fall back through
# smaller lists so a well-provisioned box uses the big one and a bare
# install still gets a usable brute-force.
for cand in \
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt" \
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt" \
    "/usr/share/dnsrecon/subdomains-top1mil-5000.txt"; do
    [ -f "$BRUTE_LIST" ] && break
    [ -f "$cand" ] && BRUTE_LIST="$cand" && break
done

IPS=$(ips_only "$TARGETS")

# Fan out per-host dig queries via xargs — each host's 6 queries still
# run serially inside the worker, but hosts are processed in parallel.
_dns_probe_one() {
    local ip="$1"
    mkdir -p "$OUT/$ip"
    local dig_args=("+time=${ENUM_DNS_DIG_TIMEOUT:-2}" "+retry=${ENUM_DNS_DIG_RETRY:-1}")
    dig "${dig_args[@]}" @"$ip" version.bind chaos txt +short \
        > "$OUT/$ip/version.txt" 2>&1 || true
    if [ -n "${ENUM_DOMAIN:-}" ]; then
        dig "${dig_args[@]}" @"$ip" "$ENUM_DOMAIN" axfr \
            > "$OUT/$ip/axfr_${ENUM_DOMAIN}.txt" 2>&1 || true
        local rr
        for rr in SOA NS MX TXT; do
            dig "${dig_args[@]}" @"$ip" "$ENUM_DOMAIN" "$rr" +short \
                > "$OUT/$ip/${rr}.txt" 2>&1 || true
        done
    fi
}
export -f _dns_probe_one
export OUT ENUM_DOMAIN ENUM_DNS_DIG_TIMEOUT ENUM_DNS_DIG_RETRY
printf '%s\n' $IPS | xargs -I{} -P "$DNS_PAR" \
    bash -c '_dns_probe_one "$@"' _ {} 2>/dev/null || true

# dnsrecon if available + domain known. Wall-clock cap keeps a hung
# subdomain brute-force from pinning the dispatcher for hours.  Fan out
# across hosts via xargs so N DCs run concurrently instead of serially.
if have dnsrecon && [ -n "${ENUM_DOMAIN:-}" ] && [ -f "$BRUTE_LIST" ]; then
    _dnsrecon_one() {
        local ip="$1"
        local rc
        timeout --kill-after=10 "$DNS_RECON_TIMEOUT" \
            dnsrecon -d "$ENUM_DOMAIN" -n "$ip" -t std,axfr,brt \
                     -D "$BRUTE_LIST" \
                > "$OUT/dnsrecon_${ip}.txt" 2>&1
        rc=$?
        if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
            # Mark truncation inside the output file so the operator sees
            # it even if the miss line is lost in the stream.
            echo "[aranum] dnsrecon hit ${DNS_RECON_TIMEOUT}s wall clock — output is partial" \
                >> "$OUT/dnsrecon_${ip}.txt"
        fi
    }
    export -f _dnsrecon_one
    export DNS_RECON_TIMEOUT BRUTE_LIST
    printf '%s\n' $IPS | xargs -I{} -P "$DNS_RECON_PAR" \
        bash -c '_dnsrecon_one "$@"' _ {} 2>/dev/null || true
elif have dnsrecon && [ -n "${ENUM_DOMAIN:-}" ]; then
    miss "dnsrecon wordlist not found at $BRUTE_LIST — skipping brute force (set ENUM_DNS_BRUTE_LIST to override)"
fi

log "dns dispatcher done."
