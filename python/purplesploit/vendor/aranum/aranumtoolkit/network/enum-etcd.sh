#!/usr/bin/env bash
# enum-etcd.sh — etcd (k8s control-plane KV store) enumeration.
#
# etcd holds every Kubernetes Secret in plaintext (or AES-CBC keyed with a
# locally-stored encryption key — often not enabled). Unauth read access to
# etcd = full cluster secret exfil + the ability to read API server certs.
#
# READ-ONLY: only GET on /v2/keys (v2 legacy) and /v3 endpoint discovery.
# Never POST/PUT/DELETE.

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/_lib.sh"
parse_common_args "$@" || exit 1
log "etcd: $(wc -l < "$TARGETS") targets -> $OUT"

if ! have curl; then
    miss "curl not installed — etcd dispatcher cannot probe"
    exit 0
fi

while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    h="$ip"; [[ "$ip" == *:* ]] && h="[$ip]"
    out_dir="$OUT/${ip}_${port}"; mkdir -p "$out_dir"

    # 2379 = client port (HTTPS in modern k8s), 2380 = peer port (cluster-internal)
    for scheme in http https; do
        base="${scheme}://${h}:${port}"
        # ---------- version ----------
        # GET, not HEAD: etcd's HTTP gateway returns 405 for HEAD on /version
        # (confirmed live: HEAD=405/GET=200), so a HEAD status-gate would skip the
        # whole probe — including the v2-keys unauth-read CRITICAL below — on a
        # reachable cluster. One GET captures the status and the body.
        code=$(curl -ks --connect-timeout 5 --max-time 10 \
                    -o "$out_dir/version_${scheme}.json" -w '%{http_code}' \
                    "$base/version" 2>/dev/null)
        if [ "$code" = "000" ] || [ "$code" != "200" ]; then
            rm -f "$out_dir/version_${scheme}.json"
            continue
        fi
        if [ "$code" = "200" ]; then
            # ---------- v2 keys (legacy etcd v2 API; disabled by default in 3.5+,
            # removed in 3.6) ----------
            # Capture the status: a cluster with v2 off answers /v2/keys with HTTP
            # 404 "404 page not found" — a non-empty body with no auth phrase — so
            # gating only on "non-empty && not unauthorized" reports a false
            # CRITICAL. Require 200 AND the etcd v2 JSON envelope ("action"/"node")
            # before claiming an unauth read. (REVIEW-020 follow-up.)
            v2code=$(curl -ks --connect-timeout 5 --max-time 15 \
                        -o "$out_dir/v2_keys_${scheme}.json" -w '%{http_code}' \
                        "$base/v2/keys/?recursive=true" 2>/dev/null)
            if [ "$v2code" = "200" ] \
               && grep -q '"action"[[:space:]]*:' "$out_dir/v2_keys_${scheme}.json" 2>/dev/null \
               && grep -q '"node"[[:space:]]*:' "$out_dir/v2_keys_${scheme}.json" 2>/dev/null \
               && ! grep -qi 'unauthorized\|requires authentication' "$out_dir/v2_keys_${scheme}.json"; then
                err "CRITICAL: $base/v2/keys/?recursive=true returned data — etcd v2 unauth read"
            else
                rm -f "$out_dir/v2_keys_${scheme}.json"
            fi

            # ---------- v3 endpoint discovery (post-3.0 grpc-gateway) ----------
            # /version + /metrics work over HTTP/1.1; full v3 needs gRPC. Require a
            # 200 and the Prometheus etcd_ metric prefix so a non-200/other body is
            # neither graded nor left as a scannable artifact.
            mcode=$(curl -ks --connect-timeout 5 --max-time 10 \
                        -o "$out_dir/metrics_${scheme}.txt" -w '%{http_code}' \
                        "$base/metrics" 2>/dev/null)
            if [ "$mcode" = "200" ] \
               && grep -q '^etcd_' "$out_dir/metrics_${scheme}.txt" 2>/dev/null; then
                err "CRITICAL: $base/metrics exposes etcd internals without auth"
            else
                rm -f "$out_dir/metrics_${scheme}.txt"
            fi
        fi
    done
done < "$TARGETS"

cat > "$OUT/_hints.txt" <<'EOF'
etcd follow-ups:
  * Unauth /v2/keys/?recursive=true on a k8s control-plane host returns the
    ENTIRE cluster state including secrets, kubelet TLS certs, and the
    apiserver's signing keys. This is full-cluster compromise.
  * v3 API (post-3.0 default) is gRPC; use etcdctl with --insecure-skip-tls-verify:
      etcdctl --endpoints=https://<ip>:2379 --insecure-transport \
        --insecure-skip-tls-verify get / --prefix --keys-only
  * Peer port 2380 is cluster-internal; if reachable externally with
    --peer-cert-allowed-cn unset, an attacker can join the cluster.
EOF

log "etcd dispatcher done."
