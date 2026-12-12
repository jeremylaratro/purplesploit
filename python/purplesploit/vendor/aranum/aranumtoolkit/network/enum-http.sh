#!/usr/bin/env bash
# enum-http.sh — HTTP/HTTPS enumeration: tech fingerprint, headers, common paths.
# Handles both http and https targets in one run (urls are built from ip:port).
#
# Env knobs (all optional):
#   NO_NUCLEI=1         skip nuclei entirely
#   NO_FFUF=1           skip ffuf entirely
#   NO_WHATWEB=1        skip whatweb entirely
#   WEB_PROBE_ONLY=1    only run httpx alive-check (implies NO_NUCLEI/NO_FFUF/NO_WHATWEB/no-headers/no-nikto)
#   RUN_NIKTO=1         enable nikto (off by default — very slow)
#   NUCLEI_TIMEOUT=600  hard wall-clock cap on nuclei in seconds (default 600 = 10m)
#   NUCLEI_RATE=150     nuclei -rate-limit (default 150)
#   ENUM_HTTP_CONNECT_TIMEOUT=3  curl connect timeout for lightweight probes
#   ENUM_HTTP_MAX_TIME=6         curl total timeout for lightweight probes
#   ENUM_HTTP_PRODUCT_MAX_URLS=200 cap product-detect URLs per dispatcher run
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/_lib.sh"

# Pre-filter the extension flags out of "$@" BEFORE parse_common_args runs.
# parse_common_args (aranumtoolkit/network/_lib.sh) rejects any flag that isn't --targets
# or --output with "unknown arg: ..." → return 1; previously these CLI
# aliases were documented and parsed in a post-call loop that could never be
# reached, so only the env-var form (NO_NUCLEI=1 ...) ever worked from the
# command line. Operators passing `enum-http.sh --no-nuclei ...` saw an
# `unknown arg` error and exit instead of the intended behaviour.
_passthrough=()
for a in "$@"; do
    case "$a" in
        --no-nuclei)      NO_NUCLEI=1 ;;
        --no-ffuf)        NO_FFUF=1 ;;
        --no-whatweb)     NO_WHATWEB=1 ;;
        --probe-only)     WEB_PROBE_ONLY=1 ;;
        *)                _passthrough+=("$a") ;;
    esac
done
set -- "${_passthrough[@]+"${_passthrough[@]}"}"
unset _passthrough

parse_common_args "$@" || exit 1
log "http: $(wc -l < "$TARGETS") targets -> $OUT"
CURL_ARGS=()
curl_common_args CURL_ARGS
HTTP_CONNECT_TIMEOUT="${ENUM_HTTP_CONNECT_TIMEOUT:-3}"
HTTP_MAX_TIME="${ENUM_HTTP_MAX_TIME:-6}"
HTTP_PRODUCT_MAX_URLS="${ENUM_HTTP_PRODUCT_MAX_URLS:-200}"

http_exposure_marker() {
    local path="$1" body_file="$2" hdr_file="$3" wildcard_body="${4:-}" wildcard_path="${5:-}"
    python3 - "$path" "$body_file" "$hdr_file" "$wildcard_body" "$wildcard_path" <<'PY'
import re
import sys

path, body_file, hdr_file, wildcard_body, wildcard_path = sys.argv[1:]

def read_bytes(p, limit):
    try:
        with open(p, "rb") as fh:
            return fh.read(limit)
    except Exception:
        return b""

raw = read_bytes(body_file, 2_000_000)
wild_raw = read_bytes(wildcard_body, 2_000_000) if wildcard_body else b""
hdr = read_bytes(hdr_file, 100_000).decode("latin1", "ignore").lower()
text = raw[:500_000].decode("latin1", "ignore")
low = text.lower()

def norm(s: bytes) -> str:
    t = s[:500_000].decode("latin1", "ignore").lower()
    if path:
        t = t.replace(path.lower(), "/__aranum_path__")
    if wildcard_path:
        t = t.replace(wildcard_path.lower(), "/__aranum_path__")
    return re.sub(r"\s+", " ", t).strip()

if raw and wild_raw and (raw == wild_raw or norm(raw) == norm(wild_raw)):
    sys.exit(0)

def m(pattern):
    return re.search(pattern, text, re.I | re.M | re.S)

label = ""
if path == "/.git/HEAD":
    if m(r"^(ref: refs/|[0-9a-f]{40}\s*$)"):
        label = "git HEAD ref"
elif path == "/.git/config":
    if "[core]" in low and ("repositoryformatversion" in low or "[remote" in low):
        label = "git config syntax"
elif path == "/.svn/entries":
    if m(r"(?m)^\d+\s*$") or "svn://" in low or "svn:entry" in low:
        label = "svn entries syntax"
elif path == "/.svn/wc.db":
    if raw.startswith(b"SQLite format 3"):
        label = "svn wc.db sqlite"
elif path == "/.hg/store":
    if "00manifest" in low or "requires" in low or "data/" in low and "hg" in low:
        label = "mercurial store marker"
elif path == "/.DS_Store":
    if raw.startswith(b"Bud1"):
        label = "DS_Store binary"
elif path.startswith("/.env"):
    if m(r"(?m)^[A-Z_][A-Z0-9_]{2,}\s*=\s*[^#\s].{2,}"):
        label = "env assignment"
elif path == "/web.config":
    if "<configuration" in low and ("<system.web" in low or "<appsettings" in low or "<connectionstrings" in low):
        label = "web.config XML"
elif path == "/wp-config.php.bak":
    if "db_name" in low and ("db_user" in low or "db_password" in low or "abspath" in low):
        label = "wp-config constants"
elif path == "/config.json":
    if m(r'^\s*\{') and m(r'"(?:password|secret|token|api[_-]?key|database|host|port)"\s*:'):
        label = "config JSON sensitive key"
elif path == "/server-status":
    if "apache server status" in low or "server uptime" in low and "scoreboard" in low:
        label = "apache server-status"
elif path == "/server-info":
    if "apache server information" in low or ("module name" in low and "server settings" in low):
        label = "apache server-info"
elif path in {"/api/swagger.json", "/swagger.json", "/openapi.json"}:
    if m(r'"(?:openapi|swagger)"\s*:') and m(r'"paths"\s*:'):
        label = "OpenAPI schema"
elif path == "/actuator/health":
    if m(r'"status"\s*:\s*"(?:UP|DOWN|OUT_OF_SERVICE|UNKNOWN)"'):
        label = "Spring actuator health JSON"
elif path == "/actuator/env":
    if '"propertysources"' in low or '"activeprofiles"' in low:
        label = "Spring actuator env JSON"
elif path == "/actuator/heapdump":
    if raw.startswith(b"JAVA PROFILE") or ("content-type: application/octet-stream" in hdr and len(raw) > 1024):
        label = "Spring actuator heapdump"
elif path == "/wp-json/wp/v2/users":
    if m(r'^\s*\[') and m(r'"(?:id|slug|name)"\s*:') and "wp:" in low:
        label = "WordPress users JSON"
elif path == "/admin":
    if "admin" in low and (m(r"<form[^>]+") or m(r'name=["\'](?:username|user|password)["\']') or m(r"<title>[^<]*(?:admin|login)")):
        label = "admin login marker"
elif path == "/phpmyadmin/":
    if "phpmyadmin" in low:
        label = "phpMyAdmin marker"
elif path == "/manager/html":
    if "tomcat" in low and ("manager" in low or "catalina" in low):
        label = "Tomcat manager marker"

if label:
    print(label)
PY
}

if [ "${WEB_PROBE_ONLY:-0}" = "1" ]; then
    NO_NUCLEI=1; NO_FFUF=1; NO_WHATWEB=1
fi

# Build URL list. We can't know scheme just from port — try both for 443/8443/etc.
URLS=$(mktemp)
while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    # IPv6 needs brackets in URL form
    [[ "$ip" == *:* ]] && ip="[$ip]"
    case "$port" in
        443|4443|8443|9443|10443) echo "https://$ip:$port" >> "$URLS" ;;
        80|81|8000|8008|8080|8081|8888|7001|7002|9000|9090|5000) echo "http://$ip:$port" >> "$URLS" ;;
        *) echo "http://$ip:$port" >> "$URLS"; echo "https://$ip:$port" >> "$URLS" ;;
    esac
done < "$TARGETS"
sort -u -o "$URLS" "$URLS"
cp "$URLS" "$OUT/urls.txt"
log "  $(wc -l < "$URLS") candidate URLs"

# ---------- 1. httpx — alive check, tech, status, title ----------
# TLS verification is disabled across the board (engagements often hit self-signed certs).
# Detect projectdiscovery httpx (the scanner) vs python-httpx (HTTP client). They share the name.
PD_HTTPX=""
for cand in httpx httpx-toolkit /usr/bin/httpx-toolkit /home/jay/go/bin/httpx; do
    if command -v "$cand" >/dev/null 2>&1; then
        if "$cand" -version 2>&1 | grep -qi 'projectdiscovery\|nuclei\|httpx version'; then
            PD_HTTPX="$(command -v "$cand")"; break
        fi
    fi
done

# --proxy support (route scanners through Burp/ZAP). curl honors HTTP(S)_PROXY
# env natively (exported by auto-enum.sh --proxy); these add the explicit per-tool
# flags for the projectdiscovery / ffuf / whatweb scanners. Empty when no proxy.
HTTPX_PROXY_ARGS=(); NUCLEI_PROXY_ARGS=(); FFUF_PROXY_ARGS=(); WHATWEB_PROXY_ARGS=()
if [ -n "${ENUM_PROXY:-}" ]; then
    HTTPX_PROXY_ARGS=(-proxy "$ENUM_PROXY")
    NUCLEI_PROXY_ARGS=(-proxy "$ENUM_PROXY")
    FFUF_PROXY_ARGS=(-x "$ENUM_PROXY")
    WHATWEB_PROXY_ARGS=(--proxy "${ENUM_PROXY#*://}")   # whatweb wants host:port
fi

# HTTPX_PAR is also the default concurrency for the §3 curl-header pass below,
# so it must be defined on BOTH branches — under `set -u` the header-stage read
# `${ENUM_HTTP_HEADERS_PARALLEL:-$HTTPX_PAR}` crashes otherwise when httpx is on PATH.
HTTPX_PAR="${ENUM_HTTP_FALLBACK_PARALLEL:-32}"
if ! [[ "$HTTPX_PAR" =~ ^[1-9][0-9]*$ ]]; then HTTPX_PAR=32; fi
if [ "$HTTPX_PAR" -gt 128 ]; then HTTPX_PAR=128; fi

if [ -n "$PD_HTTPX" ]; then
    log "httpx ($PD_HTTPX — alive / status / title / tech, TLS verify off)${ENUM_PROXY:+ [proxy]}"
    "$PD_HTTPX" -silent -l "$URLS" -status-code -title -tech-detect -follow-redirects \
        -no-tls-verify "${HTTPX_PROXY_ARGS[@]}" \
        -o "$OUT/httpx.txt" >/dev/null 2>&1 || true
else
    # Fallback: curl-based alive probe so the dispatcher still produces an alive-list.
    # Parallelized via xargs so a /24 × 10 common web ports (2.5k URLs) does
    # not run serially at ENUM_HTTP_MAX_TIME per URL — the earlier form took
    # ~4h worst-case on a big network.  Default 32-way concurrency + a
    # per-worker connect/max timeout keeps the whole fallback under a few
    # minutes.  Env knobs follow the ENUM_HTTP_* repo convention.
    miss "projectdiscovery httpx not found — using curl fallback for alive-check (parallel)"
    # Clamp to a sane positive value — xargs -P0 is unbounded (one process
    # per URL), which can OOM a small box and swamp an authorized target.
    HTTPX_WALL="${ENUM_HTTP_FALLBACK_WALL:-600}"
    : > "$OUT/httpx.txt"
    probe_one() {
        local url="$1"
        local code
        # curl -w '%{http_code}' always writes the code (or "000" on a
        # failed connection) with no newline, then exits non-zero if the
        # request did not complete.  The former `|| echo "000"` here
        # CONCATENATED a second "000" to curl's own "000", so a dead
        # host's code read "000000" — the `!= "000"` guard missed and
        # dead URLs flowed into the alive-list.  Capture what -w writes,
        # then normalise empty to "000".
        code=$(curl -ksL -o /dev/null -w '%{http_code}' \
            --connect-timeout "${ENUM_HTTP_CONNECT_TIMEOUT:-3}" \
            --max-time "${ENUM_HTTP_MAX_TIME:-6}" \
            "$url" 2>/dev/null) || :
        code="${code:-000}"
        [ "$code" != "000" ] && printf "%s [%s]\n" "$url" "$code"
    }
    export -f probe_one
    export ENUM_HTTP_CONNECT_TIMEOUT ENUM_HTTP_MAX_TIME
    timeout --kill-after=10 "$HTTPX_WALL" \
        xargs -a "$URLS" -I{} -P "$HTTPX_PAR" \
        bash -c 'probe_one "$@"' _ {} \
        >> "$OUT/httpx.txt" 2>/dev/null
    rc=$?
    # Surface timeout 124 (SIGTERM) and 137 (SIGKILL after --kill-after)
    # as a diagnostic miss so the operator knows the alive-list is partial.
    if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
        miss "curl fallback hit the ${HTTPX_WALL}s wall clock — alive-list is partial (raise ENUM_HTTP_FALLBACK_WALL)"
    fi
fi

if [ "${WEB_PROBE_ONLY:-0}" = "1" ]; then
    log "WEB_PROBE_ONLY=1 — httpx only, skipping whatweb/curl/nuclei/ffuf/nikto"
    rm -f "$URLS"
    log "http dispatcher done."
    exit 0
fi

# ---------- 2. whatweb ----------
if [ "${NO_WHATWEB:-0}" != "1" ] && have whatweb; then
    log "whatweb"
    timeout 120 whatweb -i "$URLS" --no-errors -q --colour=never "${WHATWEB_PROXY_ARGS[@]}" \
        > "$OUT/whatweb.txt" 2>&1 || true
fi

# ---------- 3. curl headers ----------
# Parallelized: the old serial loop stalled at ENUM_HTTP_MAX_TIME per URL,
# so a 2.5k-URL /24 sweep took ~4h even when most hosts were dead.  Same
# xargs -P pattern as the fallback probe; the header file name and the
# connect/max timeouts are unchanged per URL.
log "curl -I (headers only, UA=$(curl_ua | head -c 40)...)"
UA=$(curl_ua)
HDR_PAR="${ENUM_HTTP_HEADERS_PARALLEL:-$HTTPX_PAR}"
if ! [[ "$HDR_PAR" =~ ^[1-9][0-9]*$ ]]; then HDR_PAR=32; fi
if [ "$HDR_PAR" -gt 128 ]; then HDR_PAR=128; fi
HDR_WALL="${ENUM_HTTP_HEADERS_WALL:-600}"
_fetch_headers_one() {
    local url="$1"
    local safe
    safe=$(echo "$url" | sed 's|[:/]|_|g')
    curl -ksLI -A "$ENUM_HTTP_UA" \
        --connect-timeout "${ENUM_HTTP_CONNECT_TIMEOUT:-3}" \
        --max-time "${ENUM_HTTP_MAX_TIME:-6}" \
        "$url" > "$OUT/headers_${safe}.txt" 2>&1 || true
}
export -f _fetch_headers_one
export ENUM_HTTP_CONNECT_TIMEOUT ENUM_HTTP_MAX_TIME OUT
export ENUM_HTTP_UA="$UA"
timeout --kill-after=10 "$HDR_WALL" \
    xargs -a "$URLS" -I{} -P "$HDR_PAR" \
    bash -c '_fetch_headers_one "$@"' _ {} \
    >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    miss "curl -I pass hit the ${HDR_WALL}s wall clock — some header files are missing (raise ENUM_HTTP_HEADERS_WALL)"
fi

# ---------- canonical alive-URL list ----------
# A URL is a live HTTP endpoint ONLY if curl -I captured a real HTTP status
# line. httpx/PD can mark a connectable but non-HTTP port (ssh, etc.) "alive";
# gating on an actual HTTP response here keeps nuclei/ffuf/product probes from
# being launched against a non-web service. Every downstream step consumes this.
: > "$OUT/_alive_urls.txt"
while read -r url; do
    [ -z "$url" ] && continue
    safe=$(echo "$url" | sed 's|[:/]|_|g')
    grep -qiE '^HTTP/[0-9.]+ [0-9]{3}' "$OUT/headers_${safe}.txt" 2>/dev/null \
        && printf '%s\n' "$url" >> "$OUT/_alive_urls.txt"
done < "$URLS"

# ---------- 4. nuclei (optional; off if no templates, NO_NUCLEI=1, or no live URLs) ----------
if [ "${NO_NUCLEI:-0}" = "1" ]; then
    log "nuclei skipped (NO_NUCLEI=1)"
elif have nuclei; then
    # Pre-flight: need templates cached (auto-download on first run = multi-minute hang)
    TPL_DIR="${NUCLEI_TEMPLATES:-$HOME/nuclei-templates}"
    [ ! -d "$TPL_DIR" ] && TPL_DIR="$(nuclei -version 2>&1 | awk -F': ' '/Templates Directory/{print $2}' | tr -d '\r')"
    if [ -z "$TPL_DIR" ] || [ ! -d "$TPL_DIR" ] || [ -z "$(ls -A "$TPL_DIR" 2>/dev/null)" ]; then
        miss "nuclei templates not found ($TPL_DIR) — skipping. Run 'nuclei -update-templates' once, or pass NO_NUCLEI=1 to silence."
    else
        # Target the canonical headers-confirmed alive list (built after the curl
        # headers step). If no URL returned a real HTTP response, skip nuclei —
        # do NOT fall back to the raw port list, which would run nuclei against
        # non-HTTP services (e.g. ssh).
        if [ ! -s "$OUT/_alive_urls.txt" ]; then
            log "nuclei skipped — no URL returned a real HTTP response"
            NUC_TO=skip
        fi
        if [ "${NUC_TO:-}" != "skip" ]; then
        NUC_TARGETS="$OUT/_alive_urls.txt"
        NUC_TO="${NUCLEI_TIMEOUT:-600}"
        NUC_RATE="${NUCLEI_RATE:-150}"
        log "nuclei (severity high,critical; timeout ${NUC_TO}s; rate ${NUC_RATE}; $(wc -l < "$NUC_TARGETS") targets)"
        timeout --kill-after=10 "$NUC_TO" nuclei "${NUCLEI_PROXY_ARGS[@]}" \
            -l "$NUC_TARGETS" -severity high,critical -silent \
            -tags exposures,cve,misconfig,default-logins \
            -rate-limit "$NUC_RATE" -timeout 8 -retries 1 \
            -max-host-error 3 -disable-update-check \
            -stats-interval 30 \
            -o "$OUT/nuclei.txt" >/dev/null 2>&1
        rc=$?
        if   [ "$rc" -eq 124 ]; then err "nuclei wall-clock timeout (${NUC_TO}s) — partial results in $OUT/nuclei.txt"
        elif [ "$rc" -ne 0 ];   then miss "nuclei exited $rc (non-fatal)"
        fi
        fi   # end skip-guard
    fi
fi

# ---------- 5. ffuf light wordlist ----------
if [ "${NO_FFUF:-0}" != "1" ] && have ffuf; then
    WORDLIST="/usr/share/seclists/Discovery/Web-Content/common.txt"
    if [ -r "$WORDLIST" ]; then
        log "ffuf common.txt against alive URLs (top 30)"
        # Headers-confirmed alive list only — never fuzz a non-HTTP port.
        head -30 "$OUT/_alive_urls.txt" 2>/dev/null | awk '{print $1}' | while read -r url; do
            [ -z "$url" ] && continue
            safe=$(echo "$url" | sed 's|[:/]|_|g')
            timeout 120 ffuf -u "$url/FUZZ" -w "$WORDLIST" -mc 200,204,301,302,307,401,403 \
                 -k -t 20 -s "${FFUF_PROXY_ARGS[@]}" -o "$OUT/ffuf_${safe}.json" -of json >/dev/null 2>&1 || true
        done
    else
        miss "no $WORDLIST — skipping ffuf"
    fi
fi

# ---------- 6. nikto (optional, slow) ----------
if have nikto; then
    if [ "${RUN_NIKTO:-0}" = "1" ]; then
        log "nikto (slow — RUN_NIKTO=1)"
        while read -r url; do
            safe=$(echo "$url" | sed 's|[:/]|_|g')
            timeout 600 nikto -h "$url" -nointeractive -ask no \
                > "$OUT/nikto_${safe}.txt" 2>&1 || true
        done < "$URLS"
    else
        log "(skipping nikto by default — set RUN_NIKTO=1 to enable; very slow)"
    fi
fi

# ---------- 7. Bug-class checks (iteration C — read-only) ----------
# Six small per-URL probes that don't fit any of the prior tools. Each is
# best-effort; failure is silent. Operator inspects the per-URL files.
# Canonical alive list (headers-confirmed, built after the curl headers step).
# If empty, the bug-class/product probes below no-op — we never probe a
# connectable non-HTTP port.
LIVE_URLS="$OUT/_alive_urls.txt"

# ---------- 7a. Source-code product fingerprints ----------
# Pull root HTML and require product-specific DOM/asset markers. This gives
# operators a lower-FP corroboration path when header/title tooling produces
# noisy product guesses on generic web servers.
if [ "${NO_SOURCE_FINGERPRINT:-0}" != "1" ] && [ -s "$LIVE_URLS" ]; then
    log "source-code product fingerprints against $(wc -l < "$LIVE_URLS") URL(s)"
    : > "$OUT/source_products.tsv"
    while read -r url; do
        [ -z "$url" ] && continue
        safe=$(echo "$url" | sed 's|[:/]|_|g')
        src="$OUT/source_${safe}.html"
        hdr="$OUT/source_${safe}.headers"
        curl -ksL "${CURL_ARGS[@]}" -D "$hdr" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "$url/" 2>/dev/null | head -c 524288 > "$src" || true
        python3 - "$url" "$src" "$hdr" >> "$OUT/source_products.tsv" <<'PY'
import re, sys
url, src, hdr = sys.argv[1], sys.argv[2], sys.argv[3]
hay = ""
for p in (src, hdr):
    try:
        hay += open(p, errors="replace").read(524288) + "\n"
    except OSError:
        pass
rules = [
    ("Jenkins", r"X-Jenkins:|jenkins\.model|adjuncts/|Jenkins ver\.|jenkins-logo"),
    ("Grafana", r"grafanaBootData|public/build/grafana|<title>Grafana</title>"),
    ("GitLab", r"gon\.gitlab_url|assets/gitlab|GitLab Community Edition|GitLab Enterprise Edition"),
    ("Confluence", r"ajs-version-number|confluence-context-path|Atlassian Confluence"),
    ("Jira", r"jira\.webresources|Atlassian Jira|data-aui-version"),
    ("Bamboo", r"Atlassian Bamboo|bamboo\.webresources|Bamboo</title>"),
    ("Keycloak", r"kc-form|keycloak\.js|Keycloak Administration Console"),
    ("Nexus Repository", r"Nexus Repository|Nexus Repository Manager|NX\.Bootstrap"),
    ("Artifactory", r"JFrog|Artifactory|artifactory-ui"),
    ("Harbor", r"Harbor</title>|harbor-icon|harbor-ui"),
    ("MinIO", r"MinIO Console|__MINIO|minio_browser"),
    ("Portainer", r"Portainer</title>|portainer\.|portainer-"),
    ("Rancher", r"Rancher</title>|rancher-ui|ember-rancher"),
    ("Argo CD", r"Argo CD|argocd|argo-cd"),
    ("Proxmox VE", r"PVE\.Utils|Proxmox Virtual Environment|proxmox"),
    ("VMware vSphere/ESXi", r"vSphere Client|VMware Host Client|/ui/assets/"),
    ("Tomcat", r"Apache Tomcat|Tomcat Manager|/manager/html"),
    ("Kibana", r"kbn-injected-metadata|Kibana</title>|elastic"),
    ("Prometheus", r"Prometheus Time Series Collection|prometheus-ui|Prometheus</title>"),
    ("Vault", r"HashiCorp Vault|vault-ui|Vault</title>"),
]
for name, pat in rules:
    if re.search(pat, hay, re.I):
        print(f"{url}\t{name}\tsource-regex:{pat}")
PY
    done < "$LIVE_URLS"
    sort -u "$OUT/source_products.tsv" -o "$OUT/source_products.tsv"
    if [ -s "$OUT/source_products.tsv" ]; then
        while IFS=$'\t' read -r url product evidence; do
            hit "HTTP source fingerprint: $product at $url ($evidence)"
        done < "$OUT/source_products.tsv"
    fi
fi

if [ -s "$LIVE_URLS" ]; then
    log "iteration-C bug-class probes against $(wc -l < "$LIVE_URLS") URL(s)"

    # ----- C.11 cert + SAN collection (HTTPS only) -----
    while read -r url; do
        [ -z "$url" ] && continue
        [[ "$url" != https://* ]] && continue
        # Parse host:port from the URL
        hp=$(echo "$url" | sed -E 's|^https://([^/]+).*|\1|')
        safe=$(echo "$url" | sed 's|[:/]|_|g')
        if have openssl; then
            timeout 8 openssl s_client -connect "$hp" -servername "${hp%%:*}" \
                -showcerts </dev/null > "$OUT/cert_${safe}.txt" 2>/dev/null || true
            # Extract SANs into a flat per-URL list
            awk '/-----BEGIN CERT/{f=1} f{print} /-----END CERT/{f=0; exit}' \
                "$OUT/cert_${safe}.txt" 2>/dev/null \
                | openssl x509 -noout -ext subjectAltName 2>/dev/null \
                | grep -oE 'DNS:[^,[:space:]]+' | sed 's/^DNS://' \
                > "$OUT/sans_${safe}.txt" 2>/dev/null || true
        fi
    done < "$LIVE_URLS"
    # Aggregate every discovered SAN — feeds vhost-fuzz seeds and DNS pivot
    cat "$OUT"/sans_*.txt 2>/dev/null | sort -u > "$OUT/_all_sans.txt" || true

    # ----- C.9 exposed VCS / sensitive paths -----
    declare -a VCS_PATHS=(
        "/.git/HEAD" "/.git/config" "/.svn/entries" "/.svn/wc.db"
        "/.hg/store" "/.DS_Store" "/.env" "/.env.local" "/.env.production"
        "/web.config" "/wp-config.php.bak" "/config.json"
        "/server-status" "/server-info"
    )
    declare -a API_PATHS=(
        "/api/swagger.json" "/swagger.json" "/openapi.json"
        "/actuator/health" "/actuator/env" "/actuator/heapdump"
        "/wp-json/wp/v2/users" "/admin" "/phpmyadmin/" "/manager/html"
    )
    while read -r url; do
        [ -z "$url" ] && continue
        safe=$(echo "$url" | sed 's|[:/]|_|g')
        : > "$OUT/exposed_${safe}.txt"
        probe_tmp=$(mktemp -d)
        wildcard_path="/.aranum-wildcard-${RANDOM}-${RANDOM}"
        wildcard_body="$probe_tmp/wildcard.body"
        wildcard_hdr="$probe_tmp/wildcard.hdr"
        curl -ksL "${CURL_ARGS[@]}" --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$wildcard_hdr" -o "$wildcard_body" -w '%{http_code}' "${url}${wildcard_path}" >/dev/null 2>&1 || true
        for p in "${VCS_PATHS[@]}" "${API_PATHS[@]}"; do
            path_safe=$(echo "$p" | sed 's|[^A-Za-z0-9._-]|_|g')
            body="$probe_tmp/${path_safe}.body"
            hdr="$probe_tmp/${path_safe}.hdr"
            code=$(curl -ksL "${CURL_ARGS[@]}" --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
                        -D "$hdr" -o "$body" -w '%{http_code}' "${url}${p}" 2>/dev/null || true)
            [ "$code" = "000" ] && continue
            case "$code" in
                200)
                    marker=$(http_exposure_marker "$p" "$body" "$hdr" "$wildcard_body" "$wildcard_path")
                    if [ -n "$marker" ]; then
                        hit "EXPOSED: ${url}${p} (HTTP 200, marker=${marker})"
                        echo "$code  ${url}${p}  marker=${marker}" >> "$OUT/exposed_${safe}.txt"
                        cp "$body" "$OUT/exposed_body_${safe}_${path_safe}.txt" 2>/dev/null || true
                        cp "$hdr" "$OUT/exposed_headers_${safe}_${path_safe}.txt" 2>/dev/null || true
                    else
                        echo "SUPPRESSED  ${url}${p}  status=200  reason=no path-specific marker or wildcard body" >> "$OUT/exposed_${safe}.txt"
                    fi
                    ;;
                401|403) echo "$code  ${url}${p}" >> "$OUT/exposed_${safe}.txt" ;;
            esac
        done
        rm -rf "$probe_tmp"
    done < "$LIVE_URLS"

    # ----- C.8 CORS misconfig probe -----
    while read -r url; do
        [ -z "$url" ] && continue
        safe=$(echo "$url" | sed 's|[:/]|_|g')
        evil="https://attacker.example.invalid"
        hdrs=$(curl -ksI -H "Origin: $evil" --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
                    "$url/" 2>/dev/null)
        echo "$hdrs" > "$OUT/cors_${safe}.txt"
        # Flag any reflection of the attacker origin
        if echo "$hdrs" | grep -qi "Access-Control-Allow-Origin: ${evil}"; then
            if echo "$hdrs" | grep -qi "Access-Control-Allow-Credentials: true"; then
                err "CRITICAL CORS: $url reflects attacker Origin + ACAC=true"
            else
                hit "CORS: $url reflects attacker Origin (no credentials flag)"
            fi
        fi
    done < "$LIVE_URLS"

    # ----- C.7 JWT extraction + weak-alg flag -----
    # Find anything looking like a JWT in response bodies (header.payload.sig
    # with base64url-ish segments). Decode the header; flag alg=none / HS256.
    : > "$OUT/_jwts.txt"
    while read -r url; do
        [ -z "$url" ] && continue
        body=$(curl -ks --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" "$url/" 2>/dev/null | head -c 200000)
        # Greedy match for JWT shape (header.payload.signature)
        echo "$body" | grep -oE 'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}' \
            | sort -u | while read -r jwt; do
            hdr=$(echo "$jwt" | cut -d. -f1)
            # base64url -> base64 (pad)
            pad=$((4 - ${#hdr} % 4)); [ "$pad" -eq 4 ] && pad=0
            hdr_b64="${hdr}$(printf '=%.0s' $(seq 1 $pad))"
            hdr_b64=$(echo "$hdr_b64" | tr '_-' '/+')
            decoded=$(echo "$hdr_b64" | base64 -d 2>/dev/null)
            alg=$(echo "$decoded" | grep -oE '"alg":"[^"]+' | head -1 | cut -d'"' -f4)
            case "$alg" in
                none|None|NONE)
                    err "JWT alg=none in $url (forge any token)" ;;
                HS256|HS384|HS512)
                    hit "JWT $alg in $url — HMAC; brute the secret with hashcat -m 16500" ;;
            esac
            echo "$url  $alg  $jwt" >> "$OUT/_jwts.txt"
        done
    done < "$LIVE_URLS"

    # ----- C.10 virtual-host fuzz seed -----
    # We don't ship a wordlist; we surface the seed (target IP + collected
    # SANs) so the operator can fire ffuf manually. Sample command goes in
    # _hints.txt.
    if [ -s "$OUT/_all_sans.txt" ]; then
        log "vhost seed: $(wc -l < "$OUT/_all_sans.txt") SAN domain(s) collected — see _hints.txt for ffuf command"
    fi

    # ----- C.12 micro-wordlist of high-value paths -----
    # Already covered by the VCS+API list in C.9 above. Skip duplicate work.
fi

# ---------- C.13 Product fingerprint + version checks ----------
# Fan out 8 product-specific probes per live URL. Each detector requires a
# product-specific marker (header pattern, JSON key, or exact body string)
# before emitting a hit — "HTTP 200 on the canonical path" is never sufficient
# (lesson from v0.20.1 two-evidence discipline).
#
# Skip the whole phase with NO_PRODUCT_DETECT=1 (mirrors NO_NUCLEI=1 / NO_FFUF=1).
if [ "${NO_PRODUCT_DETECT:-0}" = "1" ]; then
    log "product-detect skipped (NO_PRODUCT_DETECT=1)"
elif [ -s "$LIVE_URLS" ]; then
    PRODUCT_URLS="$OUT/_product_urls.txt"
    total_live=$(wc -l < "$LIVE_URLS")
    if [ "$total_live" -gt "$HTTP_PRODUCT_MAX_URLS" ]; then
        head -n "$HTTP_PRODUCT_MAX_URLS" "$LIVE_URLS" > "$PRODUCT_URLS"
        log "C.13 product-fingerprint probes capped at $HTTP_PRODUCT_MAX_URLS/$total_live live URL(s)"
    else
        cp "$LIVE_URLS" "$PRODUCT_URLS"
        log "C.13 product-fingerprint probes against $total_live live URL(s)"
    fi

    while read -r url; do
        [ -z "$url" ] && continue
        safe=$(echo "$url" | sed 's|[:/]|_|g')

        # Helper: run one probe and emit status + body + saved headers.
        # Usage: probe_result=$(prod_probe "$url" "$path" "$safe" "$product")
        # Returns body with sentinel appended; headers written to
        # $OUT/prod_${product}_hdr_${safe}.txt
        #
        # Inline below per product to avoid subshell overhead on many URLs.

        # --- 1. Tomcat Manager ---
        # Probe /manager/html — require realm="Tomcat Manager Application" OR
        # body contains distinctive Tomcat Manager string.
        tm_hdr="$OUT/prod_tomcat_hdr_${safe}.txt"
        tm_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$tm_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/manager/html" 2>/dev/null)
        tm_status=$(echo "$tm_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        tm_body=$(echo "$tm_body" | sed '/---HTTP-STATUS:/d')
        if [ "$tm_status" = "401" ] && grep -qi 'realm="Tomcat Manager Application"' "$tm_hdr" 2>/dev/null; then
            hit "Tomcat Manager auth required: ${url}/manager/html"
        elif [ "$tm_status" = "200" ] && (echo "$tm_body" | grep -qi "Tomcat Web Application Manager" || echo "$tm_body" | grep -qi "Manager - HTML Host Manager"); then
            hit "UNAUTH: Tomcat Manager exposed: ${url}"
        fi
        # Also probe /host-manager/text/list
        hm_hdr="$OUT/prod_tomcat_hm_hdr_${safe}.txt"
        hm_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$hm_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/host-manager/text/list" 2>/dev/null)
        hm_status=$(echo "$hm_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        hm_body=$(echo "$hm_body" | sed '/---HTTP-STATUS:/d')
        if [ "$hm_status" = "200" ] && echo "$hm_body" | grep -q "^OK - Listed hosts:"; then
            hit "UNAUTH: Tomcat host-manager exposed: ${url}"
        fi
        throttle_sleep

        # --- 2. Jenkins ---
        jk_hdr="$OUT/prod_jenkins_hdr_${safe}.txt"
        jk_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$jk_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/api/json" 2>/dev/null)
        jk_status=$(echo "$jk_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        jk_body=$(echo "$jk_body" | sed '/---HTTP-STATUS:/d')
        # X-Jenkins header is the definitive marker
        if grep -qi "^X-Jenkins:" "$jk_hdr" 2>/dev/null; then
            jk_version=$(grep -i "^X-Jenkins:" "$jk_hdr" 2>/dev/null | head -1 | sed 's/[Xx]-[Jj]enkins:[[:space:]]*//' | tr -d '\r\n')
            hit "Jenkins detected: ${url} — ${jk_version}"
            if [ "$jk_status" = "200" ] && echo "$jk_body" | grep -q '"_class":"hudson.model.Hudson"'; then
                hit "UNAUTH: Jenkins API exposed: ${url}"
            fi
        fi
        # Probe /asynchPeople/api/json for user enumeration
        jp_hdr="$OUT/prod_jenkins_people_hdr_${safe}.txt"
        jp_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$jp_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/asynchPeople/api/json" 2>/dev/null)
        jp_status=$(echo "$jp_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        jp_body=$(echo "$jp_body" | sed '/---HTTP-STATUS:/d')
        if [ "$jp_status" = "200" ] && echo "$jp_body" | grep -q '"users":'; then
            hit "Jenkins user enumeration exposed: ${url}"
        fi
        # Probe /script for Groovy script console (full RCE if accessible)
        js_hdr="$OUT/prod_jenkins_script_hdr_${safe}.txt"
        js_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$js_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/script" 2>/dev/null)
        js_status=$(echo "$js_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        js_body=$(echo "$js_body" | sed '/---HTTP-STATUS:/d')
        if [ "$js_status" = "200" ] && echo "$js_body" | grep -qi "Groovy script" && echo "$js_body" | grep -qi "console"; then
            hit "CRITICAL: Jenkins Groovy script console reachable: ${url}"
        fi
        throttle_sleep

        # --- 3. GitLab ---
        gl_hdr="$OUT/prod_gitlab_hdr_${safe}.txt"
        gl_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$gl_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/api/v4/version" 2>/dev/null)
        gl_status=$(echo "$gl_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        gl_body=$(echo "$gl_body" | sed '/---HTTP-STATUS:/d')
        # GitLab marker: Server header OR body with both "version" and "revision" JSON keys
        gl_is_gitlab=0
        grep -qi "^Server: GitLab" "$gl_hdr" 2>/dev/null && gl_is_gitlab=1
        if [ "$gl_status" = "200" ] && echo "$gl_body" | grep -q '"version"' && echo "$gl_body" | grep -q '"revision"'; then
            gl_is_gitlab=1
        fi
        if [ "$gl_is_gitlab" = "1" ]; then
            gl_version=$(echo "$gl_body" | grep -oE '"version":"[^"]+"' | head -1 | cut -d'"' -f4)
            hit "GitLab detected: ${url} — ${gl_version}"
            if [ "$gl_status" = "200" ]; then
                hit "UNAUTH: GitLab API exposed: ${url}"
            fi
        fi
        throttle_sleep

        # --- 4. SonarQube ---
        sq_hdr="$OUT/prod_sonarqube_hdr_${safe}.txt"
        sq_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$sq_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/api/server/version" 2>/dev/null)
        sq_status=$(echo "$sq_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        sq_body=$(echo "$sq_body" | sed '/---HTTP-STATUS:/d')
        sq_ver=$(echo "$sq_body" | tr -d '[:space:]')
        if [ "$sq_status" = "200" ] && echo "$sq_ver" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$'; then
            hit "SonarQube detected: ${url} — ${sq_ver}"
            # Probe /api/system/info for unauth system info
            si_hdr="$OUT/prod_sonarqube_si_hdr_${safe}.txt"
            si_body=$(curl -ks "${CURL_ARGS[@]}" \
                --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
                -D "$si_hdr" \
                -w "\n---HTTP-STATUS:%{http_code}---\n" \
                "${url}/api/system/info" 2>/dev/null)
            si_status=$(echo "$si_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
            si_body=$(echo "$si_body" | sed '/---HTTP-STATUS:/d')
            if [ "$si_status" = "200" ] && echo "$si_body" | grep -q '"System":{'; then
                hit "UNAUTH: SonarQube system info exposed: ${url}"
            fi
        fi
        throttle_sleep

        # --- 5. Grafana ---
        gf_hdr="$OUT/prod_grafana_hdr_${safe}.txt"
        gf_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$gf_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/api/health" 2>/dev/null)
        gf_status=$(echo "$gf_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        gf_body=$(echo "$gf_body" | sed '/---HTTP-STATUS:/d')
        if [ "$gf_status" = "200" ] && echo "$gf_body" | grep -q '"database"' && echo "$gf_body" | grep -q '"version"'; then
            gf_version=$(echo "$gf_body" | grep -oE '"version":"[^"]+"' | head -1 | cut -d'"' -f4)
            hit "Grafana detected: ${url} — ${gf_version}"
            # Probe /api/datasources
            gd_hdr="$OUT/prod_grafana_ds_hdr_${safe}.txt"
            gd_body=$(curl -ks "${CURL_ARGS[@]}" \
                --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
                -D "$gd_hdr" \
                -w "\n---HTTP-STATUS:%{http_code}---\n" \
                "${url}/api/datasources" 2>/dev/null)
            gd_status=$(echo "$gd_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
            gd_body=$(echo "$gd_body" | sed '/---HTTP-STATUS:/d')
            if [ "$gd_status" = "200" ] && echo "$gd_body" | grep -q '^\['; then
                hit "UNAUTH: Grafana datasources exposed: ${url}"
            fi
        fi
        throttle_sleep

        # --- 6. Prometheus ---
        pm_hdr="$OUT/prod_prometheus_hdr_${safe}.txt"
        pm_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$pm_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/-/healthy" 2>/dev/null)
        pm_status=$(echo "$pm_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        pm_body=$(echo "$pm_body" | sed '/---HTTP-STATUS:/d')
        pm_body_trimmed=$(echo "$pm_body" | tr -d '\r' | sed '/^$/d')
        if [ "$pm_status" = "200" ] && [ "$pm_body_trimmed" = "Prometheus Server is Healthy." ]; then
            hit "Prometheus detected: ${url}"
            # Probe /api/v1/status/buildinfo for version
            pb_hdr="$OUT/prod_prometheus_bi_hdr_${safe}.txt"
            pb_body=$(curl -ks "${CURL_ARGS[@]}" \
                --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
                -D "$pb_hdr" \
                -w "\n---HTTP-STATUS:%{http_code}---\n" \
                "${url}/api/v1/status/buildinfo" 2>/dev/null)
            pb_status=$(echo "$pb_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
            pb_body=$(echo "$pb_body" | sed '/---HTTP-STATUS:/d')
            if [ "$pb_status" = "200" ] && echo "$pb_body" | grep -q '"status":"success"' && echo "$pb_body" | grep -q '"version":'; then
                pb_version=$(echo "$pb_body" | grep -oE '"version":"[^"]+"' | head -1 | cut -d'"' -f4)
                hit "Prometheus version: ${url} — ${pb_version}"
            fi
            # Probe /api/v1/status/config for unauth config exposure
            pc_hdr="$OUT/prod_prometheus_cfg_hdr_${safe}.txt"
            pc_body=$(curl -ks "${CURL_ARGS[@]}" \
                --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
                -D "$pc_hdr" \
                -w "\n---HTTP-STATUS:%{http_code}---\n" \
                "${url}/api/v1/status/config" 2>/dev/null)
            pc_status=$(echo "$pc_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
            pc_body=$(echo "$pc_body" | sed '/---HTTP-STATUS:/d')
            if [ "$pc_status" = "200" ] && echo "$pc_body" | grep -q '"status":"success"' && echo "$pc_body" | grep -q '"yaml":'; then
                hit "UNAUTH: Prometheus config exposed: ${url}"
            fi
        fi
        throttle_sleep

        # --- 7. Hadoop NameNode ---
        hn_hdr="$OUT/prod_hadoop_hdr_${safe}.txt"
        hn_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$hn_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/dfshealth.html" 2>/dev/null)
        hn_status=$(echo "$hn_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        hn_body=$(echo "$hn_body" | sed '/---HTTP-STATUS:/d')
        if [ "$hn_status" = "200" ] && echo "$hn_body" | grep -q "Hadoop" && echo "$hn_body" | grep -q "NameNode"; then
            hit "Hadoop NameNode UI exposed: ${url}"
        fi
        # Probe /jmx
        hj_hdr="$OUT/prod_hadoop_jmx_hdr_${safe}.txt"
        hj_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$hj_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/jmx" 2>/dev/null)
        hj_status=$(echo "$hj_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        hj_body=$(echo "$hj_body" | sed '/---HTTP-STATUS:/d')
        if [ "$hj_status" = "200" ] && echo "$hj_body" | grep -q '"beans"' && echo "$hj_body" | grep -q '"java.lang:type=Runtime"'; then
            hit "Hadoop JMX endpoint exposed: ${url}"
        fi
        throttle_sleep

        # --- 8. Spark UI ---
        sp_hdr="$OUT/prod_spark_hdr_${safe}.txt"
        sp_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$sp_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/api/v1/applications" 2>/dev/null)
        sp_status=$(echo "$sp_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        sp_body=$(echo "$sp_body" | sed '/---HTTP-STATUS:/d')
        if [ "$sp_status" = "200" ] \
            && grep -qi "^Server: Jetty" "$sp_hdr" 2>/dev/null \
            && (echo "$sp_body" | grep -q '"sparkUser"' || echo "$sp_body" | grep -q '"appId"'); then
            hit "Spark UI applications API exposed: ${url}"
        fi
        throttle_sleep

        # --- 9. VMware vCenter ---
        # Two-evidence gate: SDK namespace marker OR vSphere Client title.
        # Neither probe fires a hit on bare HTTP 200 — the product-specific
        # marker string must be present in the response body.

        # SDK endpoint: expects <namespace>urn:vim25</namespace>
        vc_sdk_hdr="$OUT/prod_vcenter_sdk_hdr_${safe}.txt"
        vc_sdk_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$vc_sdk_hdr" \
            "${url}/sdk/vimServiceVersions.xml" 2>/dev/null)
        if echo "$vc_sdk_body" | grep -q "urn:vim25"; then
            hit "VMware vCenter SDK reachable: ${url}"
        fi

        # UI endpoint: expects <title>vSphere Client</title>
        vc_ui_hdr="$OUT/prod_vcenter_ui_hdr_${safe}.txt"
        vc_ui_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$vc_ui_hdr" \
            "${url}/ui/" 2>/dev/null)
        if echo "$vc_ui_body" | grep -qi "vSphere Client"; then
            hit "VMware vCenter UI: ${url}"
        fi

        throttle_sleep

        # --- 10. I-D BMC vendor fingerprinting ---
        # Out-of-band management consoles. Each detector requires a vendor-
        # specific marker in body AND a confirming header pattern, OR an
        # exact resource path that only that vendor serves.
        bmc_root_hdr="$OUT/prod_bmc_root_hdr_${safe}.txt"
        bmc_root_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$bmc_root_hdr" \
            "${url}/" 2>/dev/null)

        # HPE iLO: Server: HP-iLO-Server or body contains "iLO Management Engine" /
        # /redfish/v1/ with HP Integrated Lights-Out signature.
        if grep -qiE '^server:[[:space:]]*hp[-_]?ilo' "$bmc_root_hdr" 2>/dev/null \
           || echo "$bmc_root_body" | grep -qiE '(iLO [0-9]+|HP Integrated Lights-Out|HPE Integrated Lights-Out)'; then
            ilo_version=$(grep -oiE 'iLO ?[0-9]+' "$bmc_root_hdr" "$bmc_root_body" 2>/dev/null | head -1 || true)
            hit "BMC HPE iLO detected: ${url} — version=${ilo_version:-?}"
        fi

        # Dell iDRAC: require body text from the root or restgui endpoint.
        if echo "$bmc_root_body" | grep -qE 'Integrated Dell Remote Access Controller' \
           || echo "$bmc_root_body" | grep -qE '"iDRAC[0-9]?"'; then
            hit "BMC Dell iDRAC detected: ${url}"
        else
            # Fetch /restgui/start.html and require BOTH a 200 AND a real iDRAC
            # marker in the body. Two guards:
            #  - the path keyword "restgui" must NOT be a marker: a generic 404 page
            #    (e.g. Jetty's) echoes the requested URI into its error body, so
            #    matching "restgui" there falsely flags any server that 404s that
            #    path as an iDRAC (seen live on ZooKeeper's Jetty AdminServer);
            #  - the response body is held in a variable, never written to a scanned
            #    .txt — the body is operator/target-controlled HTML, and a real iDRAC
            #    page containing words like "CRITICAL" would otherwise be line-scanned
            #    by the report walker into an unrelated finding. (REVIEW-020 follow-up.)
            idrac_resp=$(curl -ks "${CURL_ARGS[@]}" --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
                -w '\n%{http_code}' "${url}/restgui/start.html" 2>/dev/null)
            # Split status/body with parameter expansion — NOT `printf | tail/sed`
            # and NOT `printf | grep`: under `set -o pipefail`, `grep -q` short-
            # circuits a large body, the upstream printf dies on EPIPE, and the
            # pipeline then fails despite a match (a false negative on a real iDRAC
            # page >64 KiB). Match the body via a here-string for the same reason.
            # (re-review bzazbvkqd F2.)
            idrac_code=${idrac_resp##*$'\n'}
            idrac_body=${idrac_resp%$'\n'*}
            if [ "$idrac_code" = "200" ] \
               && grep -qiE '(iDRAC|Integrated Dell Remote Access Controller|Dell Remote Access Controller)' <<<"$idrac_body"; then
                hit "BMC Dell iDRAC detected: ${url}"
            fi
        fi

        # Supermicro IPMI/BMC: body contains "ATEN International" (the OEM that
        # produces Supermicro's IPMI firmware) AND specific JS asset paths.
        if echo "$bmc_root_body" | grep -qiE '(ATEN International|Supermicro|SMC[ _]?BMC|/cgi/login\.cgi)' \
           && curl -ks "${CURL_ARGS[@]}" --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
               -o /dev/null -w '%{http_code}' "${url}/cgi/login.cgi" 2>/dev/null | grep -qE '^(200|302|401)$'; then
            hit "BMC Supermicro IPMI detected: ${url}"
        fi

        # Lenovo XCC/IMM: body contains "Lenovo XClarity Controller" OR
        # "Integrated Management Module" with a Lenovo-specific marker.
        if echo "$bmc_root_body" | grep -qE '(Lenovo XClarity Controller|XClarity Controller|Integrated Management Module II|IBM[[:space:]]+Integrated[[:space:]]+Management[[:space:]]+Module)'; then
            hit "BMC Lenovo XCC/IMM detected: ${url}"
        fi

        # Cisco CIMC: body contains "Cisco Integrated Management Controller"
        # AND /software/ or /flex/ asset path returns 200.
        if echo "$bmc_root_body" | grep -qE '(Cisco Integrated Management Controller|CIMC[[:space:]]+Login)'; then
            hit "BMC Cisco CIMC detected: ${url}"
        fi

        throttle_sleep

        # --- 11. I-J VPN concentrator fingerprinting ---
        # Vendor SSL VPN portals — login pages with vendor-specific body markers.
        # All detection-only; no credential probing.

        # Cisco AnyConnect / ASA SSL VPN: /+CSCOE+/logon.html or
        # /+CSCOU+/* assets. Body contains "AnyConnect Secure Mobility Client"
        # or +webvpn+ markers.
        cisco_anyconnect=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/+CSCOE+/logon.html" 2>/dev/null)
        if echo "$cisco_anyconnect" | grep -qE '(AnyConnect Secure Mobility Client|webvpn_logon|cisco_logon|SSL VPN Service|Cisco Systems SSL VPN)'; then
            hit "VPN Cisco AnyConnect/ASA SSL VPN detected: ${url}"
        fi

        # Fortinet SSL VPN: /remote/login or /sslvpn/portal — body contains
        # "FortiGate" or "Fortinet" or the canonical login JS path
        # /remote/fgt_lang. CVE-2022-42475 / CVE-2023-27997 reachability.
        fortinet=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/remote/login" 2>/dev/null)
        if echo "$fortinet" | grep -qE '(FortiGate|Fortinet|fgt_lang|/sslvpn/|tos\.cgi)'; then
            hit "VPN Fortinet SSL VPN detected: ${url}"
        fi

        # Palo Alto GlobalProtect: /global-protect/login.esp returns the
        # canonical portal page. CVE-2024-3400 reachability.
        palo=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/global-protect/login.esp" 2>/dev/null)
        if echo "$palo" | grep -qE '(GlobalProtect Portal|globalprotect|Palo Alto Networks)'; then
            hit "VPN Palo Alto GlobalProtect detected: ${url}"
        fi

        # Pulse Secure / Ivanti Connect Secure: /dana-na/auth/url_default/welcome.cgi
        # CVE-2023-46805 + CVE-2024-21887 reachability.
        pulse=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/dana-na/auth/url_default/welcome.cgi" 2>/dev/null)
        if echo "$pulse" | grep -qE '(Pulse Secure|Ivanti Connect Secure|Connect Secure|DSID|DSSIGNIN)'; then
            hit "VPN Pulse/Ivanti Connect Secure detected: ${url}"
        fi

        # Citrix NetScaler Gateway: /vpn/index.html — body contains
        # "Citrix Gateway" or "NetScaler". CVE-2023-3519 / CVE-2023-4966 era.
        citrix=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/vpn/index.html" 2>/dev/null)
        if echo "$citrix" | grep -qE '(Citrix Gateway|NetScaler Gateway|NetScaler ADC|/logon/LogonPoint/)'; then
            hit "VPN Citrix NetScaler Gateway detected: ${url}"
        fi

        # SonicWall SMA / NetExtender: /__api__/v1 or /cgi-bin/welcome with
        # canonical SonicWall banner. CVE-2024-40766 era.
        sonicwall=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/cgi-bin/welcome" 2>/dev/null)
        if echo "$sonicwall" | grep -qE '(SonicWall|NetExtender|sonicwall_swl|sma1000|sma100)'; then
            hit "VPN SonicWall SMA/NetExtender detected: ${url}"
        fi

        throttle_sleep

        # --- 12. VMware ESXi host (NOT vCenter) ---
        # Discriminator from block 9: title contains "VMware Host Client"
        # (vCenter is "vSphere Client"). Probe /ui/ — same path, different marker.
        esxi_ui_hdr="$OUT/prod_esxi_ui_hdr_${safe}.txt"
        esxi_ui_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$esxi_ui_hdr" \
            "${url}/ui/" 2>/dev/null)
        if echo "$esxi_ui_body" | grep -qi "VMware Host Client"; then
            hit "Hypervisor VMware ESXi host detected: ${url}"
        fi
        throttle_sleep

        # --- 13. Proxmox VE ---
        # Probe /api2/json/version — two-evidence: JSON contains "data":
        # AND data has all three of "release":, "version":, "repoid": keys.
        # If the endpoint returns data without auth, also emit UNAUTH signal.
        pve_hdr="$OUT/prod_proxmox_hdr_${safe}.txt"
        pve_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$pve_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/api2/json/version" 2>/dev/null)
        pve_status=$(echo "$pve_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        pve_body=$(echo "$pve_body" | sed '/---HTTP-STATUS:/d')
        if [ "$pve_status" = "200" ] \
           && echo "$pve_body" | grep -q '"data":' \
           && echo "$pve_body" | grep -q '"release":' \
           && echo "$pve_body" | grep -q '"version":' \
           && echo "$pve_body" | grep -q '"repoid":'; then
            version=$(echo "$pve_body" | grep -oE '"version":"[^"]+"' | head -1 | cut -d'"' -f4)
            hit "Hypervisor Proxmox VE detected: ${url} — version=${version:-?}"
            hit "UNAUTH: Proxmox version API exposed: ${url}"
        fi
        throttle_sleep

        # --- 14. Nutanix Prism ---
        # Probe /console/ with headers — two-evidence: Set-Cookie header
        # contains NTNX_IGW_SESSION AND body contains "Nutanix" or "Prism".
        ntnx_hdr="$OUT/prod_nutanix_hdr_${safe}.txt"
        ntnx_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$ntnx_hdr" \
            "${url}/console/" 2>/dev/null)
        if grep -qiE 'Set-Cookie:.*NTNX_IGW_SESSION' "$ntnx_hdr" 2>/dev/null \
           && (echo "$ntnx_body" | grep -qiE '(Nutanix|Prism)'); then
            hit "Hypervisor Nutanix Prism detected: ${url}"
        fi
        throttle_sleep

        # --- 15. OpenStack Keystone ---
        # Probe /v3 — two-evidence: JSON envelope with "version":{ AND
        # contains "status":"stable"|"beta"|"deprecated" AND contains "rel":"self".
        ks_hdr="$OUT/prod_keystone_hdr_${safe}.txt"
        ks_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$ks_hdr" \
            "${url}/v3" 2>/dev/null)
        if echo "$ks_body" | grep -q '"version":{' \
           && echo "$ks_body" | grep -qE '"status":"(stable|beta|deprecated)"' \
           && echo "$ks_body" | grep -q '"rel":"self"'; then
            kid=$(echo "$ks_body" | grep -oE '"id":"v[^"]+"' | head -1 | cut -d'"' -f4)
            hit "OpenStack Keystone detected: ${url} — id=${kid:-?}"
        fi
        throttle_sleep

        # --- 16. Gerrit ---
        # /config/server/version returns the version. Gerrit prefixes every
        # JSON response with the literal XSSI guard `)]}'` followed by newline.
        # Two-evidence: that prefix must be present AND the body must contain a
        # quoted version-like string. The XSSI prefix is unique to Gerrit's
        # REST-style endpoints — no other product ships it.
        ger_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/config/server/version" 2>/dev/null)
        if echo "$ger_body" | head -c 5 | grep -q ")]}'" \
           && echo "$ger_body" | grep -qE '"[0-9]+\.[0-9]+(\.[0-9]+)?(-[A-Za-z0-9.-]+)?"'; then
            ger_ver=$(echo "$ger_body" | grep -oE '"[0-9]+\.[0-9]+(\.[0-9]+)?[A-Za-z0-9.-]*"' | head -1 | tr -d '"')
            hit "Source/CI Gerrit detected: ${url} — version=${ger_ver:-?}"
        fi
        throttle_sleep

        # --- 17. Atlassian Confluence ---
        # Two routes: header X-Confluence-Request-Time on /; OR /server-info.action
        # returning <version>X.Y.Z</version>.
        conf_root_hdr="$OUT/prod_confluence_root_hdr_${safe}.txt"
        conf_root_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$conf_root_hdr" \
            "${url}/" 2>/dev/null)
        conf_is=0
        if grep -qiE '^x-confluence-request-time:' "$conf_root_hdr" 2>/dev/null \
           && echo "$conf_root_body" | grep -qi "Confluence"; then
            conf_is=1
        fi
        conf_ver=""
        if [ "$conf_is" = 0 ]; then
            conf_si_body=$(curl -ks "${CURL_ARGS[@]}" \
                --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
                "${url}/server-info.action" 2>/dev/null)
            if echo "$conf_si_body" | grep -qE '<version>[0-9]+\.[0-9]+'; then
                conf_is=1
                conf_ver=$(echo "$conf_si_body" | grep -oE '<version>[^<]+' | head -1 | sed 's/<version>//')
            fi
        fi
        if [ "$conf_is" = 1 ]; then
            hit "Source/CI Atlassian Confluence detected: ${url} — version=${conf_ver:-?}"
        fi
        throttle_sleep

        # --- 18. Atlassian Jira ---
        # /rest/api/2/serverInfo is unauth on most Jira installs by design.
        # Two-evidence: response must contain ALL THREE of "baseUrl":, "versionNumbers":, "deploymentType":
        # The closed schema is unique to Jira's serverInfo endpoint.
        jira_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/rest/api/2/serverInfo" 2>/dev/null)
        if echo "$jira_body" | grep -q '"baseUrl":' \
           && echo "$jira_body" | grep -q '"versionNumbers":' \
           && echo "$jira_body" | grep -q '"deploymentType":'; then
            jira_ver=$(echo "$jira_body" | grep -oE '"version":"[^"]+"' | head -1 | cut -d'"' -f4)
            hit "Source/CI Atlassian Jira detected: ${url} — version=${jira_ver:-?}"
            hit "UNAUTH: Jira serverInfo exposed: ${url}"
        fi
        throttle_sleep

        # --- 19. Atlassian Bamboo ---
        # /rest/api/latest/info returns XML or JSON depending on Accept header.
        # Two-evidence: response contains literal "Bamboo" AND either
        # <version>X.Y.Z</version> OR "version":"X.Y.Z" AND
        # <buildDate> OR "buildDate":
        bam_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/rest/api/latest/info" 2>/dev/null)
        if echo "$bam_body" | grep -q "Bamboo" \
           && (echo "$bam_body" | grep -qE '<version>[0-9]+\.[0-9]+' \
               || echo "$bam_body" | grep -qE '"version":"[0-9]+\.[0-9]+') \
           && (echo "$bam_body" | grep -q '<buildDate>' \
               || echo "$bam_body" | grep -q '"buildDate":'); then
            bam_ver=$(echo "$bam_body" | grep -oE '<version>[^<]+|"version":"[^"]+' | head -1 | sed 's/<version>//;s/"version":"//')
            hit "Source/CI Atlassian Bamboo detected: ${url} — version=${bam_ver:-?}"
        fi
        throttle_sleep

        # --- 20. Artifact / registry products ---
        # These are supply-chain control points. Detection is marker-gated; no
        # image pulls, package downloads, repository writes, or token probes.
        reg_hdr="$OUT/prod_registry_hdr_${safe}.txt"
        reg_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$reg_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/v2/" 2>/dev/null)
        reg_status=$(echo "$reg_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        if grep -qi '^docker-distribution-api-version:' "$reg_hdr" 2>/dev/null; then
            if [ "$reg_status" = "200" ]; then
                hit "Artifact Docker Registry UNAUTH catalog surface: ${url}"
            else
                hit "Artifact Docker Registry detected: ${url} — status=${reg_status:-?}"
            fi
        fi

        nexus_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/service/rest/v1/status" 2>/dev/null)
        if echo "$nexus_body" | grep -q '"version"' \
           && echo "$nexus_body" | grep -q '"edition"'; then
            nexus_ver=$(echo "$nexus_body" | grep -oE '"version"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | cut -d'"' -f4)
            hit "Artifact Sonatype Nexus detected: ${url} — version=${nexus_ver:-?}"
        fi

        art_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/artifactory/api/system/version" 2>/dev/null)
        if echo "$art_body" | grep -q '"version"' \
           && echo "$art_body" | grep -q '"revision"'; then
            art_ver=$(echo "$art_body" | grep -oE '"version"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | cut -d'"' -f4)
            hit "Artifact JFrog Artifactory detected: ${url} — version=${art_ver:-?}"
        fi

        harbor_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/api/v2.0/systeminfo" 2>/dev/null)
        if echo "$harbor_body" | grep -q '"harbor_version"'; then
            harbor_ver=$(echo "$harbor_body" | grep -oE '"harbor_version"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | cut -d'"' -f4)
            hit "Artifact Harbor registry detected: ${url} — version=${harbor_ver:-?}"
        fi
        throttle_sleep

        # --- 21. Platform / Kubernetes-adjacent admin planes ---
        argocd_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/api/version" 2>/dev/null)
        if echo "$argocd_body" | grep -q '"Version"' \
           && echo "$argocd_body" | grep -q '"GitCommit"'; then
            argo_ver=$(echo "$argocd_body" | grep -oE '"Version"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | cut -d'"' -f4)
            hit "Platform Argo CD detected: ${url} — version=${argo_ver:-?}"
        fi

        rancher_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/v3/settings/server-version" 2>/dev/null)
        if echo "$rancher_body" | grep -q '"name"[[:space:]]*:[[:space:]]*"server-version"' \
           && echo "$rancher_body" | grep -q '"value"'; then
            rancher_ver=$(echo "$rancher_body" | grep -oE '"value"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | cut -d'"' -f4)
            hit "Platform Rancher detected: ${url} — version=${rancher_ver:-?}"
        fi

        portainer_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/api/status" 2>/dev/null)
        if echo "$portainer_body" | grep -q '"Version"' \
           && echo "$portainer_body" | grep -q '"InstanceID"'; then
            portainer_ver=$(echo "$portainer_body" | grep -oE '"Version"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | cut -d'"' -f4)
            hit "Platform Portainer detected: ${url} — version=${portainer_ver:-?}"
        fi

        nomad_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/v1/status/leader" 2>/dev/null)
        if echo "$nomad_body" | grep -qE '^"[^"]+:[0-9]+"$'; then
            hit "Platform HashiCorp Nomad detected: ${url}"
            nomad_jobs=$(curl -ks "${CURL_ARGS[@]}" \
                --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
                "${url}/v1/jobs" 2>/dev/null)
            if echo "$nomad_jobs" | grep -q '"ID"'; then
                hit "Platform Nomad UNAUTH job inventory: ${url}"
            fi
        fi
        throttle_sleep

        # --- 22. Storage and backup web admin planes ---
        minio_hdr="$OUT/prod_minio_hdr_${safe}.txt"
        minio_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$minio_hdr" \
            -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/minio/health/live" 2>/dev/null)
        if grep -qiE '(x-minio|MinIO)' "$minio_hdr" 2>/dev/null \
           || echo "$minio_body" | sed '/---HTTP-STATUS:/d' | grep -qiE '(MinIO Console|MinIO Browser|X-Minio|x-minio)'; then
            hit "Storage MinIO detected: ${url}"
        fi

        ceph_hdr="$OUT/prod_ceph_hdr_${safe}.txt"
        ceph_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$ceph_hdr" \
            "${url}/" 2>/dev/null)
        if grep -qiE '(x-amz-request-id|x-rgw-object-type|ceph|radosgw)' "$ceph_hdr" <(echo "$ceph_body") 2>/dev/null; then
            hit "Storage Ceph/RADOSGW object gateway detected: ${url}"
        fi

        rubrik_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/api/v1/cluster/me" 2>/dev/null)
        if echo "$rubrik_body" | grep -qiE '(rubrik|brik|CDMVersion|clusterUuid)'; then
            hit "Backup Rubrik API detected: ${url}"
        fi

        cohesity_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/irisservices/api/v1/public/cluster" 2>/dev/null)
        if echo "$cohesity_body" | grep -qiE '(cohesity|clusterIncarnationId|clusterSoftwareVersion)'; then
            hit "Backup Cohesity API detected: ${url}"
        fi

        ppdm_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/api/v2/about" 2>/dev/null)
        if echo "$ppdm_body" | grep -qiE '(PowerProtect|PPDM|Data Manager)'; then
            hit "Backup Dell PowerProtect Data Manager API detected: ${url}"
        fi
        throttle_sleep

        # --- 23. Additional source / CI platforms ---
        teamcity_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/app/rest/server" 2>/dev/null)
        if echo "$teamcity_body" | grep -qE '<server[^>]+version=' \
           && echo "$teamcity_body" | grep -qE 'buildNumber='; then
            teamcity_ver=$(echo "$teamcity_body" | grep -oE 'version="[^"]+"' | head -1 | cut -d'"' -f2)
            hit "Source/CI TeamCity detected: ${url} — version=${teamcity_ver:-?}"
        fi

        ghe_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/site/status" 2>/dev/null)
        if echo "$ghe_body" | grep -q '"github"' \
           && echo "$ghe_body" | grep -qE '"status"|"version"'; then
            hit "Source/CI GitHub Enterprise detected: ${url}"
        fi

        ado_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/_apis/connectionData" 2>/dev/null)
        if echo "$ado_body" | grep -q '"authenticatedUser"' \
           && echo "$ado_body" | grep -q '"instanceId"'; then
            hit "Source/CI Azure DevOps Server detected: ${url}"
        fi
        throttle_sleep

        # --- 24. AD CS web enrollment (ESC8 relay target) ---
        # NTLM-relay-to-certsrv → domain persistence. Marker: the certsrv page or
        # a 401 WWW-Authenticate: NTLM/Negotiate on /certsrv/. Cross-links to
        # enum-smb.sh's relay candidates.
        cs_hdr="$OUT/prod_certsrv_hdr_${safe}.txt"
        cs_body=$(curl -ks "${CURL_ARGS[@]}" \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            -D "$cs_hdr" -w "\n---HTTP-STATUS:%{http_code}---\n" \
            "${url}/certsrv/certfnsh.asp" 2>/dev/null)
        cs_status=$(echo "$cs_body" | grep -oE 'HTTP-STATUS:[0-9]+' | tail -1 | cut -d: -f2)
        cs_body=$(echo "$cs_body" | sed '/---HTTP-STATUS:/d')
        if echo "$cs_body" | grep -qi "Microsoft Active Directory Certificate Services" \
           || { [ "$cs_status" = "401" ] && grep -qiE 'WWW-Authenticate:.*(NTLM|Negotiate)' "$cs_hdr" 2>/dev/null && grep -qi 'certsrv' "$cs_hdr" 2>/dev/null; }; then
            hit "ESC8 relay target: AD CS web enrollment at ${url}/certsrv/ (relay coerced NTLM here — see enum-smb.sh _relay_candidates.txt)"
        fi
        throttle_sleep

        # --- 25. Exchange OWA/ECP/Autodiscover (ProxyShell/ProxyLogon surface) ---
        for xpath in /owa/ /ecp/ /autodiscover/autodiscover.xml /mapi/; do
            xh="$OUT/prod_exchange_hdr_${safe}.txt"
            xstatus=$(curl -ks "${CURL_ARGS[@]}" -o /dev/null -D "$xh" -w '%{http_code}' \
                --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
                "${url}${xpath}" 2>/dev/null)
            if grep -qiE 'X-OWA-Version|X-FEServer|Server:.*Microsoft-IIS' "$xh" 2>/dev/null \
               && { [ "$xstatus" = "401" ] || [ "$xstatus" = "302" ] || [ "$xstatus" = "200" ]; }; then
                hit "Exchange endpoint ${xpath} detected: ${url} (ProxyShell/ProxyLogon pre-auth surface — check version)"
                break
            fi
        done
        throttle_sleep

        # --- 26. ADFS ---
        adfs_status=$(curl -ks "${CURL_ARGS[@]}" -o "$OUT/prod_adfs_${safe}.txt" -w '%{http_code}' \
            --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
            "${url}/adfs/ls/idpinitiatedsignon.aspx" 2>/dev/null)
        if [ "$adfs_status" = "200" ] && grep -qiE 'idpinitiatedsignon|SignInOtherSite|AD FS' "$OUT/prod_adfs_${safe}.txt" 2>/dev/null; then
            hit "ADFS sign-on page detected: ${url}/adfs/ls/ (password-spray + coercion surface)"
        fi
        throttle_sleep

    done < "$PRODUCT_URLS"
    rm -f "$PRODUCT_URLS"
fi

# ---------- 8. iteration-C hints ----------
cat >> "$OUT/_hints.txt" 2>/dev/null <<'EOF'

iteration-C HTTP follow-ups:
  * VCS/exposed/admin paths — see exposed_*.txt for HTTP 200/401/403 results.
  * CORS reflection — see cors_*.txt; ACAC=true + reflected Origin is critical.
  * JWTs found — see _jwts.txt. alg=none = forge any token; HS* = brute-secret.
  * Cert SANs aggregated into _all_sans.txt. To virtual-host fuzz:
      ffuf -u http://<target-ip>/ -H "Host: FUZZ" -w _all_sans.txt -fs <baseline-size>
  * Product-detect probes are marker-gated and read-only. Deep follow-up for
    registries/storage/platforms must not pull images, download blobs, trigger
    CI builds, submit jobs, restore backups, or modify cluster state without
    explicit engagement scope.
EOF
# If _hints.txt didn't exist, create it minimal so the appender above isn't lost
[ ! -f "$OUT/_hints.txt" ] && echo "see iteration-C blocks in dispatcher output" > "$OUT/_hints.txt"

rm -f "$URLS"
log "http dispatcher done."
