#!/usr/bin/env bash
# enum-backup.sh — backup-infrastructure detection.
#
# Backup servers are exceptionally high-value lateral targets: they hold
# credentials for every system they back up, and their pre-auth attack
# surface has been responsible for major incidents.
#
# DETECT-ONLY at this tier — no exploit. Pre-auth RCE CVEs live in _hints.txt
# for operator follow-up under engagement scope.
#
# Ports:
#   9392    Veeam Backup & Replication REST API (HTTPS)
#   8400    CommVault REST                       (HTTP/S)
#   81      CommVault Web Service (legacy)       (HTTP)
#   1556    Veritas NetBackup CORBA              (TCP)
#   7778/9  Dell Avamar / PowerProtect legacy    (TCP)
#   8543    Rubrik / Cohesity / PowerProtect API  (HTTPS)

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/_lib.sh"
parse_common_args "$@" || exit 1
log "backup: $(wc -l < "$TARGETS") targets -> $OUT"
CURL_ARGS=()
curl_common_args CURL_ARGS

if ! have curl && ! have nc; then
    miss "neither curl nor nc available — backup dispatcher cannot probe"
    exit 0
fi

while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    mkdir -p "$OUT/$ip"

    case "$port" in
        9392)
            # ---------- Veeam B&R REST ----------
            have curl || { miss "curl missing — skipping veeam probe"; continue; }
            veeam_file="$OUT/$ip/veeam_${port}.txt"
            # Veeam exposes /api/v1/serverInfo (v11+) and /api/sessionMngr (v9-v10).
            # 401 + WWW-Authenticate header carrying realm is the fingerprint.
            curl -ks "${CURL_ARGS[@]}" --max-time 8 \
                -D "$veeam_file.headers" \
                "https://${ip}:${port}/api/v1/serverInfo" \
                > "$veeam_file.body" 2>&1 || true

            # Two-evidence:
            #   (a) header set includes 'X-RestSvcSessionId' OR Server: Veeam
            #   (b) body contains JSON keys ('serverName','patchLevel','vbrVersion')
            #       OR 401 with WWW-Authenticate referencing Veeam
            is_veeam=0
            if grep -qiE '^(server: veeam|x-restsvcsessionid|www-authenticate:.*veeam)' "$veeam_file.headers" 2>/dev/null; then
                is_veeam=1
            fi
            if [ "$is_veeam" = 0 ] && grep -qE '"(serverName|patchLevel|vbrVersion|name)":' "$veeam_file.body" 2>/dev/null; then
                is_veeam=1
            fi

            if [ "$is_veeam" = 1 ]; then
                version=$(grep -oE '"vbrVersion":"[^"]+"' "$veeam_file.body" \
                    | head -1 | sed 's/.*:"//;s/"$//' || true)
                if [ -z "$version" ]; then
                    version=$(grep -oE '"patchLevel":"[^"]+"' "$veeam_file.body" \
                        | head -1 | sed 's/.*:"//;s/"$//' || true)
                fi
                hit "Veeam B&R REST detected: $ip:$port — version=${version:-?}"
            fi
            ;;

        8400|81)
            # ---------- CommVault ----------
            have curl || { miss "curl missing — skipping commvault probe"; continue; }
            cv_file="$OUT/$ip/commvault_${port}.txt"
            # Try /SearchSvc/CVWebService.svc/  — CommVault canonical endpoint
            # CommServe answers with a WSDL or HTML index that contains
            # "CVWebService" / "CommVault" strings.
            scheme="http"
            [ "$port" = "8400" ] && scheme="https"
            curl -ks "${CURL_ARGS[@]}" --max-time 8 \
                "${scheme}://${ip}:${port}/SearchSvc/CVWebService.svc/" \
                > "$cv_file" 2>&1 || true

            is_cv=0
            if grep -qiE '(CVWebService|CommVault|CVSearchSvc|Commvault Systems)' "$cv_file" 2>/dev/null; then
                is_cv=1
            fi

            if [ "$is_cv" = 1 ]; then
                hit "CommVault detected: $ip:$port (CVWebService reachable)"
            fi
            ;;

        1556)
            # ---------- Veritas NetBackup ----------
            # bpcd / vnetd listen on 1556 (legacy) and 13724 (current). Send
            # nothing — capture banner. Most NetBackup daemons accept-then-
            # silent without a valid request; nmap-NSE banner script is more
            # informative.
            nb_file="$OUT/$ip/netbackup_${port}.txt"
            if have nmap; then
                nmap -Pn -sT -p "$port" --script banner \
                    --max-retries 1 --host-timeout 15s \
                    "$ip" -oN "$nb_file" 2>/dev/null || true
            fi

            is_nb=0
            if [ -f "$nb_file" ]; then
                # nmap fingerprint match: 'vnetd' / 'pbx_exchange' / 'bpcd'
                if grep -qE '^[0-9]+/tcp[[:space:]]+open[[:space:]]+(vnetd|pbx_exchange|bpcd)' "$nb_file" 2>/dev/null; then
                    is_nb=1
                fi
            fi

            if [ "$is_nb" = 1 ]; then
                svc=$(grep -oE '^[0-9]+/tcp[[:space:]]+open[[:space:]]+[a-z_]+' "$nb_file" | head -1 | awk '{print $3}')
                hit "Veritas NetBackup detected: $ip:$port — service=${svc:-?}"
            fi
            ;;

        7778|7779)
            # ---------- Dell Avamar / PowerProtect legacy ----------
            av_file="$OUT/$ip/avamar_${port}.txt"
            if have nc; then
                timeout 5 nc -nv -w 4 "$ip" "$port" > "$av_file" 2>&1 || true
                if grep -qiE '(avamar|mcserver|gsan|connected|open)' "$av_file" 2>/dev/null; then
                    hit "Dell Avamar / PowerProtect legacy service reachable: $ip:$port"
                fi
            else
                miss "nc missing — skipping avamar/powerprotect legacy probe"
            fi
            ;;

        8543)
            # ---------- Rubrik / Cohesity / PowerProtect web APIs ----------
            have curl || { miss "curl missing — skipping backup API probe"; continue; }
            api_file="$OUT/$ip/backup_api_${port}.txt"
            curl -ks "${CURL_ARGS[@]}" --max-time 8 \
                -D "$api_file.headers" \
                "https://${ip}:${port}/api/v1/cluster/me" \
                > "$api_file.body" 2>&1 || true

            if grep -qiE '(rubrik|brik|cdm)' "$api_file.headers" "$api_file.body" 2>/dev/null; then
                hit "Rubrik backup API detected: $ip:$port"
            fi

            curl -ks "${CURL_ARGS[@]}" --max-time 8 \
                -D "$api_file.cohesity.headers" \
                "https://${ip}:${port}/irisservices/api/v1/public/cluster" \
                > "$api_file.cohesity.body" 2>&1 || true
            if grep -qiE '(cohesity|clusterIncarnationId|clusterSoftwareVersion)' \
                "$api_file.cohesity.headers" "$api_file.cohesity.body" 2>/dev/null; then
                hit "Cohesity backup API detected: $ip:$port"
            fi

            curl -ks "${CURL_ARGS[@]}" --max-time 8 \
                -D "$api_file.ppdm.headers" \
                "https://${ip}:${port}/api/v2/about" \
                > "$api_file.ppdm.body" 2>&1 || true
            if grep -qiE '(PowerProtect|PPDM|Data Manager)' \
                "$api_file.ppdm.headers" "$api_file.ppdm.body" 2>/dev/null; then
                hit "Dell PowerProtect Data Manager API detected: $ip:$port"
            fi
            ;;

        9101|9102|9103)
            # ---------- Bacula (director / fd / sd) ----------
            # Bacula's wire protocol is TLS-optional; the clear-text
            # handshake is a short ASCII hello. Any Bacula daemon
            # replies with either a greeting (`2000 OK Hello`) or an
            # auth-required error that still identifies as Bacula.
            have nc || { miss "nc missing — skipping bacula probe"; continue; }
            bc_file="$OUT/$ip/bacula_${port}.txt"
            printf 'Hello aranum calling\n' | timeout 5 nc -w4 "$ip" "$port" > "$bc_file" 2>&1 || true
            # Role from port number (also leaks from the reply when present)
            case "$port" in
                9101) role="director" ;;
                9102) role="file-daemon" ;;
                9103) role="storage-daemon" ;;
            esac
            if grep -qiE 'bacula|hello|TLS=|not authorized|2000|Dir|Fd|Sd|"Who are you"' "$bc_file" 2>/dev/null; then
                version=$(grep -oE 'bacula[- ]?[0-9]+\.[0-9]+(\.[0-9]+)?' "$bc_file" | head -1 || true)
                hit "Bacula ${role} detected: $ip:$port${version:+ — $version}"
            fi
            ;;

        6101|6103|6106)
            # ---------- Symantec/Veritas BackupExec Agent ----------
            # BE agent on these ports speaks a proprietary binary and
            # often ignores blind connects. nmap-NSE is the authoritative
            # banner probe; we fall back to a short nc banner grab.
            be_file="$OUT/$ip/backupexec_${port}.txt"
            if have nmap; then
                nmap -Pn -sT -p "$port" --script banner \
                    --max-retries 1 --host-timeout 15s \
                    "$ip" -oN "$be_file" 2>/dev/null || true
                if grep -qiE '(backupexec|backup-exec|^[0-9]+/tcp[[:space:]]+open[[:space:]]+(backupexec|synchronet-rtc|rets))' "$be_file" 2>/dev/null; then
                    hit "Veritas BackupExec Agent detected: $ip:$port"
                fi
            elif have nc; then
                timeout 5 nc -w4 "$ip" "$port" > "$be_file" 2>&1 < /dev/null || true
                grep -qiE '(backupexec|BE Agent)' "$be_file" 2>/dev/null \
                    && hit "Veritas BackupExec Agent detected: $ip:$port"
            fi
            ;;

        10000)
            # ---------- NDMP (BackupExec / legacy Avamar use this) ----------
            # NDMP NOTIFY_CONNECTION_STATUS as the first client message
            # elicits a NDMP_CONNECT_CLOSE or a version-matched NDMP
            # banner. A reply byte 0x80/0xa0 identifies NDMP.
            ndmp_file="$OUT/$ip/ndmp_${port}.bin"
            # NDMP header: 24-byte NDMP_REPLY (big-endian u32 length +
            # sequence + timestamp + msg type + reply seq + err). We
            # send a minimal NDMP_CONNECT_OPEN (msg 0x0902): 24-byte
            # header + body (u32 protocol_version = 4).
            printf '\x00\x00\x00\x20\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x09\x02\x00\x00\x00\x00\x00\x00\x00\x04' \
                | timeout 5 nc -w4 "$ip" "$port" | head -c 64 > "$ndmp_file" 2>&1 || true
            if [ -s "$ndmp_file" ]; then
                # NDMP reply should start with 0x00 0x00 0x00 0x20 (length 32)
                # and have msg type 0x0802 (NDMP_CONNECT_CLOSE reply) or
                # 0x0902 (NDMP_CONNECT_OPEN reply).
                hex="$(xxd -p -c 32 "$ndmp_file" 2>/dev/null | head -c 64)"
                if [ -n "${hex:-}" ]; then
                    # An NDMP reply tends to have 0x0000... at the top;
                    # we also look for ASCII identifiers (vendor strings
                    # commonly follow in NDMP_CONFIG_* messages).
                    if printf '%s' "$hex" | grep -qiE '^00000020' \
                       || strings -n 6 "$ndmp_file" | grep -qiE 'NDMP|BackupExec|Symantec|Veritas'; then
                        vendor="$(strings -n 6 "$ndmp_file" | grep -iE 'BackupExec|Symantec|Veritas|NetApp|EMC' | head -1 || true)"
                        hit "NDMP service detected: $ip:$port${vendor:+ — vendor hint: $vendor}"
                    fi
                fi
            fi
            ;;

        13701|13702|13705|13706|13708|13709|13710|13713|13720|13721|13722|13724|13782|13783)
            # ---------- NetBackup data-plane / control-plane ----------
            # Same approach as 1556: nmap banner probe is the oracle.
            nb_file="$OUT/$ip/netbackup_${port}.txt"
            if have nmap; then
                nmap -Pn -sT -p "$port" --script banner \
                    --max-retries 1 --host-timeout 15s \
                    "$ip" -oN "$nb_file" 2>/dev/null || true
                if grep -qE '^[0-9]+/tcp[[:space:]]+open[[:space:]]+(vnetd|pbx_exchange|bpcd|bpjava|vmd|ascd)' "$nb_file" 2>/dev/null; then
                    svc=$(grep -oE '^[0-9]+/tcp[[:space:]]+open[[:space:]]+[a-z_]+' "$nb_file" | head -1 | awk '{print $3}')
                    hit "Veritas NetBackup data-plane detected: $ip:$port — service=${svc:-?}"
                fi
            fi
            ;;

        2500|6160|6165|9393|9395|9401|10001|10002|10003|10004|10005|10006)
            # ---------- Veeam B&R extended ports ----------
            # These are REST/WAN-accel/Enterprise Manager variants;
            # we TLS-probe each and classify by the Server header or
            # a Veeam-labeled 401 response.
            have curl || { miss "curl missing — skipping veeam-ext probe"; continue; }
            vx_file="$OUT/$ip/veeam_${port}.txt"
            # Try HTTPS first, HTTP as a fallback.
            for sch in https http; do
                curl -ks "${CURL_ARGS[@]}" --max-time 6 \
                    -D "$vx_file.headers" \
                    "${sch}://${ip}:${port}/" > "$vx_file.body" 2>/dev/null || true
                if grep -qiE '^(server: veeam|x-restsvcsessionid|www-authenticate:.*veeam)' "$vx_file.headers" 2>/dev/null \
                   || grep -qiE 'veeam|vbrVersion|patchLevel' "$vx_file.body" 2>/dev/null; then
                    hit "Veeam B&R service detected: $ip:$port (${sch}) — supplementary port"
                    break
                fi
            done
            ;;

        *)
            log "backup: unsupported port $ip:$port"
            ;;
    esac

    throttle_sleep
done < "$TARGETS"

cat > "$OUT/_hints.txt" <<'EOF'
Backup infrastructure follow-ups (DETECT-ONLY here):

  Veeam B&R (9392):
    * CVE-2024-29849 — auth bypass + RCE chain (April 2024)
    * CVE-2023-27532 — pre-auth credential leak via Veeam.Backup.Service
    * CVE-2024-40711 — pre-auth RCE in Veeam Backup Enterprise Manager
    * Fingerprint vbrVersion against vendor advisory feed — DO NOT exploit
      without explicit engagement scope including the backup tier.
    * Veeam backs up domain controllers — compromise here yields ntds.dit
      equivalent access. Surface to customer as highest-tier finding.

  CommVault (8400 / 81):
    * CVE-2024-29156 — auth bypass on Web Server prior to 11.32.x
    * CVE-2023-7028 — privilege escalation on certain builds
    * `/webconsole/applicationManager/applicationConfig.do` endpoint
      historically leaks config — pre-auth on legacy builds.

  Veritas NetBackup (1556):
    * Pre-auth bpcd / vnetd chains in pre-9.x master servers; mostly
      patched but legacy environments still vulnerable.
    * Operator credentials are stored under
      /usr/openv/var/global/serverlist on master servers.

  Rubrik / Cohesity / Dell PowerProtect:
    * Review appliance reachability from user VLANs as a segmentation finding.
    * API access frequently implies snapshot, restore, credential vault, or
      cloud target control. Confirm backup-tier scope before deeper testing.
    * For Avamar / PowerProtect legacy ports, do not attach agents or initiate
      backup/restore workflows from this toolkit.

  Defensive note: backup infrastructure should be on a dedicated
  management VLAN with no inbound from user networks. Reaching any of
  the above from a normal user VLAN is a segmentation finding regardless
  of patch status.

  IMPORTANT: backup-tier exploitation is an engagement-scope question.
  Many engagement statements EXCLUDE backup infrastructure even when
  the rest of the network is in scope, because of recovery-time
  implications. Confirm scope before any follow-up.
EOF

log "backup dispatcher done."
