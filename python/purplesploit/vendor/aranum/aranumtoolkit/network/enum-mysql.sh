#!/usr/bin/env bash
# enum-mysql.sh — MySQL / MariaDB enumeration + cred check.
#
# Phases:
#   1. nmap mysql-* NSE scripts
#   2. Anonymous + root-no-pwd probes via `mysql` client
#   3. nxc mysql cred check (if creds present)
#   4. Authenticated recon — version, current_user, FILE priv check,
#      secure_file_priv inspection (governs INTO OUTFILE)
#
# READ-ONLY. No INSERT / UPDATE / DELETE / DROP.

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/_lib.sh"
parse_common_args "$@" || exit 1
log "mysql: $(wc -l < "$TARGETS") targets -> $OUT"

IPS=$(ips_only "$TARGETS")

# ---------- 1. nmap NSE ----------
if have nmap; then
    log "nmap mysql-info + mysql-empty-password + mysql-users"
    nmap -Pn $(nmap_bound_args) -p3306 --script 'mysql-info,mysql-empty-password,mysql-users,mysql-databases,mysql-variables' \
         -iL "$(nmap_target_file "$OUT" "$IPS")" -oA "$OUT/nmap-mysql" >/dev/null 2>&1 || true
fi

# ---------- 1b. MySQL handshake-packet banner fallback ----------
# MySQL / MariaDB sends an unsolicited Initial Handshake packet on connect
# (protocol version 0x0a, followed by a NUL-terminated server-version
# string). The nmap NSE scripts (mysql-info et al.) require the `mysql`
# shortport match AND an auth plugin they understand — MySQL 8.4's
# caching_sha2_password breaks them. A raw read of the first 128 bytes
# of the handshake extracts the version string reliably on any port.
if have python3; then
    while read -r target; do
        [ -z "$target" ] && continue
        read -r ip port <<< "$(split_ipport "$target")"
        mkdir -p "$OUT/$ip"
        python3 - "$ip" "$port" "$OUT/$ip/mysql_banner_${port}.bin" <<'PY' \
            > "$OUT/$ip/mysql_banner_${port}.txt" 2>&1 || true
import socket, sys
ip, port, out_bin = sys.argv[1], int(sys.argv[2]), sys.argv[3]
try:
    with socket.create_connection((ip, port), timeout=5) as s:
        s.settimeout(5)
        data = s.recv(256)
except Exception as exc:
    sys.exit("connect: {}".format(exc))
if len(data) < 5:
    sys.exit("short handshake")
with open(out_bin, "wb") as fh:
    fh.write(data)
# 3-byte length + 1-byte packet number, then protocol version at offset 4.
# MySQL / MariaDB always starts with protocol 10 (0x0a) here. Version
# string is NUL-terminated starting at offset 5.
if data[4] != 0x0a:
    sys.exit("not-mysql: first-byte=0x{:02x}".format(data[4]))
end = data.find(b"\x00", 5)
if end < 0:
    sys.exit("version-truncated")
version = data[5:end].decode("latin-1", errors="replace")
flavor = "MariaDB" if "MariaDB" in version else "MySQL"
print("hit flavor={} version={}".format(flavor, version))
PY
        if grep -q '^hit ' "$OUT/$ip/mysql_banner_${port}.txt" 2>/dev/null; then
            v=$(awk -F'version=' '{print $2}' "$OUT/$ip/mysql_banner_${port}.txt" | head -1 | tr -d '\r\n ')
            f=$(awk -F'[= ]+' '{for(i=1;i<=NF;i++) if($i=="flavor"){print $(i+1); exit}}' "$OUT/$ip/mysql_banner_${port}.txt")
            hit "MySQL service detected: $ip:$port — ${f:-MySQL} ${v:-?} (handshake packet)"
        fi
    done < "$TARGETS"
fi

# ---------- 2. anonymous + root-no-pwd probes ----------
if have mysql; then
    log "mysql client anon + root-no-pwd probes"
    while read -r target; do
        [ -z "$target" ] && continue
        read -r ip port <<< "$(split_ipport "$target")"
        mkdir -p "$OUT/$ip"
        for user in "" root admin mysql; do
            out_file="$OUT/$ip/anon_${user:-empty}_${port}.txt"
            timeout 8 mysql -h "$ip" -P "$port" -u "${user:-}" --connect-timeout=5 \
                --batch --silent --raw -e "SELECT VERSION(), USER(), CURRENT_USER();" \
                > "$out_file" 2>&1 || true
            if grep -qE '^[0-9]+\.[0-9]+\.' "$out_file" 2>/dev/null; then
                hit "ANON AUTH: $ip:$port user=${user:-<empty>} (no password required)"
            fi
        done
    done < "$TARGETS"
else
    miss "mysql client not installed — skipping anon probes"
fi

# ---------- 3. nxc mysql + authenticated recon ----------
if (have nxc || have netexec); then
    NXC=$(command -v nxc || command -v netexec)
    NXC_ARGS=()
    nxc_creds_array NXC_ARGS

    log "nxc mysql (cred check)"
    echo "$IPS" | "$NXC" mysql - "${NXC_ARGS[@]}" \
        > "$OUT/nxc_mysql.txt" 2>&1 || true

    if [ -n "${ENUM_USER:-}" ] && [ -n "${ENUM_PASS:-}" ] && have mysql; then
        log "mysql authenticated recon (FILE priv + secure_file_priv)"
        while read -r target; do
            [ -z "$target" ] && continue
            read -r ip port <<< "$(split_ipport "$target")"
            mkdir -p "$OUT/$ip"
            timeout 10 mysql -h "$ip" -P "$port" -u "$ENUM_USER" --password="$ENUM_PASS" \
                --connect-timeout=5 --batch --silent --raw \
                -e "SELECT VERSION();
                    SELECT CURRENT_USER();
                    SELECT user, host, plugin FROM mysql.user;
                    SHOW VARIABLES LIKE 'secure_file_priv';
                    SHOW VARIABLES LIKE 'local_infile';
                    SHOW GRANTS;" \
                > "$OUT/$ip/auth_recon_${port}.txt" 2>&1 || true
        done < "$TARGETS"
    fi
fi

# ---------- 4. hints ----------
cat > "$OUT/_hints.txt" <<'EOF'
MySQL post-auth privilege escalation paths:
  * SELECT ... INTO OUTFILE '/path/file' — requires FILE priv AND
    secure_file_priv to be NULL or a writable webroot. Check auth_recon.
  * LOAD DATA LOCAL INFILE — server tells client to read a file (CVE-2019-12086
    territory if client side is mysql-connector with no validation).
  * UDF (user-defined function) RCE — requires INSERT into mysql.func and
    plugin_dir to be writable. Modern hardened defaults block this.
  * Read mysql.user password hashes (mysql_native_password) for offline crack.
Each requires specific GRANTs — review auth_recon.txt SHOW GRANTS output.
EOF

log "mysql dispatcher done."
