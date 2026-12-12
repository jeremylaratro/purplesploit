#!/usr/bin/env bash
# enum-rsync.sh — rsync daemon enumeration (port 873).
#
# rsync daemons with no auth export module listings to unauthenticated clients.
# Modules named etc, home, root, backup, var, srv, www frequently contain
# sensitive data (SSH keys, passwd files, web configs, database dumps).

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/_lib.sh"
parse_common_args "$@" || exit 1
log "rsync: $(wc -l < "$TARGETS") targets -> $OUT"

if ! have rsync; then
    miss "rsync not installed — rsync dispatcher cannot probe"
    exit 0
fi

# Lines rsync emits that are NOT modules — the daemon greeting and any
# diagnostic/MOTD banner.  The earlier parser counted these as modules, so
# a wide-open daemon with zero modules still produced a bogus UNAUTH hit
# and a password-protected daemon produced a hit whose "module list" was
# "@RSYNCD:" and "@ERROR:".
_is_rsync_banner() {
    case "$1" in
        @RSYNCD:*|@ERROR:*|rsync:*|"rsync error:"*) return 0 ;;
    esac
    return 1
}

while read -r target; do
    [ -z "$target" ] && continue
    read -r ip port <<< "$(split_ipport "$target")"
    # Default to 873 when split_ipport returned an empty port (bare IP) or
    # the inventory wrote a non-numeric suffix.  Without this, `rsync
    # --port=<IP>` returned rc=1 "syntax or usage error" against every
    # wide-open daemon and the dispatcher logged it as a miss.
    if ! [[ "$port" =~ ^[0-9]+$ ]]; then
        port=873
    fi
    mkdir -p "$OUT/$ip"

    # Bracket IPv6 for the URL so rsync's url parser doesn't fall back to
    # its remote-shell syntax (`::1` reads as `host=` + `path=1`).  IPv4
    # and hostnames are passed through unchanged.
    if [[ "$ip" == *:* ]]; then
        url_host="[$ip]"
    else
        url_host="$ip"
    fi

    # ---------- list modules (unauthenticated) ----------
    # Separate stdout (modules) from stderr (banner / errors) so banner
    # lines never contaminate the module parser.  rsync emits the module
    # list to stdout and @RSYNCD:/error messages to stderr.
    timeout 10 rsync --port="$port" "rsync://$url_host/" \
        > "$OUT/$ip/modules_${port}.txt" \
        2> "$OUT/$ip/modules_${port}.err"
    rc=$?

    # Parse modules regardless of rc: some daemons advertise their module
    # list on stdout and then close with rc=5/10/23 depending on protocol
    # version.  The old gate ("rc=0 only") dropped those hits silently.
    #
    # Format per rsync protocol: "<modulename>\t<comment>" (fixed-width
    # space padding before the tab is allowed).  A line with no TAB is
    # NOT a module — it's a greeting, MOTD, or error.  Requiring a tab
    # (vs a character-class regex) accepts any legal rsync module name
    # — rsync only forbids `/` and `]` in the name itself — AND rejects
    # arbitrary MOTD text like "Authorized users only" which the earlier
    # whitespace-split would have promoted to a fake module "Authorized".
    module_count=0
    modules_found=""
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        _is_rsync_banner "$line" && continue
        # Require a tab; split on first tab.
        case "$line" in
            *$'\t'*) : ;;
            *) continue ;;
        esac
        mod="${line%%$'\t'*}"
        # Trim trailing spaces from the padded module name.
        mod="${mod%"${mod##*[![:space:]]}"}"
        [ -z "$mod" ] && continue
        # Reject names containing `/` or `]` (rsync's only character
        # bans) — anything else, including `.backup`, `+prod`, `2024`,
        # is a valid module name.
        case "$mod" in
            */*|*\]*) continue ;;
        esac
        module_count=$((module_count + 1))
        modules_found="${modules_found}${modules_found:+,}$mod"
    done < "$OUT/$ip/modules_${port}.txt"

    if [ "$module_count" -gt 0 ]; then
        hit "UNAUTH: rsync unauthenticated modules: $ip:$port — $modules_found"
    elif [ "$rc" -ne 0 ]; then
        # Genuine failure — no modules AND the probe exited non-zero.
        # Keep this as a diagnostic miss so the operator sees why the
        # dispatcher produced nothing.
        err_tail=$(head -c 240 "$OUT/$ip/modules_${port}.err" 2>/dev/null | tr '\n' ' ')
        miss "rsync probe failed at $ip:$port (rc=$rc): ${err_tail:-no output}"
        throttle_sleep
        continue
    fi
    # rc=0 with zero modules = reachable daemon but no modules exposed.
    # Not a finding, not a failure.

    # ---------- per-module listing (up to 10 modules) ----------
    # Walk the modules_found CSV (already banner-filtered and name-valid)
    # instead of re-parsing modules_${port}.txt.
    listed=0
    IFS=',' read -r -a _rsync_mods <<< "$modules_found"
    for mod in "${_rsync_mods[@]}"; do
        [ -z "$mod" ] && continue
        [ "$listed" -ge 10 ] && break

        timeout 10 rsync --port="$port" "rsync://$url_host/$mod/" \
            > "$OUT/$ip/${mod}_listing_${port}.txt" 2>&1 || true
        listed=$((listed + 1))

        # ---------- high-value module check ----------
        if echo "$mod" | grep -qE '^(etc|home|root|backup|var|srv|www)$'; then
            hit "rsync HIGH-VALUE module exposed anonymously: $ip:$port::$mod"
        fi
    done

    throttle_sleep
done < "$TARGETS"

cat > "$OUT/_hints.txt" <<'EOF'
rsync follow-ups:
  * Pull a file: rsync rsync://<ip>/<module>/path/to/file ./local/
  * Pull a tree: rsync -av rsync://<ip>/<module>/ ./local/tree/
  * Check for secrets = or auth users = directives in rsyncd.conf
    (server-side, but often exposed via the etc or root module itself).
  * High-value paths: /etc/passwd, /etc/shadow, /root/.ssh/,
    /home/*/.ssh/authorized_keys, /var/www/ config files, /backup/.
  * rsync module source: /etc/rsyncd.conf — check path = entries
    to understand what filesystem path each module maps to.
EOF

log "rsync dispatcher done."
