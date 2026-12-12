#!/usr/bin/env bash
# bulk-enum-linux.sh — run standalones/linux/linenum-fast.sh against many hosts in parallel
# via stdin-pipe over SSH. Per ADR-002 + ADR-006 (workstream 1a).
#
# Output layout (mirrors auto-enum.sh):
#     <outdir>/
#       run.log              — central timestamped journal
#       hosts.txt            — copy of the input target list (audit)
#       known_hosts          — engagement-scoped SSH known_hosts silo
#       _summary.tsv         — one row per host
#                              (host  status  rc  elapsed_s  size_kb  fail_reason)
#       <host>/
#         linenum.txt        — raw stdout from linenum-fast.sh
#         linenum.err        — stderr (ssh errors + script warnings)
#         _meta.json         — {rc, status, fail_reason, auth_mode, started, ...}
#         .done              — written iff rc=0 (for --resume)
#
# The remote script is NEVER written to disk on the target. stdin-pipe means it
# lives only in the SSH session's bash memory.
#
# ---------------------------------------------------------------------------
# Auth modes (ADR-006 workstream 1a — canonical SSH-option spec):
#
#   KEY            --key and/or ssh-agent, no --pass. Non-interactive pubkey.
#                  BatchMode=yes, PreferredAuthentications=publickey,
#                  -i + IdentitiesOnly=yes when --key is given.
#   PASS           --pass, no --key. Password via sshpass -e.
#                  BatchMode=no (sshpass needs the interactive prompt),
#                  PubkeyAuthentication=no, NumberOfPasswordPrompts=1,
#                  PreferredAuthentications=keyboard-interactive,password.
#   KEY_THEN_PASS  both --key and --pass. Try the key first, fall back to the
#                  password. BatchMode=no, -i + IdentitiesOnly=yes,
#                  PreferredAuthentications=publickey,keyboard-interactive,password,
#                  NumberOfPasswordPrompts=1. PubkeyAuthentication is NOT disabled.
#
# The historical bug (ADR-006): BatchMode=yes was set unconditionally, including
# on the --pass path. BatchMode disables the interactive password prompt that
# sshpass exists to answer, so every host returned 255 "Permission denied".
# The option builder now keys every BatchMode / PubkeyAuthentication / -i choice
# off the explicit auth mode, never off the mere presence of a password.
#
# NOTE on passphrase-encrypted keys: in KEY_THEN_PASS mode with a passphrase-
# protected --key, ssh prompts "Enter passphrase for key ...". sshpass -e would
# feed the *login password* into that passphrase prompt (it matches "assword"),
# which is wrong. For encrypted keys, load them into ssh-agent instead
# (`ssh-add key`) and use KEY mode — the agent answers the passphrase once.
# ---------------------------------------------------------------------------

set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
LINENUM="$PROJECT_ROOT/standalones/linux/linenum-fast.sh"
POSTURE="$PROJECT_ROOT/standalones/linux/host-posture.sh"
HARVEST="$PROJECT_ROOT/aranumtoolkit/network/harvest.py"
BATTERY_SCRIPTS=(
    "$PROJECT_ROOT/standalones/linux/pwnkit-check.sh"
    "$PROJECT_ROOT/standalones/linux/looney-check.sh"
    "$PROJECT_ROOT/standalones/linux/overlayfs-check.sh"
    "$PROJECT_ROOT/standalones/linux/capabilities-enum.sh"
    "$PROJECT_ROOT/standalones/linux/writable-files.sh"
    "$PROJECT_ROOT/standalones/linux/group-enum.sh"
    "$PROJECT_ROOT/standalones/linux/sudo-enum.sh"
    "$PROJECT_ROOT/standalones/linux/suid-gtfobins.sh"
    "$PROJECT_ROOT/standalones/linux/cron-enum.sh"
    "$PROJECT_ROOT/standalones/linux/apt-source-check.sh"
    "$PROJECT_ROOT/standalones/linux/io-uring-check.sh"
    "$PROJECT_ROOT/standalones/linux/container-detect.sh"
    "$PROJECT_ROOT/standalones/linux/proc-hardening-check.sh"
    "$PROJECT_ROOT/standalones/linux/creds-hunt.sh"
    "$PROJECT_ROOT/standalones/linux/key-harvest.sh"
    "$PROJECT_ROOT/standalones/passwords/password-scrape.sh"
)

# Source shared helpers (curl_ua, throttle_*, etc. — J.4 only needs throttle_*).
# shellcheck source=_lib.sh
. "$SCRIPT_DIR/_lib.sh"

# ---------- defaults ----------
TARGETS=""
AUTHORIZED_PAIRS=""
INPUT_FILE=""
OUTDIR="./bulk-enum-results"
SSH_USER=""
SSH_KEY=""
SSH_PASS=""
SSH_PORT="22"
CONNECT_TIMEOUT="10"
PARALLEL=4
THROTTLE=0
THROTTLE_EXPLICIT_PARALLEL=0
DRY_RUN=0
RESUME=0
PREFLIGHT=1
RETRIES=1
RETRY_BACKOFF=2
# Per-host wall-clock cap for the whole enum (auth + remote script). A slow /
# tarpit / NFS-heavy target can otherwise pin its parallel slot forever —
# ssh ServerAlive only catches DEAD connections, not slow-but-alive ones.
# 0 = unlimited (legacy behaviour). Requires coreutils `timeout`.
HOST_TIMEOUT=600
WITH_POSTURE=0
WITH_BATTERY=0

usage() {
    cat <<EOF
Usage: ${ARANUM_PROG:-$(basename "$0")} (--targets <file> | --authorized-pairs <jsonl>) [-o <outdir>] [options]

Required:
  --targets FILE         one host per line. Format: 'host', 'user@host', or
                         'user@host:port'. Lines starting with '#' are skipped.
                         A bare host uses --user (or current \$USER).
  --authorized-pairs FILE
                         versioned JSON Lines emitted by ssh-key-triage.py;
                         each row supplies its own key, user, bare host, and port

Output:
  -o, --output DIR       results dir (default: $OUTDIR)

Auth (KEY / PASS / KEY_THEN_PASS — see header), or rely on ssh-agent:
  -u, --user USER        default username for bare-host lines
  -k, --key FILE         SSH private key (-i FILE). For passphrase-encrypted
                         keys prefer ssh-agent (ssh-add) — see header note.
  --pass PASSWORD        password via sshpass (sshpass MUST be installed)
                         WARNING: visible in 'ps'; prefer --key or ssh-agent
                         --key + --pass = try key first, fall back to password.

Connection:
  --port N               default SSH port (default: $SSH_PORT)
  --connect-timeout SEC  ssh ConnectTimeout (default: $CONNECT_TIMEOUT)
  --ssh-opt 'K=V'        repeatable extra '-o K=V' (e.g. ProxyJump=bastion)
  --jump HOST            shorthand for --ssh-opt 'ProxyJump=HOST'

Reliability:
  --preflight            auth-probe the first host before the fan-out (default on)
  --no-preflight         skip the preflight probe
  --retries N            attempts per host (default: $RETRIES). Retries only
                         TIMEOUT/UNREACHABLE — never AUTH_FAIL (lockout risk).
  --host-timeout SEC     wall-clock cap per host for auth+enum (default:
                         $HOST_TIMEOUT, 0=unlimited). A slow/tarpit/NFS host that
                         exceeds it is killed and marked HOST_TIMEOUT (partial
                         output kept). Needs coreutils 'timeout'.

Tuning:
  -P, --parallel N       parallel hosts (default: $PARALLEL, hard-capped at 16
                         to protect operator's local-side resource limits)
  --throttle             gentle mode: collapses to -P 1 + ENUM_THROTTLE_DELAY
                         seconds between hosts. Operator -P wins over default.
  --with-posture         also run standalones/linux/host-posture.sh (read-only
                         POSTURE|<check>|<status>|<detail> lines) after
                         linenum-fast.sh in the same session; output stays in
                         linenum.txt. The combined payload is $OUTDIR/_payload.sh.
  --with-battery         append the read-only Linux enumeration battery and
                         harvest producers (default off). Structured harvest-1
                         records are captured per host in _harvest.jsonl.
  --dry-run              print plan + effective env, don't connect
  --resume               skip hosts that have a .done marker from a prior run

  -h, --help             show this help

Examples:
  ${ARANUM_PROG:-$(basename "$0")} --targets prod.txt -u jay -k ~/.ssh/id_rsa -o ./prod
  ${ARANUM_PROG:-$(basename "$0")} --targets lab.txt --user lab --pass 'Hunter2!' --throttle -o ./lab
  ${ARANUM_PROG:-$(basename "$0")} --targets dev.txt -P 8 --jump bastion.corp -o ./dev
  ${ARANUM_PROG:-$(basename "$0")} --targets prev.txt --resume -o ./prev    # continue an interrupted run

Per-host status (in _summary.tsv / _meta.json):
  OK  AUTH_LOCKOUT  AUTH_FAIL  UNREACHABLE  TIMEOUT  HOST_TIMEOUT  REMOTE_ERR

Per ADR-002:
  - linenum-fast.sh is piped over stdin (never lands on target disk)
  - known_hosts is per-engagement (\$OUTDIR/known_hosts) — not ~/.ssh/known_hosts
  - StrictHostKeyChecking=accept-new on first contact; verified thereafter

After the run:
  aranumtoolkit/network/report.py \$OUTDIR        # findings.json + report.md + report.html
EOF
}

# ---------- arg parsing ----------
EXTRA_SSH_OPTS_ARR=()
while [ $# -gt 0 ]; do
    case "$1" in
        --targets)         TARGETS="$2"; shift 2 ;;
        --authorized-pairs) AUTHORIZED_PAIRS="$2"; shift 2 ;;
        -o|--output)       OUTDIR="$2"; shift 2 ;;
        -u|--user)         SSH_USER="$2"; shift 2 ;;
        -k|--key)          SSH_KEY="$2"; shift 2 ;;
        --pass)            SSH_PASS="$2"; shift 2 ;;
        --port)            SSH_PORT="$2"; shift 2 ;;
        --connect-timeout) CONNECT_TIMEOUT="$2"; shift 2 ;;
        --ssh-opt)         EXTRA_SSH_OPTS_ARR+=(-o "$2"); shift 2 ;;
        --jump)            EXTRA_SSH_OPTS_ARR+=(-o "ProxyJump=$2"); shift 2 ;;
        --preflight)       PREFLIGHT=1; shift ;;
        --no-preflight)    PREFLIGHT=0; shift ;;
        --retries)         RETRIES="$2"; shift 2 ;;
        --host-timeout)    HOST_TIMEOUT="$2"; shift 2 ;;
        -P|--parallel)     PARALLEL="$2"; THROTTLE_EXPLICIT_PARALLEL=1; shift 2 ;;
        --throttle)        THROTTLE=1; shift ;;
        --with-posture)    WITH_POSTURE=1; shift ;;
        --with-battery)    WITH_BATTERY=1; shift ;;
        --dry-run)         DRY_RUN=1; shift ;;
        --resume)          RESUME=1; shift ;;
        -h|--help)         usage; exit 0 ;;
        *) err "unknown arg: $1"; usage; exit 1 ;;
    esac
done

if { [ -z "$TARGETS" ] && [ -z "$AUTHORIZED_PAIRS" ]; } || \
   { [ -n "$TARGETS" ] && [ -n "$AUTHORIZED_PAIRS" ]; }; then
    err "exactly one of --targets or --authorized-pairs is required"
    usage
    exit 1
fi
[ -n "$TARGETS" ] && [ ! -f "$TARGETS" ] && { err "targets file not found: $TARGETS"; exit 2; }
[ -n "$AUTHORIZED_PAIRS" ] && [ ! -f "$AUTHORIZED_PAIRS" ] && { err "authorized-pairs file not found: $AUTHORIZED_PAIRS"; exit 2; }
[ ! -r "$LINENUM" ] && { err "linenum-fast.sh missing or unreadable: $LINENUM"; exit 2; }
[ "$WITH_POSTURE" = 1 ] && [ ! -r "$POSTURE" ] && { err "host-posture.sh missing or unreadable: $POSTURE"; exit 2; }
[ "$WITH_BATTERY" = 1 ] && [ ! -r "$HARVEST" ] && { err "harvest.py missing or unreadable: $HARVEST"; exit 2; }
have python3 || { err "python3 is required for safe metadata serialization"; exit 2; }

# Resource-cap parallelism — protects local fd limits / process table at scale.
if ! [[ "$PARALLEL" =~ ^[0-9]+$ ]] || [ "$PARALLEL" -lt 1 ] || [ "$PARALLEL" -gt 16 ]; then
    err "parallel must be an integer in 1..16 (you asked for $PARALLEL)"
    exit 2
fi

if ! [[ "$RETRIES" =~ ^[0-9]+$ ]] || [ "$RETRIES" -lt 1 ]; then
    err "--retries must be a positive integer (got: $RETRIES)"
    exit 2
fi

if ! [[ "$HOST_TIMEOUT" =~ ^[0-9]+$ ]]; then
    err "--host-timeout must be a non-negative integer of seconds (got: $HOST_TIMEOUT)"
    exit 2
fi
# Enforce a host-timeout only if coreutils `timeout` exists; degrade loudly.
# The per-host wrapper array is rebuilt inside run_one_host from this scalar
# (arrays can't cross the xargs subshell boundary; the scalar is exported).
if [ "$HOST_TIMEOUT" -gt 0 ] && ! have timeout; then
    err "--host-timeout $HOST_TIMEOUT requested but coreutils 'timeout' not found — running without a per-host cap"
    HOST_TIMEOUT=0
fi

# Validate auth combination
if [ -n "$SSH_PASS" ] && ! have sshpass; then
    err "--pass requires sshpass (install: sudo dnf install sshpass / apt install sshpass)"
    exit 2
fi
if [ -n "$SSH_KEY" ] && [ ! -r "$SSH_KEY" ]; then
    err "--key not readable: $SSH_KEY"; exit 2
fi

mkdir -p "$OUTDIR" || { err "cannot create output directory: $OUTDIR"; exit 2; }
[ -d "$OUTDIR" ] || { err "output path is not a directory: $OUTDIR"; exit 2; }
chmod 700 "$OUTDIR" || { err "cannot secure output directory: $OUTDIR"; exit 2; }

# ssh-key-triage handoff normalization. Validate every JSONL row before any
# endpoint consumer sees it, then encode free-form strings so xargs transports
# each record as one shell argument without re-parsing display strings.
if [ -n "$AUTHORIZED_PAIRS" ]; then
    INPUT_FILE="$OUTDIR/.authorized_pairs.normalized"
    if ! python3 - "$AUTHORIZED_PAIRS" > "$INPUT_FILE" <<'PY'
import base64, hashlib, json, os, pathlib, sys

SCHEMA = "aranum.authorized-ssh-pair/v1"
path = pathlib.Path(sys.argv[1])
count = 0
seen_ids = set()
for lineno, raw in enumerate(path.read_text(errors="strict").splitlines(), 1):
    if not raw.strip():
        continue
    try:
        row = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"authorized-pairs line {lineno}: invalid JSON: {exc}")
    if not isinstance(row, dict) or row.get("schema") != SCHEMA:
        raise SystemExit(f"authorized-pairs line {lineno}: expected schema {SCHEMA}")
    key, user, host, port = row.get("key"), row.get("user"), row.get("host"), row.get("port")
    if not all(isinstance(v, str) and v and not any(ord(c) < 32 for c in v)
               for v in (key, user, host)):
        raise SystemExit(f"authorized-pairs line {lineno}: key/user/host must be nonempty control-free strings")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise SystemExit(f"authorized-pairs line {lineno}: port must be an integer in 1..65535")
    if not pathlib.Path(key).is_file() or not os.access(key, os.R_OK):
        raise SystemExit(f"authorized-pairs line {lineno}: key is not a readable file: {key}")
    identity_bytes = json.dumps(
        [key, user, host, port], ensure_ascii=False, separators=(",", ":")
    ).encode()
    artifact_id = "pair-" + hashlib.sha256(identity_bytes).hexdigest()
    if artifact_id in seen_ids:
        continue
    seen_ids.add(artifact_id)
    enc = lambda value: base64.b64encode(value.encode()).decode()
    print(f"__ARANUM_PAIR_V1__:{enc(key)}:{enc(user)}:{enc(host)}:{port}:{artifact_id}")
    count += 1
if count == 0:
    raise SystemExit("authorized-pairs manifest contains no endpoint rows")
PY
    then
        err "authorized-pairs validation failed"
        exit 2
    fi
else
    INPUT_FILE="$TARGETS"
fi

# ---------- G.7 --throttle (parity with auto-enum.sh) ----------
if [ "$THROTTLE" = 1 ]; then
    echo "[*] --throttle: gentle-mode defaults active"
    if [ "$THROTTLE_EXPLICIT_PARALLEL" = 1 ]; then
        echo "    parallel:    $PARALLEL  (operator-explicit; --throttle did not override)"
    else
        PARALLEL=1
        echo "    parallel:    1  (--throttle default; override with -P N)"
    fi
    export ENUM_THROTTLE=1
    : "${ENUM_THROTTLE_DELAY:=1}"; export ENUM_THROTTLE_DELAY
    echo "    inter-host delay: ${ENUM_THROTTLE_DELAY}s"
fi

# ---------- run.log ----------
RUN_LOG="$OUTDIR/run.log"
run_log() { printf "%s  %s\n" "$(date -Iseconds)" "$*" >> "$RUN_LOG"; }
run_log "=== bulk-enum-linux run started ==="
run_log "input=${AUTHORIZED_PAIRS:-$TARGETS} outdir=$OUTDIR parallel=$PARALLEL resume=$RESUME throttle=$THROTTLE retries=$RETRIES preflight=$PREFLIGHT"
run_log "user=${SSH_USER:-<bare/agent>} key=${SSH_KEY:-<none>} pass=${SSH_PASS:+<set>}"
run_log "linenum=$LINENUM ($(wc -l < "$LINENUM") lines)"

# ---------- payload ----------
# Default: linenum-fast.sh is shipped byte-for-byte. With --with-posture the
# privesc body runs in a subshell with stdin closed, so bash reads the whole
# block before running it: no command inside can consume the rest of the
# stream, and an exit inside it cannot skip the posture collector after it.
append_battery_segment() {
    local script="$1" name
    name="$(basename "$script" .sh)"
    if [ ! -r "$script" ]; then
        printf '[?] battery segment missing/unreadable; skipping: %s\n' "$script" >&2
        run_log "battery-skip: missing=$script"
        return 0
    fi
    printf '\n# >>> aranum battery segment: %s\n(\n' "$name"
    case "$name" in
        creds-hunt|key-harvest)
            [ "$name" = creds-hunt ] && printf 'set -- --battery-safe\n' || printf 'set --\n'
            printf 'exec 3>&2\nexport ARANUM_HARVEST_FD=3\nexport ARANUM_HARVEST_PREFIX="%s"\nexport ARANUM_SOURCE_HOST="${ARANUM_SOURCE_HOST:-$(hostname 2>/dev/null || printf unknown)}"\n' "$HARVEST_TAG"
            ;;
        password-scrape)
            printf 'set -- --battery-safe --history --context --no-summary\nexec 3>&2\nexport ARANUM_HARVEST_FD=3\nexport ARANUM_HARVEST_PREFIX="%s"\nexport ARANUM_SOURCE_HOST="${ARANUM_SOURCE_HOST:-$(hostname 2>/dev/null || printf unknown)}"\n' "$HARVEST_TAG"
            ;;
    esac
    cat -- "$script"
    printf '\n) </dev/null\n# <<< aranum battery segment: %s\n' "$name"
    run_log "battery-add: $name"
}

PAYLOAD="$LINENUM"
HARVEST_TAG=""
if [ "$WITH_BATTERY" = 1 ]; then
    HARVEST_TAG="ARANUM-HARVEST-$(python3 -c 'import secrets; print(secrets.token_hex(24))'):"
fi
if [ "$WITH_POSTURE" = 1 ] || [ "$WITH_BATTERY" = 1 ]; then
    PAYLOAD="$OUTDIR/_payload.sh"
    {
        printf '(\n'
        cat -- "$LINENUM"
        printf '\n) </dev/null\n'
        if [ "$WITH_POSTURE" = 1 ]; then
            cat -- "$POSTURE"
        fi
        if [ "$WITH_BATTERY" = 1 ]; then
            for battery_script in "${BATTERY_SCRIPTS[@]}"; do
                append_battery_segment "$battery_script"
            done
        fi
        # The composed payload's exit status must reflect that the posture/battery
        # payload RAN to completion (code execution succeeded) — not any collector's
        # own exit code. (Applies to both compositions; posture already exits 0, so
        # this is the robust, consistent "ran to completion" contract.)
        # Several standalone collectors signal findings through their exit status
        # (e.g. password-scrape exits 1 when it scrapes any secret); as the last
        # command in the payload that would otherwise become the whole payload's
        # rc, which the SSH transport classifies REMOTE_ERR and sweep then treats
        # as NOT owned (OWNED_OUTCOMES={"OK"}) — so a Linux host with any findable
        # secret would never be owned under --propagate --with-battery. Findings
        # live in the per-collector output and the harvest FD, never the rc, so
        # force a clean completion status. A genuine mid-payload crash still leaves
        # a non-zero rc because this line is never reached. See REVIEW-020 follow-up.
        printf '\nexit 0\n'
    } > "$PAYLOAD" || { err "cannot write payload: $PAYLOAD"; exit 2; }
    [ "$WITH_POSTURE" = 1 ] && run_log "with-posture: payload=$PAYLOAD ($(wc -l < "$PAYLOAD") lines)"
    [ "$WITH_BATTERY" = 1 ] && run_log "with-battery: payload=$PAYLOAD ($(wc -l < "$PAYLOAD") lines)"
fi

# Copy the input list to the output dir for audit
if [ -n "$AUTHORIZED_PAIRS" ]; then
    cp -- "$AUTHORIZED_PAIRS" "$OUTDIR/authorized-pairs.jsonl"
else
    cp -- "$TARGETS" "$OUTDIR/hosts.txt"
fi

# Per-engagement known_hosts (ADR-002 D3)
KNOWN_HOSTS="$OUTDIR/known_hosts"
[ -f "$KNOWN_HOSTS" ] || : > "$KNOWN_HOSTS"

# Persist extra ssh -o args to disk so per-host subshells can read them
# without env-var serialization gymnastics. One arg per line.
SSH_EXTRA_FILE="$OUTDIR/.ssh_extra_opts"
: > "$SSH_EXTRA_FILE"
for opt in "${EXTRA_SSH_OPTS_ARR[@]}"; do
    printf '%s\n' "$opt" >> "$SSH_EXTRA_FILE"
done

# ---------- auth mode selection (ADR-006 1a) ----------
# Determine the auth mode from which of --key/--pass are set. This is the single
# switch that all BatchMode / PubkeyAuthentication / -i decisions key off — never
# the mere presence of a password.
auth_mode() {
    local key="${1:-$SSH_KEY}"
    if [[ -n "$key" && -n "$SSH_PASS" ]]; then
        printf 'KEY_THEN_PASS'
    elif [[ -n "$SSH_PASS" ]]; then
        printf 'PASS'
    else
        printf 'KEY'
    fi
}

# ---------- common ssh args (mode-aware, ADR-006 canonical spec table) ----------
ssh_base_args() {
    local mode="$1"
    local key="${2:-$SSH_KEY}"
    local args=(
        -o "ConnectTimeout=$CONNECT_TIMEOUT"
        -o "ServerAliveInterval=15"
        -o "ServerAliveCountMax=4"
        -o "StrictHostKeyChecking=accept-new"
        -o "UserKnownHostsFile=$KNOWN_HOSTS"
        -o "LogLevel=ERROR"
    )
    case "$mode" in
        KEY)
            args+=(-o "BatchMode=yes" -o "PreferredAuthentications=publickey")
            if [[ -n "$key" ]]; then
                args+=(-i "$key" -o "IdentitiesOnly=yes")
            fi
            ;;
        PASS)
            # No BatchMode=yes: sshpass drives the interactive password prompt.
            args+=(
                -o "BatchMode=no"
                -o "PubkeyAuthentication=no"
                -o "PreferredAuthentications=keyboard-interactive,password"
                -o "NumberOfPasswordPrompts=1"
            )
            ;;
        KEY_THEN_PASS)
            # Pubkey stays ENABLED so the key is offered first; password is the
            # fallback. Only the one given key is offered (IdentitiesOnly).
            args+=(
                -o "BatchMode=no"
                -o "PreferredAuthentications=publickey,keyboard-interactive,password"
                -o "NumberOfPasswordPrompts=1"
                -i "$key"
                -o "IdentitiesOnly=yes"
            )
            ;;
        *)
            err "internal: unknown auth mode '$mode'"; return 1 ;;
    esac
    if [ -s "$SSH_EXTRA_FILE" ]; then
        while IFS= read -r line; do args+=("$line"); done < "$SSH_EXTRA_FILE"
    fi
    printf '%s\n' "${args[@]}"
}

# ---------- status classification (ADR-006 D1a-2) ----------
# Map (ssh rc + stderr) -> "STATUS<TAB>fail_reason".
#   OK           rc == 0
#   AUTH_LOCKOUT any non-zero rc + an explicit account-lockout response
#   AUTH_FAIL    rc 255 + "Permission denied" (or sshpass incorrect-password rc 5)
#   UNREACHABLE  rc 255 + connection refused / no route / DNS failure / unknown
#   TIMEOUT      rc 255 + timed out
#   REMOTE_ERR   any other non-zero rc — auth succeeded, remote bash -s exited !=0
classify_status() {
    local rc="$1" errfile="$2"
    local status="OK" fail=""
    if [ "$rc" -ne 0 ]; then
        if grep -qiE 'status_account_locked_out|account (is )?locked(.?out)?|0xc0000234|data 775|the referenced account is currently locked out' "$errfile" 2>/dev/null; then
            status="AUTH_LOCKOUT"; fail="account locked out"
        elif [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
            # coreutils `timeout` fired (TERM=124, KILL-after-grace=137): auth may
            # have succeeded but the enum exceeded --host-timeout. Partial output
            # in linenum.txt is kept. Distinct from connect-level TIMEOUT so the
            # retry loop does NOT re-run it (a slow host stays slow).
            status="HOST_TIMEOUT"; fail="enum exceeded --host-timeout"
        elif [ "$rc" -eq 255 ]; then
            if grep -qiE 'permission denied|authentication failed|logon_failure|invalid credentials|too many authentication failures' "$errfile" 2>/dev/null; then
                status="AUTH_FAIL"; fail="permission denied"
            elif grep -qiE 'connection refused|no route to host|network is unreachable|name or service not known|could not resolve|connection closed' "$errfile" 2>/dev/null; then
                status="UNREACHABLE"; fail="host unreachable"
            elif grep -qiE 'timed out|timeout' "$errfile" 2>/dev/null; then
                status="TIMEOUT"; fail="connection timed out"
            else
                status="UNREACHABLE"; fail="ssh transport error (rc=255)"
            fi
        elif [ "$rc" -eq 5 ] && [ -n "$SSH_PASS" ]; then
            # sshpass exit 5 = it detected an incorrect-password re-prompt.
            status="AUTH_FAIL"; fail="sshpass: incorrect password"
        else
            status="REMOTE_ERR"; fail="remote command exited rc=$rc"
        fi
    fi
    # Keep fail_reason JSON-safe (we only emit controlled strings, but be strict).
    fail="${fail//\"/}"
    fail="${fail//$'\n'/ }"
    printf '%s\t%s\n' "$status" "$fail"
}

# Serialize metadata with a real JSON encoder. Shell interpolation cannot safely
# represent domain users, quoted paths, or control characters in JSON strings.
# Write atomically so report.py never observes a half-written object.
write_meta_json() {
    local meta_path="$1"
    shift
    python3 - "$meta_path" "$@" <<'PY'
import json, os, pathlib, sys

(
    meta_path, host, user, port, rc, status, fail_reason, auth_mode,
    attempts, started, elapsed_s, size_bytes, err_bytes, ssh_port,
    key, artifact_id, pass_used,
) = sys.argv[1:]
obj = {
    "host": host,
    "user": user,
    "port": int(port),
    "transport": "ssh",
    "rc": int(rc),
    "status": status,
    "fail_reason": fail_reason,
    "auth_mode": auth_mode,
    "attempts": int(attempts),
    "started": started,
    "elapsed_s": int(elapsed_s),
    "size_bytes": int(size_bytes),
    "err_bytes": int(err_bytes),
    "ssh_port": int(ssh_port),
    "key": key,
    "key_used": key,
    "artifact_id": artifact_id,
    "pass_used": pass_used == "true",
}
dest = pathlib.Path(meta_path)
tmp = dest.with_name(f".{dest.name}.{os.getpid()}.tmp")
try:
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, dest)
finally:
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
PY
}

# Parse a target spec/manifest record into "user host port key artifact-id".
parse_spec() {
    local spec="$1"
    local user host port rest key="$SSH_KEY"
    if [[ "$spec" == __ARANUM_PAIR_V1__:* ]]; then
        local _marker key64 user64 host64 artifact_id
        IFS=: read -r _marker key64 user64 host64 port artifact_id <<< "$spec"
        key=$(printf '%s' "$key64" | base64 -d) || return 1
        user=$(printf '%s' "$user64" | base64 -d) || return 1
        host=$(printf '%s' "$host64" | base64 -d) || return 1
        printf '%s\t%s\t%s\t%s\t%s\n' "$user" "$host" "$port" "$key" "$artifact_id"
        return 0
    fi
    # strip comments + whitespace
    spec="${spec%%#*}"
    spec="${spec#"${spec%%[![:space:]]*}"}"
    spec="${spec%"${spec##*[![:space:]]}"}"
    [ -z "$spec" ] && return 1
    if [[ "$spec" == *"@"* ]]; then
        user="${spec%@*}"; rest="${spec#*@}"
    else
        user="${SSH_USER:-$USER}"; rest="$spec"
    fi
    if [[ "$rest" == \[*\]:* ]]; then
        host="${rest#[}"; host="${host%%]:*}"; port="${rest##*]:}"
    elif [[ "$rest" == *:* && "$rest" != *::* ]]; then
        # ipv4:port or hostname:port
        host="${rest%:*}"; port="${rest##*:}"
    else
        host="$rest"; port="$SSH_PORT"
    fi
    printf '%s\t%s\t%s\t%s\t\n' "$user" "$host" "$port" "$key"
}

safe_component() {
    local value="${1//[^A-Za-z0-9._-]/_}"
    value="${value#.}"; value="${value%.}"
    printf '%s' "${value:-$2}"
}

endpoint_key() {
    local user="$1" host="$2" port="$3" digest
    digest=$(printf '%s\0%s\0%s\0linux' "$user" "$host" "$port" | sha256sum | awk '{print substr($1,1,12)}')
    printf '%s--%s--p%s--%s' "$(safe_component "$user" user)" \
        "$(safe_component "$host" host)" "$port" "$digest"
}

# Materialize one canonical endpoint manifest before parallel workers start.
# This also deduplicates repeated input rows so two processes never write the
# same endpoint directory concurrently.
ENDPOINTS_TSV="$OUTDIR/endpoints.tsv"
DISPATCH_TARGETS="$OUTDIR/.targets.normalized"
manifest_tmp="$ENDPOINTS_TSV.tmp.$$"
targets_tmp="$DISPATCH_TARGETS.tmp.$$"
printf '#endpoint_id\tuser\thost\tport\tplatform\n' > "$manifest_tmp"
: > "$targets_tmp"
declare -A seen_endpoint_ids=()
while IFS= read -r raw_spec || [ -n "$raw_spec" ]; do
    parsed=$(parse_spec "$raw_spec") || continue
    IFS=$'\t' read -r parsed_user parsed_host parsed_port _parsed_key parsed_artifact_id <<< "$parsed"
    eid="${parsed_artifact_id:-$(endpoint_key "$parsed_user" "$parsed_host" "$parsed_port")}"
    [ -n "${seen_endpoint_ids[$eid]:-}" ] && continue
    seen_endpoint_ids[$eid]=1
    printf '%s\t%s\t%s\t%s\tlinux\n' "$eid" "$parsed_user" "$parsed_host" "$parsed_port" >> "$manifest_tmp"
    if [ -n "$parsed_artifact_id" ]; then
        # Preserve the validated encoded pair record so its per-row key and
        # collision-resistant artifact identity survive the xargs boundary.
        printf '%s\n' "$raw_spec" >> "$targets_tmp"
    elif [[ "$parsed_host" == *:* ]]; then
        printf '%s@[%s]:%s\n' "$parsed_user" "$parsed_host" "$parsed_port" >> "$targets_tmp"
    else
        printf '%s@%s:%s\n' "$parsed_user" "$parsed_host" "$parsed_port" >> "$targets_tmp"
    fi
done < "$INPUT_FILE"
mv -f "$manifest_tmp" "$ENDPOINTS_TSV"
mv -f "$targets_tmp" "$DISPATCH_TARGETS"

if [ "$RESUME" = 1 ]; then
    while IFS=$'\t' read -r eid parsed_user parsed_host parsed_port _platform; do
        [ "$eid" = "#endpoint_id" ] && continue
        [[ "$eid" == pair-* ]] && continue
        legacy_safe="${parsed_host//[^A-Za-z0-9._:-]/_}"
        legacy_dir="$OUTDIR/${legacy_safe:-host}"
        endpoint_dir="$OUTDIR/$eid"
        [ -e "$endpoint_dir" ] && continue
        [ -e "$legacy_dir" ] || continue
        host_count=$(awk -F '\t' -v h="$parsed_host" 'NR>1 && $3==h {n++} END {print n+0}' "$ENDPOINTS_TSV")
        if [ "$host_count" -ne 1 ]; then
            err "ambiguous legacy resume state for $parsed_host: multiple user/port endpoints share one host-keyed directory"
            err "rerun without --resume or move the legacy evidence manually"
            exit 2
        fi
        mv "$legacy_dir" "$endpoint_dir" || { err "failed to migrate legacy state for $parsed_host"; exit 2; }
        miss "migrated unambiguous legacy state $(basename "$legacy_dir") -> $eid"
    done < "$ENDPOINTS_TSV"
fi

# Split tagged producer records out of the separately captured SSH stderr
# channel. The tag separates and contains records; it is not a trust signal,
# because a hostile target can read and reproduce its remote payload.
extract_harvest_stream() {
    local source="$1" destination="$2" source_host="$3"
    python3 "$HARVEST" split "$source" "$destination" "$HARVEST_TAG" "$source_host"
}

# ---------- per-host execution ----------
run_one_host() {
    local spec="$1"
    local parsed user host port key artifact_id
    parsed=$(parse_spec "$spec") || return 0   # blank / comment line
    IFS=$'\t' read -r user host port key artifact_id <<< "$parsed"

    # Sanitise host into a single safe path component for the OUTPUT dir only —
    # a hostile/malformed targets line (e.g. ../../x) must never make mkdir
    # escape $OUTDIR (OPSEC §9). The ssh connection below still uses $host.
    local endpoint_id="${artifact_id:-$(endpoint_key "$user" "$host" "$port")}"
    local hdir="$OUTDIR/$endpoint_id"
    mkdir -p "$hdir"
    chmod 700 "$hdir" || { err "cannot secure host output directory: $hdir"; return 1; }

    if [ "$RESUME" = 1 ] && [ -e "$hdir/.done" ]; then
        run_log "resume-skip: $user@$host:$port identity=$endpoint_id (prior rc=0)"
        return 0
    fi

    # OpenSSH's ssh destination takes a bare IPv6 host. URI/SCP brackets are
    # literal hostname characters here and break resolution.
    local dest_host="$host"

    local mode; mode=$(auth_mode "$key")

    if [ "$DRY_RUN" = 1 ]; then
        printf '[DRY] %s@%s:%s  (mode=%s)  ->  %s/linenum.txt\n' "$user" "$dest_host" "$port" "$mode" "$hdir"
        run_log "dry-run: $user@$dest_host:$port mode=$mode"
        return 0
    fi

    [ "$RESUME" = 1 ] || rm -f "$hdir/.done" 2>/dev/null || true

    local ssh_args=()
    while IFS= read -r a; do ssh_args+=("$a"); done < <(ssh_base_args "$mode" "$key")
    ssh_args+=(-p "$port" "$user@$dest_host")

    # Per-host wall-clock cap, rebuilt here from the exported scalar (arrays
    # can't be exported to this xargs subshell). Empty when HOST_TIMEOUT=0.
    local -a to_cmd=()
    if [ "${HOST_TIMEOUT:-0}" -gt 0 ]; then
        to_cmd=(timeout --signal=TERM --kill-after=10 "$HOST_TIMEOUT")
    fi

    local t0 t1 elapsed rc attempt status fail
    t0=$(date +%s)
    attempt=1
    status="UNREACHABLE"; fail=""
    while : ; do
        run_log "begin: $user@$host:$port (mode=$mode attempt=$attempt/$RETRIES)"
        if [ -n "$SSH_PASS" ]; then
            SSHPASS="$SSH_PASS" "${to_cmd[@]}" sshpass -e ssh "${ssh_args[@]}" 'bash -s -- -v' \
                < "$PAYLOAD" > "$hdir/linenum.txt" 2> "$hdir/linenum.err"
        else
            "${to_cmd[@]}" ssh "${ssh_args[@]}" 'bash -s -- -v' \
                < "$PAYLOAD" > "$hdir/linenum.txt" 2> "$hdir/linenum.err"
        fi
        rc=$?
        IFS=$'\t' read -r status fail < <(classify_status "$rc" "$hdir/linenum.err")

        # Retry ONLY transient transport failures — never AUTH_FAIL (lockout risk),
        # never REMOTE_ERR (auth already succeeded; re-running won't help).
        if { [ "$status" = "TIMEOUT" ] || [ "$status" = "UNREACHABLE" ]; } && [ "$attempt" -lt "$RETRIES" ]; then
            run_log "retry: $user@$host:$port status=$status attempt=$attempt (backoff $((RETRY_BACKOFF * attempt))s)"
            sleep "$((RETRY_BACKOFF * attempt))"
            attempt=$((attempt + 1))
            continue
        fi
        break
    done

    if [ "$WITH_BATTERY" = 1 ]; then
        extract_harvest_stream "$hdir/linenum.err" "$hdir/_harvest.jsonl" "$host" || {
            err "failed to capture harvest stream for $user@$host:$port"
            run_log "harvest-drop: extraction failed for $user@$host:$port"
            # Fail closed: never preserve raw producer-channel bytes after a
            # splitter failure. The operator-side log above records the event.
            rm -f -- "$hdir/linenum.err" || {
                run_log "harvest-drop-error: cannot clear $hdir/linenum.err"
                return 1
            }
            if [ -e "$hdir/_harvest.jsonl" ] || [ -L "$hdir/_harvest.jsonl" ]; then
                rm -f -- "$hdir/_harvest.jsonl" || {
                    run_log "harvest-drop-error: cannot clear $hdir/_harvest.jsonl"
                    return 1
                }
            fi
        }
    fi

    t1=$(date +%s); elapsed=$((t1 - t0))
    run_log "end: $user@$host:$port rc=$rc status=$status elapsed=${elapsed}s attempts=$attempt"

    local started size_bytes err_bytes pass_used
    started=$(date -u -Iseconds -d @"$t0")
    size_bytes=$(stat -c %s "$hdir/linenum.txt" 2>/dev/null || echo 0)
    err_bytes=$(stat -c %s "$hdir/linenum.err" 2>/dev/null || echo 0)
    [ -n "$SSH_PASS" ] && pass_used=true || pass_used=false
    if ! write_meta_json "$hdir/_meta.json" \
        "$host" "$user" "$port" "$rc" "$status" "$fail" "$mode" \
        "$attempt" "$started" "$elapsed" "$size_bytes" "$err_bytes" \
        "$port" "${key:-}" "$endpoint_id" "$pass_used"; then
        err "failed to serialize metadata for $user@$host:$port"
        run_log "metadata-error: $user@$host:$port identity=$endpoint_id"
        return 1
    fi

    if [ "$rc" -eq 0 ]; then
        local done_tmp="$hdir/.done.$$"
        : > "$done_tmp" && mv -f "$done_tmp" "$hdir/.done"
    fi

    # Optional inter-host delay under --throttle
    [ "${ENUM_THROTTLE:-0}" = 1 ] && sleep "$ENUM_THROTTLE_DELAY"
    return 0  # never fail the parallel batch on a single-host miss
}

# Subshell exports — xargs spawns one bash per host, so functions + state must
# travel through env. The EXTRA_SSH_OPTS array is persisted to $SSH_EXTRA_FILE
# above and read on demand inside ssh_base_args.
export -f run_one_host parse_spec safe_component endpoint_key ssh_base_args auth_mode classify_status write_meta_json run_log extract_harvest_stream
export -f have log hit miss err
export RUN_LOG OUTDIR LINENUM PAYLOAD HARVEST HARVEST_TAG RESUME DRY_RUN SSH_USER SSH_KEY SSH_PASS SSH_PORT
export CONNECT_TIMEOUT KNOWN_HOSTS SSH_EXTRA_FILE ENUM_THROTTLE ENUM_THROTTLE_DELAY
export RETRIES RETRY_BACKOFF HOST_TIMEOUT
export WITH_BATTERY

# ---------- preflight (ADR-006 D1a-3) ----------
# Auth-probe the first non-comment host before burning the whole list. On
# AUTH_FAIL we print a loud warning but CONTINUE (operator may hold per-host creds).
preflight_probe() {
    local first_spec pf_parsed pf_user pf_host pf_port pf_key _pf_artifact_id pf_dest pf_mode pf_rc pf_err
    local pf_status pf_reason
    first_spec=$(grep -vE '^\s*(#|$)' "$INPUT_FILE" | head -1)
    [ -z "$first_spec" ] && return 0
    pf_parsed=$(parse_spec "$first_spec") || return 0
    [ -z "$pf_parsed" ] && return 0
    IFS=$'\t' read -r pf_user pf_host pf_port pf_key _pf_artifact_id <<< "$pf_parsed"
    pf_dest="$pf_host"
    pf_mode=$(auth_mode "$pf_key")

    local pf_args=()
    while IFS= read -r a; do pf_args+=("$a"); done < <(ssh_base_args "$pf_mode" "$pf_key")
    pf_args+=(-p "$pf_port" "$pf_user@$pf_dest")

    pf_err=$(mktemp "$OUTDIR/.preflight.XXXXXX")
    echo "[*] preflight: auth-probing $pf_user@$pf_host:$pf_port (mode=$pf_mode)"
    if [ -n "$SSH_PASS" ]; then
        SSHPASS="$SSH_PASS" sshpass -e ssh "${pf_args[@]}" 'true' </dev/null >/dev/null 2> "$pf_err"
    else
        ssh "${pf_args[@]}" 'true' </dev/null >/dev/null 2> "$pf_err"
    fi
    pf_rc=$?
    IFS=$'\t' read -r pf_status pf_reason < <(classify_status "$pf_rc" "$pf_err")
    rm -f "$pf_err"
    run_log "preflight: $pf_user@$pf_host:$pf_port rc=$pf_rc status=$pf_status reason=$pf_reason"
    if [ "$pf_status" = "AUTH_FAIL" ]; then
        err "auth failed against first host — check creds/transport before burning the list (continuing anyway)"
    else
        echo "[*] preflight status: $pf_status"
    fi
    return 0
}

# ---------- dispatch loop ----------
total_hosts=$(grep -cvE '^\s*(#|$)' "$DISPATCH_TARGETS" || true)
echo "[*] $total_hosts host(s) to enumerate -> $OUTDIR (parallel=$PARALLEL)"
run_log "dispatch: $total_hosts hosts, parallel=$PARALLEL"

if [ "$total_hosts" -eq 0 ]; then
    err "targets file has no host entries (after stripping comments/blanks)"
    exit 1
fi

if [ "$PREFLIGHT" = 1 ] && [ "$DRY_RUN" = 0 ]; then
    preflight_probe
fi

# Stream non-comment / non-blank target lines into xargs -P. `-I{}` implies
# one-arg-per-invocation so no -n1 needed.
dispatch_rc=0
grep -vE '^\s*(#|$)' "$DISPATCH_TARGETS" | xargs -d '\n' -I{} -P"$PARALLEL" \
    bash -c 'run_one_host "$@"' _ {} || dispatch_rc=$?

# Direct --with-battery invocation owns containment too; callers do not need to
# be sweep/local-enum for evidence storage and redaction to happen before exit.
if [ "$WITH_BATTERY" = 1 ] && [ "$DRY_RUN" = 0 ]; then
    if ! python3 "$HARVEST" promote "$OUTDIR"; then
        err "credential evidence storage/redaction failed"
        exit 1
    fi
fi

# ---------- post-run summary ----------
ok=0; fail=0; skip=0
auth_fail=0; unreach=0; timeout=0; remote_err=0; host_timeout=0
declare -a failed_hosts=()
{
    printf '#host\tstatus\trc\telapsed_s\tsize_kb\tfail_reason\tuser\tport\tartifact_id\tkey\n'
    for hdir in "$OUTDIR"/*/; do
        [ -d "$hdir" ] || continue
        [ -f "$hdir/_meta.json" ] || { skip=$((skip+1)); continue; }
        meta_fields=()
        mapfile -t meta_fields < <(python3 - "$hdir/_meta.json" <<'PY'
import json, pathlib, sys
obj = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
for field in ("host", "user", "port", "artifact_id", "key", "rc",
              "status", "fail_reason", "elapsed_s", "size_bytes"):
    value = obj.get(field, obj.get("key_used", "") if field == "key" else "")
    print(value)
PY
        )
        if [ "${#meta_fields[@]}" -ne 10 ]; then
            host="<metadata-error>"; user="?"; port="?"
            artifact_id=$(basename "$hdir"); key_used=""; rc="?"
            st="METADATA_ERROR"; fr="invalid _meta.json"; el=0; sz=0
            run_log "metadata-error: unable to summarize $hdir/_meta.json"
        else
            host=${meta_fields[0]}; user=${meta_fields[1]}; port=${meta_fields[2]}
            artifact_id=${meta_fields[3]}; key_used=${meta_fields[4]}; rc=${meta_fields[5]}
            st=${meta_fields[6]}; fr=${meta_fields[7]}; el=${meta_fields[8]}; sz=${meta_fields[9]}
        fi
        sz_kb=$(( (sz + 1023) / 1024 ))
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$host" "$st" "$rc" "$el" "$sz_kb" "$fr" "$user" "$port" "$artifact_id" "$key_used"
        endpoint_label="$user@$host:${port}[$artifact_id]"
        case "$st" in
            OK)          ok=$((ok+1)) ;;
            AUTH_FAIL)   auth_fail=$((auth_fail+1)); fail=$((fail+1)); failed_hosts+=("$endpoint_label($st)") ;;
            UNREACHABLE) unreach=$((unreach+1));     fail=$((fail+1)); failed_hosts+=("$endpoint_label($st)") ;;
            TIMEOUT)     timeout=$((timeout+1));     fail=$((fail+1)); failed_hosts+=("$endpoint_label($st)") ;;
            REMOTE_ERR)  remote_err=$((remote_err+1)); fail=$((fail+1)); failed_hosts+=("$endpoint_label($st)") ;;
            HOST_TIMEOUT) host_timeout=$((host_timeout+1)); fail=$((fail+1)); failed_hosts+=("$endpoint_label($st)") ;;
            *)           fail=$((fail+1)); failed_hosts+=("$endpoint_label(rc=$rc)") ;;
        esac
    done
} > "$OUTDIR/_summary.tsv"

echo
echo "=== bulk-enum complete ==="
echo "OK=$ok  FAIL=$fail  SKIP=$skip"
echo "status: OK=$ok  AUTH_FAIL=$auth_fail  UNREACHABLE=$unreach  TIMEOUT=$timeout  HOST_TIMEOUT=$host_timeout  REMOTE_ERR=$remote_err"
if [ "$fail" -gt 0 ]; then
    echo "Failed hosts:"
    printf '  - %s\n' "${failed_hosts[@]}"
fi
echo "Summary: $OUTDIR/_summary.tsv"
echo "Per-target: $OUTDIR/<host-or-authorized-pair-id>/linenum.txt"
echo "Next: aranumtoolkit/network/report.py $OUTDIR    # findings.json + report.md + report.html"
run_log "complete: OK=$ok FAIL=$fail SKIP=$skip (AUTH_FAIL=$auth_fail UNREACHABLE=$unreach TIMEOUT=$timeout HOST_TIMEOUT=$host_timeout REMOTE_ERR=$remote_err)"

if [ "$dispatch_rc" -ne 0 ]; then
    err "one or more targets failed before complete metadata was written (xargs rc=$dispatch_rc)"
    exit 1
fi

# Exit 0 even on per-host failures — the per-host rcs/statuses are in _meta.json.
# The orchestrator only fails on systemic problems (no targets, bad args).
exit 0
