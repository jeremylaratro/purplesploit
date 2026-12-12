#!/usr/bin/env bash
# _lib_status.sh — runtime status + interactive-console helper library.
#
# Sourced by auto-enum.sh. Provides:
#   status_init          — initialize .aranum-status.json + timings
#   status_write_event   — atomically update the status file
#   status_start_tty_reader — spawn a background /dev/tty reader
#                            that handles Enter (show status) and
#                            's' (set skip-current sentinel) and 'q'
#                            (exit the loop).
#   status_skip_requested — returns 0 if the skip sentinel exists,
#                           deleting it. Called by the dispatch loop
#                           BEFORE each new task.
#   status_stop_tty_reader — tears down the reader on run exit.
#
# All functions are no-ops when STATUS_INTERACTIVE != 1, so sourcing is
# cheap and the default run path is unchanged. The status JSON is still
# written when STATUS_WRITE_ALWAYS=1 (callers may force this for
# programmatic consumers even without a TTY reader).

# Guard against double-sourcing.
if [ "${_ARANUM_LIB_STATUS_SOURCED:-0}" = "1" ]; then return 0; fi
_ARANUM_LIB_STATUS_SOURCED=1

# These globals are set by status_init.
_STATUS_FILE=""
_STATUS_SKIP_SENTINEL=""
_STATUS_READER_PID=""

status_init() {
    # $1 = output root dir
    local outdir="${1:-}"
    [ -z "$outdir" ] && return 0
    _STATUS_FILE="$outdir/.aranum-status.json"
    _STATUS_SKIP_SENTINEL="$outdir/.aranum-skip-current"
    # Empty-file seed so first readers don't see a half-written file.
    : > "$_STATUS_FILE" 2>/dev/null || true
}

# status_write_event <event> [key=value ...]
# Atomic-rename write of a minimal JSON object capturing the current
# state. Event tags: run-begin, service-begin, task-begin, task-end,
# service-end, run-end.
status_write_event() {
    [ -n "$_STATUS_FILE" ] || return 0
    [ "${STATUS_INTERACTIVE:-0}" = "1" ] || [ "${STATUS_WRITE_ALWAYS:-0}" = "1" ] || return 0

    local event="$1"; shift
    local now; now="$(date -Iseconds 2>/dev/null)"
    # Build a {k:v, k:v, …} body. Values are python-json-escaped.
    python3 - "$_STATUS_FILE" "$event" "$now" "$@" <<'PY' 2>/dev/null || true
import json, os, sys, tempfile
status_file, event, now, *kvs = sys.argv[1:]
payload = {"event": event, "ts": now}
for kv in kvs:
    if "=" in kv:
        k, _, v = kv.partition("=")
        payload[k] = v
d = os.path.dirname(status_file) or "."
fd, tmp = tempfile.mkstemp(prefix=".status.", dir=d, text=True)
with os.fdopen(fd, "w") as f:
    f.write(json.dumps(payload, separators=(",", ":")))
os.replace(tmp, status_file)
PY
}

# Read the current status file and print a human-friendly line.
_status_pretty_current() {
    [ -n "$_STATUS_FILE" ] && [ -s "$_STATUS_FILE" ] || {
        printf '[status] no current task; dispatch loop idle\n' >&2
        return 0
    }
    python3 - "$_STATUS_FILE" <<'PY' 2>/dev/null >&2 || true
import json, sys
try:
    with open(sys.argv[1]) as f:
        p = json.load(f)
except Exception:
    print("[status] (status file empty or unreadable)")
    sys.exit(0)
evt = p.get("event", "?")
svc = p.get("service", "?"); task = p.get("task_id", "?")
target = p.get("target", "?"); phase = p.get("phase", "?")
started = p.get("started", "?")
ts = p.get("ts", "?")
print(f"[status] event={evt} svc={svc} task={task} target={target} phase={phase}")
print(f"[status] task-started={started} status-ts={ts}")
PY
}

# Spawn the TTY reader. No-op without a controlling TTY.
status_start_tty_reader() {
    [ "${STATUS_INTERACTIVE:-0}" = "1" ] || return 0
    [ -t 0 ] || {
        printf '[interactive] stdin is not a TTY; interactive mode disabled\n' >&2
        STATUS_INTERACTIVE=0
        return 0
    }
    # Already running?
    [ -n "$_STATUS_READER_PID" ] && kill -0 "$_STATUS_READER_PID" 2>/dev/null && return 0

    printf '[interactive] ready — press Enter for status, "s" to skip current task, "q" to exit reader\n' >&2

    # Background subshell reads one key at a time from /dev/tty.
    (
        trap 'exit 0' TERM INT
        while :; do
            # -N 1 reads exactly one char; -t 0.5 polls without blocking.
            IFS= read -r -N 1 -t 0.5 ch < /dev/tty 2>/dev/null || ch=""
            case "$ch" in
                ""|$'\n'|$'\r')
                    # Empty read = timeout → loop again. Printable
                    # Enter counts as newline (readline returns "").
                    # Only emit on explicit newline input.
                    if [ "$ch" = $'\n' ] || [ "$ch" = $'\r' ]; then
                        _status_pretty_current
                    fi
                    ;;
                s|S)
                    touch "$_STATUS_SKIP_SENTINEL" 2>/dev/null \
                        && printf '[interactive] skip-sentinel armed — current task will be skipped on next transition\n' >&2
                    ;;
                q|Q)
                    printf '[interactive] reader exiting (dispatch continues)\n' >&2
                    exit 0
                    ;;
                h|H|'?')
                    printf '[interactive] keys: <Enter>=status, s=skip, q=stop reader, h=help\n' >&2
                    ;;
                *)
                    : # ignore
                    ;;
            esac
        done
    ) &
    _STATUS_READER_PID=$!
}

# Check and consume the skip sentinel. Returns 0 if skip was requested.
status_skip_requested() {
    [ -n "$_STATUS_SKIP_SENTINEL" ] || return 1
    [ -e "$_STATUS_SKIP_SENTINEL" ] || return 1
    rm -f "$_STATUS_SKIP_SENTINEL" 2>/dev/null
    return 0
}

status_stop_tty_reader() {
    [ -n "$_STATUS_READER_PID" ] || return 0
    kill -TERM "$_STATUS_READER_PID" 2>/dev/null || true
    wait "$_STATUS_READER_PID" 2>/dev/null || true
    _STATUS_READER_PID=""
}
