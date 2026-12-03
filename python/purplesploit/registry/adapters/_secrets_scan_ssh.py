"""SECRETS-SCAN ssh transport -- bounded remote file read over ``nxc ssh``.

Mirrors the pattern in :mod:`purplesploit.registry.adapters.aranum` (a whole
command base64-shipped so no operator path/quoting reaches the remote shell
as a literal string, every record NONCE-FRAMED so nxc's own banner/auth lines
-- which may carry the password -- are never parsed as a hit, and remote
bounds enforced via ``timeout``/``dd``/byte caps rather than trusted to the
local side) generalized from aranum's fixed named-script set to a bounded
recursive file scan.

Hardening carried over / added (round-1 review of PR #341):

* ROOT is validated by :func:`root_error` BEFORE anything is built or sent:
  it must be an absolute path (so ``find`` can never read it as an option /
  predicate such as ``-delete`` / ``-exec``), with no shell/find
  metacharacters, control characters or ``..``. Base64-shipping a value does
  NOT stop utility-argument injection -- the validator does. The wrapper
  re-checks (``case "$ROOT" in /*``) as defense in depth.
* ``find -P`` never follows a symlink, and the READ re-verifies at read time:
  the file is ``lstat``-ed (must be a regular file), opened with
  ``dd iflag=nofollow`` (the kernel refuses a symlink swapped in after the
  ``find``), and ``lstat``-ed AGAIN (same type + device:inode), so a
  regular-file -> symlink swap between listing and read ships NOTHING.
* Failure is never reported as success. The wrapper checks that the root is a
  readable directory, captures ``find``'s exit status (an in-band ``RC:`` record,
  since a process substitution's status is otherwise lost), and records every
  skipped file (stat/read error, swap, oversize) as ``partial``. The terminator
  carries ``root_ok`` / ``rules_ok`` / ``find_rc`` so the provider can tell
  "scanned and clean" from "could not scan".
* The remote prefilter IS the rule pack: the wrapper receives the
  ``loot_rules`` filename patterns (translated to POSIX ERE) and decides
  fetch / presence-only / skip with them, so a kube config, terraform state,
  htpasswd, ... is shipped exactly when ``loot_rules.should_fetch`` would have
  fetched it locally. There is no second hand-maintained name list to drift.
  Patterns are matched against the ROOT-RELATIVE lower-cased path, the same
  basis the local transport scores.
* :func:`parse_records` enforces the SAME byte/row caps locally that the
  wrapper enforces remotely (mirroring ``onhost_search._parse_output``) and
  counts anything it had to drop, so a lying/oversized remote can neither blow
  up memory nor look complete.

Every bound is enforced on the REMOTE side as well:
  * the whole-scan deadline is checked every loop iteration (``$SECONDS``, a
    builtin -- no fork per entry), so the wrapper's own terminator is always
    emitted (the wrapper is never wrapped in an external ``timeout`` that could
    kill it before the terminator prints);
  * the directory walk itself (``find``) is backstopped by ``timeout -k 2``;
  * each potentially-blocking per-file op (``stat``, ``dd``) carries its own
    short ``timeout`` so a single hung file can never block the whole run;
  * ``-xdev`` never leaves the starting filesystem.

The AUTHORITATIVE filename/content scoring still happens locally, through the
exact same :mod:`purplesploit.validation.executors.loot_rules` pack every
transport uses (``_secrets_scan_common.ScanSession.record``).

ACCEPTED LOCAL EXPOSURE (documented, same acceptance as aranum.py): nxc takes
the ssh password via ``-p`` / the NT hash via ``-H`` on its OWN argv with no
env/file single-secret input, so while nxc runs the secret is visible in the
OPERATOR's local child-process argv. Local-host exposure only -- the secret
never enters the PUBLIC envelope or any remote/transported artifact. (The nonce
-framed records, which DO carry reversible file contents, must not reach
nxc's persistent log: the caller runs nxc under a private ``NXC_PATH``.)
"""
from __future__ import annotations

import base64
import re
from typing import Optional

from ...validation.executors import loot_rules

# Remote per-op backstops (seconds). Short: these bound a SINGLE file's stat/
# read, not the whole run (the whole-run deadline is enforced in-loop below).
_STAT_TIMEOUT = 5
_READ_TIMEOUT = 15

# The per-file READ, run as ``timeout N bash -c "$RD" _ <path> <expected> <cap>``:
# the file is opened ONCE (``exec 3<``), then -- BEFORE a byte is read -- the open
# descriptor is checked through procfs: its kernel-resolved path must be exactly
# the in-tree path we expect (``realpath(root)/<relative path>``) and it must be a
# regular file. That binds the data to the file at that very location: a symlink
# anywhere along the path (an ANCESTOR directory swapped for a link, or the file
# itself) resolves the open somewhere else and is refused, and swapping the link
# back afterwards cannot launder it, because the check is on the opened file, not
# on a path string that can change again. (A FIFO swapped in blocks the open and
# is killed by ``timeout``.) Exit codes: 3 open failed, 4 no /proc, 5 wrong place,
# 6 not a regular file.
_READ_SNIPPET = (
    'exec 3<"$1" || exit 3; '
    'real=$(readlink "/proc/$$/fd/3") || exit 4; '
    '[ "$real" = "$2" ] || exit 5; '
    '[ -f "/proc/$$/fd/3" ] || exit 6; '
    'exec dd bs=65536 count="$3" iflag=count_bytes <&3 2>/dev/null'
)

# Characters that may never appear in a root: control characters (incl. newline/
# tab/NUL) and every shell / find metacharacter. (Space is allowed -- the value
# only ever reaches the remote as ONE double-quoted word.)
_ROOT_FORBIDDEN = re.compile(r"[\x00-\x1f\x7f`$;&|<>(){}*?\[\]!'\"\\]")
_ROOT_MAX = 4096


def root_error(root) -> Optional[str]:
    """Return a coded reason when ``root`` is unacceptable, else ``None``.

    The root must be an ABSOLUTE path. That one rule makes find-option /
    predicate injection structurally impossible (``-delete``, ``-quit``,
    ``-exec ...`` and any other ``-``-prefixed value all fail it), and the
    forbidden-character / ``..`` checks close the shell-metacharacter and
    traversal edges. The codes are fixed constants -- the value is never echoed.
    """
    if not isinstance(root, str) or not root:
        return "root_invalid"
    if root.lstrip().startswith("-"):
        return "root_option_like"
    if not root.startswith("/"):
        return "root_not_absolute"
    if len(root) > _ROOT_MAX:
        return "root_too_long"
    if _ROOT_FORBIDDEN.search(root):
        return "root_forbidden_chars"
    if ".." in root.split("/"):
        return "root_traversal"
    return None


def _to_ere(pattern: str) -> str:
    """Translate a loot_rules (Python ``re``) filename pattern to POSIX ERE for
    bash's ``[[ =~ ]]``. The rule pack only uses constructs with an ERE
    equivalent except non-capturing groups, which become plain groups; anything
    else fails LOUDLY here (and in the test-suite) rather than silently never
    matching on the remote."""
    ere = pattern.replace("(?:", "(")
    if "\n" in ere or re.search(r"\(\?|\\[dDwWsSbB0-9]", ere):
        raise ValueError(f"loot_rules pattern has no ERE equivalent: {pattern!r}")
    return ere


def rule_patterns() -> tuple[list[str], list[str], str]:
    """(fetch ERE patterns, presence-only ERE patterns, binary-ext ERE)."""
    return ([_to_ere(p) for p in loot_rules.fetch_filename_patterns()],
            [_to_ere(p) for p in loot_rules.presence_filename_patterns()],
            _to_ere(loot_rules.binary_ext_pattern()))


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def build_wrapper(root: str, nonce: str, *, max_depth: int, max_entries: int,
                  max_files: int, max_file_bytes: int, max_total_bytes: int,
                  deadline_s: int) -> str:
    """Build the bash wrapper: a bounded ``find -P`` + per-file bounded,
    symlink-safe base64 read, one NONCE-FRAMED record per shipped file plus a
    terminator record (counts, partial flag, root/rules health, find status).

    Raises ``ValueError`` for an unacceptable root (see :func:`root_error`) so
    a bad root can never reach a command line, whoever the caller is."""
    err = root_error(root)
    if err is not None:
        raise ValueError(err)
    if not re.fullmatch(r"[0-9a-f]{8,64}", str(nonce)):
        raise ValueError("nonce must be a hex token")
    fetch, presence, binary = rule_patterns()
    lines = [
        "set -u -o pipefail",
        f"N={nonce}",
        f"OD={int(deadline_s)}",
        f"MD={int(max_depth)}",
        f"ME={int(max_entries)}",
        f"MF={int(max_files)}",
        f"MB={int(max_file_bytes)}",
        f"MT={int(max_total_bytes)}",
        f"ROOT=$(printf '%s' '{_b64(root)}' | base64 -d)",
        f"mapfile -t FRX < <(printf '%s' '{_b64(chr(10).join(fetch))}' | base64 -d)",
        f"mapfile -t PRX < <(printf '%s' '{_b64(chr(10).join(presence))}' | base64 -d)",
        f"BIN=$(printf '%s' '{_b64(binary)}' | base64 -d)",
        f"RD='{_READ_SNIPPET}'",
        "SECONDS=0",
        "entries=0; files=0; total=0; uns=0; partial=false; findrc=-1; rootok=0; rulesok=1",
        # a pattern bash cannot compile would silently never match: refuse to scan
        'for rx in "${FRX[@]}" "${PRX[@]}" "$BIN"; do [[ "" =~ $rx ]]; [ "$?" -le 1 ] || rulesok=0; done',
        'case "$ROOT" in /*) ;; *) ROOT="" ;; esac',
        'while [ "${#ROOT}" -gt 1 ] && [ "${ROOT%/}" != "$ROOT" ]; do ROOT="${ROOT%/}"; done',
        'RPFX="${ROOT%/}/"; ROOTREAL=""',
        'if [ -n "$ROOT" ] && [ -d "$ROOT" ] && [ ! -L "$ROOT" ] && [ -r "$ROOT" ] && [ -x "$ROOT" ]; then rootok=1; fi',
        'if [ "$rootok" -eq 1 ]; then ROOTREAL=$(readlink -f -- "$ROOT" 2>/dev/null) || ROOTREAL=""; [ -n "$ROOTREAL" ] || rootok=0; fi',
        # every DIRECTORY between the root and the file must be a real directory:
        # an ancestor swapped for a symlink would otherwise be followed by stat/open
        # (``nofollow`` only guards the FINAL component). Builtins only: no fork.
        'chain_ok() { local rel="$1" cur="${ROOT%/}" seg; '
        'while [[ $rel == */* ]]; do seg="${rel%%/*}"; rel="${rel#*/}"; cur="$cur/$seg"; '
        '[ -L "$cur" ] && return 1; [ -d "$cur" ] || return 1; done; return 0; }',
        'if [ "$rootok" -eq 1 ] && [ "$rulesok" -eq 1 ]; then',
        "  while IFS= read -r -d '' rec; do",
        '    case "$rec" in RC:*) findrc="${rec#RC:}"; continue ;; esac',
        '    d="${rec%% *}"; rest="${rec#* }"; ty="${rest%% *}"; p="${rest#* }"',
        '    case "$p" in "$RPFX"*) ;; *) continue ;; esac',
        '    if [ "$SECONDS" -ge "$OD" ]; then partial=true; break; fi',
        "    entries=$((entries+1))",
        '    if [ "$entries" -gt "$ME" ]; then partial=true; break; fi',
        '    if [ "$d" -gt "$MD" ]; then partial=true; continue; fi',
        '    [ "$ty" = f ] || continue',
        '    rel="${p#"$RPFX"}"; lp="${rel,,}"',
        "    want=0; pres=0",
        '    for rx in "${FRX[@]}"; do if [[ $lp =~ $rx ]]; then want=1; break; fi; done',
        # an obvious-binary name is never READ (should_fetch), but the local
        # transport still reports it by NAME, so announce it presence-only here too
        '    if [ "$want" -eq 1 ] && [[ $lp =~ $BIN ]]; then want=0; pres=1; fi',
        '    if [ "$want" -eq 0 ]; then',
        '      if [ "$pres" -eq 0 ]; then',
        '        for rx in "${PRX[@]}"; do if [[ $lp =~ $rx ]]; then pres=1; break; fi; done',
        "      fi",
        '      [ "$pres" -eq 1 ] || continue',
        "    fi",
        '    pb=$(printf "%s" "$p" | base64 | tr -d "\\n")',
        # a candidate skipped from here on is counted in ``uns`` (not scanned)
        '    chain_ok "$rel" || { partial=true; uns=$((uns+1)); continue; }',
        f"    st=$(timeout {_STAT_TIMEOUT} stat -c '%F|%s|%d:%i' \"$p\" 2>/dev/null) || {{ partial=true; uns=$((uns+1)); continue; }}",
        '    ft="${st%%|*}"; r2="${st#*|}"; size="${r2%%|*}"; ident="${r2#*|}"',
        '    case "$ft" in "regular file"|"regular empty file") ;; *) partial=true; uns=$((uns+1)); continue ;; esac',
        '    if [ "$pres" -eq 1 ] || [ "$size" -eq 0 ]; then printf "%s|F|%s|\\n" "$N" "$pb"; continue; fi',
        '    if [ "$size" -gt "$MB" ]; then partial=true; uns=$((uns+1)); printf "%s|F|%s|\\n" "$N" "$pb"; continue; fi',
        '    if [ "$files" -ge "$MF" ]; then partial=true; break; fi',
        # never read past what is left of the TOTAL allowance, nor past the per-file cap
        '    cap=$((MT-total)); [ "$cap" -gt "$MB" ] && cap="$MB"',
        '    if [ "$cap" -lt "$size" ]; then partial=true; break; fi',
        # fd-bound read (see _READ_SNIPPET): ships nothing unless the OPENED file is
        # the in-tree one at this exact location
        f'    db=$(timeout {_READ_TIMEOUT} bash -c "$RD" _ "$p" "${{ROOTREAL%/}}/$rel" "$cap" 2>/dev/null | base64 | tr -d "\\n"); rrc=$?',
        '    if [ "$rrc" -ne 0 ]; then partial=true; uns=$((uns+1)); continue; fi',
        # re-verify after the read: still the SAME regular file, same real path chain
        f"    st2=$(timeout {_STAT_TIMEOUT} stat -c '%F|%s|%d:%i' \"$p\" 2>/dev/null) || {{ partial=true; uns=$((uns+1)); continue; }}",
        '    ft2="${st2%%|*}"; ident2="${st2##*|}"; size2="${st2#*|}"; size2="${size2%%|*}"',
        '    if [ "$ident2" != "$ident" ]; then partial=true; uns=$((uns+1)); continue; fi',
        '    case "$ft2" in "regular file"|"regular empty file") ;; *) partial=true; uns=$((uns+1)); continue ;; esac',
        '    chain_ok "$rel" || { partial=true; uns=$((uns+1)); continue; }',
        # honest coverage: account the bytes ACTUALLY read; a file that is not exactly
        # what was read (grew past the cap / changed under us) is incomplete
        '    pad="${db##*[!=]}"; nread=$(( ${#db} / 4 * 3 - ${#pad} ))',
        '    if [ "$nread" -ne "$size2" ]; then partial=true; uns=$((uns+1)); fi',
        "    files=$((files+1)); total=$((total+nread))",
        '    printf "%s|F|%s|%s\\n" "$N" "$pb" "$db"',
        ('  done < <( { timeout -k 2 "$OD" find -P "$ROOT" -xdev -maxdepth "$((MD+1))" '
         "\\( -type f -o -type d \\) -printf '%d %y %p\\0' 2>/dev/null; "
         "printf 'RC:%s\\0' \"$?\"; } )"),
        '  if [ "$findrc" -ne 0 ]; then partial=true; fi',
        "fi",
        'printf "%s|D|%s|%s|%s|%s|%s|%s|%s\\n" "$N" "$entries" "$files" "$partial" "$rootok" "$rulesok" "$findrc" "$uns"',
    ]
    return "\n".join(lines)


def ship(wrapper: str) -> str:
    """Base64-ship the whole wrapper so it runs under bash and no operator
    path/quoting is interpolated into the remote command line literally
    (mirrors ``aranum._linux_command``)."""
    b = base64.b64encode(wrapper.encode("utf-8")).decode("ascii")
    return f"echo {b} | base64 -d | bash"


def nxc_ssh_argv(host: str, cred: dict, command: str) -> list[str]:
    """Build the ``nxc ssh`` transport argv (``-x`` executes the command).

    ACCEPTED LOCAL EXPOSURE (see module docstring): the password/hash is on
    nxc's OWN argv -- a local-host-only exposure, never public/remote.
    """
    argv = ["nxc", "ssh", str(host)]
    user = cred.get("username")
    if user:
        argv += ["-u", str(user)]
    nt_hash = cred.get("nt_hash") or cred.get("hash")
    if nt_hash:
        argv += ["-H", str(nt_hash)]            # PRIVATE argv only
    elif cred.get("password") is not None:
        argv += ["-p", str(cred["password"])]   # PRIVATE argv only
    argv += ["-x", command]
    return argv


def parse_records(stdout: str, nonce: str, *, max_files: Optional[int] = None,
                  max_bytes: Optional[int] = None,
                  max_total_bytes: Optional[int] = None,
                  max_rows: Optional[int] = None
                  ) -> tuple[list[tuple[str, bytes]], Optional[dict]]:
    """Parse nonce-framed ``F``/``D`` records.

    Accepts ONLY ``<nonce>|F|<path_b64>|<data_b64>`` file records and the
    ``<nonce>|D|<entries>|<files>|<partial>|<root_ok>|<rules_ok>|<find_rc>``
    terminator; nxc's own banner/auth lines (which lack the nonce) are
    discarded, same as aranum's ``parse_framed`` (#3 nonce framing). A record
    whose base64 does not decode is dropped (never surfaced as a finding).

    The optional caps mirror ``onhost_search._parse_output``: a row over the
    per-file / total byte cap, or past the file / row cap, is dropped HERE even
    if a (lying) remote shipped it. Every dropped record is counted in
    ``done["dropped"]`` so the caller can refuse to call the scan complete.
    """
    rows: list[tuple[str, bytes]] = []
    done: Optional[dict] = None
    dropped = 0
    nonempty = 0
    total = 0
    marker = nonce + "|"
    for line in (stdout or "").splitlines():
        if marker not in line:
            continue
        row = line.split(marker, 1)[1].rstrip("\n")
        parts = row.split("|")
        if len(parts) == 3 and parts[0] == "F":
            try:
                path = base64.b64decode(parts[1], validate=True).decode("utf-8", "replace")
                data = base64.b64decode(parts[2], validate=True) if parts[2] else b""
            except (ValueError, UnicodeError):
                dropped += 1
                continue
            if (max_bytes is not None and len(data) > max_bytes) or \
               (max_total_bytes is not None and total + len(data) > max_total_bytes) or \
               (max_files is not None and data and nonempty >= max_files) or \
               (max_rows is not None and len(rows) >= max_rows):
                dropped += 1
                continue
            rows.append((path, data))
            total += len(data)
            if data:
                nonempty += 1
        elif len(parts) in (7, 8) and parts[0] == "D":
            try:
                entries, files = int(parts[1]), int(parts[2])
                find_rc = int(parts[6])
                # 8th field (``uns``): candidates the wrapper skipped or read only
                # in part (oversize, swapped, unreadable, grew past what was read)
                unscanned = int(parts[7]) if len(parts) == 8 else 0
            except ValueError:
                continue
            if (parts[3] in ("true", "false") and parts[4] in ("0", "1")
                    and parts[5] in ("0", "1") and entries >= 0 and files >= 0
                    and unscanned >= 0 and -1 <= find_rc <= 255):
                done = {"entries": entries, "files": files,
                        "partial": parts[3] == "true",
                        "root_ok": parts[4] == "1", "rules_ok": parts[5] == "1",
                        "find_rc": find_rc, "unscanned": unscanned}
    if done is not None:
        done["dropped"] = dropped
    return rows, done
