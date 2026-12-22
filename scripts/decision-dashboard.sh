#!/usr/bin/env bash
#
# decision-dashboard.sh — Fetch the pinned decision dashboard and run it here.
#
# The tool is a dependency, not part of this repository. scripts/decision-dashboard.lock
# names its source and exact commit. Each commit gets its own directory under the
# git-ignored .tools/, so changing the pin never alters files a running server uses.
#
# Usage:
#   scripts/decision-dashboard.sh fetch              get the pinned commit, run nothing
#   scripts/decision-dashboard.sh path               print the checkout directory
#   scripts/decision-dashboard.sh init . --name N --port P
#   scripts/decision-dashboard.sh serve | check [--strict] | rfi-add <file|->
#
# Except for init, commands use this repository's own config unless --config is given.
#
# Env:
#   DECISION_DASHBOARD_HOME     use this checkout; it must be clean and at the pinned commit
#   DECISION_DASHBOARD_SOURCE   clone from here instead of the lock file's source
#
# Exit: the tool's own code · 2 usage or bad lock · 3 dependency unavailable · 127 no git/python
#
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCK="${ROOT}/scripts/decision-dashboard.lock"

die() { local code="$1"; shift; echo "decision-dashboard: $*" >&2; exit "${code}"; }
# Read as text, never sourced: the lock file must not be able to run code.
lock_value() { sed -n "s/^$1=//p" "${LOCK}" | head -n 1; }

[[ $# -gt 0 ]] || { sed -n '10,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[[ -f "${LOCK}" ]] || die 2 "missing ${LOCK}"
command -v git >/dev/null 2>&1 || die 127 "git not found"
PY="$(command -v python3 || true)"
[[ -n "${PY}" ]] || die 127 "python3 not found"
"${PY}" -c 'import sys; sys.exit(sys.version_info < (3, 10))' || die 127 "python 3.10 or newer is required"

REF="$(lock_value ref)"
SOURCE="${DECISION_DASHBOARD_SOURCE:-$(lock_value source)}"
[[ "${REF}" =~ ^[0-9a-f]{40}$ ]] || die 2 "ref in ${LOCK} must be a full 40-character commit"
[[ -n "${SOURCE}" && "${SOURCE}" != -* ]] || die 2 "no usable source in ${LOCK}"

# True when $1 is a checkout of exactly the pinned commit with no edited files.
at_pin() {
  [[ -e "$1/.git" ]] &&
    [[ "$(git -C "$1" rev-parse HEAD 2>/dev/null)" == "${REF}" ]] &&
    [[ -z "$(git -C "$1" status --porcelain --untracked-files=no 2>/dev/null)" ]]
}

fetch() {
  local cache="${ROOT}/.tools/decision-dashboard" staging
  TOOL="${cache}/${REF}"
  at_pin "${TOOL}" && return 0
  [[ ! -e "${TOOL}" ]] || die 3 "${TOOL} was modified; delete that directory and run fetch again"
  mkdir -p "${cache}"
  staging="$(mktemp -d "${cache}/.staging.XXXXXX")"
  # shellcheck disable=SC2064  # expand now: staging is local to this function
  trap "rm -rf '${staging}'" EXIT
  local limit=()
  command -v timeout >/dev/null 2>&1 && limit=(timeout 60)
  if ! GIT_TERMINAL_PROMPT=0 GIT_SSH_COMMAND="${GIT_SSH_COMMAND:-ssh -oBatchMode=yes}" \
      ${limit[@]+"${limit[@]}"} git clone --quiet --no-checkout -- "${SOURCE}" "${staging}/tool" >&2; then
    die 3 "cannot clone ${SOURCE}. Set DECISION_DASHBOARD_SOURCE or DECISION_DASHBOARD_HOME (docs/guide/decision-dashboard.md)."
  fi
  git -C "${staging}/tool" checkout --quiet --detach "${REF}" >&2 ||
    die 3 "commit ${REF} is not in ${SOURCE}"
  # One atomic rename (mv -T is GNU-only). If a parallel run won, its copy is the same commit.
  "${PY}" -c 'import os, sys; os.rename(*sys.argv[1:])' "${staging}/tool" "${TOOL}" 2>/dev/null || at_pin "${TOOL}" || die 3 "could not install into ${TOOL}"
  rm -rf "${staging}"
  trap - EXIT
  echo "decision-dashboard: fetched ${REF:0:12}" >&2
}

if [[ -n "${DECISION_DASHBOARD_HOME:-}" ]]; then
  TOOL="${DECISION_DASHBOARD_HOME}"
  at_pin "${TOOL}" || die 3 "${TOOL} is not a clean checkout of ${REF}; it was left untouched"
else
  fetch
fi

case "$1" in
  fetch) exit 0 ;;
  path)  echo "${TOOL}"; exit 0 ;;
esac

args=("$@")
case "$1" in
  serve|check|rfi-add)
    explicit=no
    for a in "$@"; do [[ "${a}" == --config || "${a}" == --config=* ]] && explicit=yes; done
    if [[ "${explicit}" == no ]]; then
      config=""
      for c in dashboard.json .dashboard/config.json; do
        [[ -z "${config}" && -f "${ROOT}/${c}" ]] && config="${ROOT}/${c}"
      done
      [[ -n "${config}" ]] || die 2 "this repository has no dashboard yet; run: scripts/decision-dashboard.sh init . --name <name> --port <port>"
      args=("$1" --config "${config}" "${@:2}")
    fi ;;
esac

export PYTHONDONTWRITEBYTECODE=1
exec "${PY}" "${TOOL}/bin/decision-dashboard" "${args[@]}"
