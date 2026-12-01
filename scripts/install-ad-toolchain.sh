#!/usr/bin/env bash
# install-ad-toolchain.sh
# Standalone installer for the Kali-standard Active Directory assessment toolchain
# on a NON-Kali host (e.g. net0srv / Ubuntu). This is deliberately SEPARATE from
# pt_provision (which bundles our *custom* repos as an additive for an existing Kali
# box). Here we fetch the tools that Kali ships by default but a plain Ubuntu host
# lacks: apt packages, pip/venv tools, and the canonical git repos.
#
# Idempotent. Re-running updates git repos (ff-only) and upgrades pip tools.
#
# Root: apt steps need root. Export ROOTPW to pass it transiently over sudo stdin
# (never stored); otherwise sudo will prompt. pip/git steps need no root.
#
# Usage:
#   ROOTPW=... ./install-ad-toolchain.sh            # full install
#   AD_SKIP_APT=1 ./install-ad-toolchain.sh         # skip apt (no root)
#   AD_TOOLS_DIR=/opt/ad-tools ./install-ad-toolchain.sh
set -uo pipefail

TOOLS="${AD_TOOLS_DIR:-$HOME/tools/ad}"
VENV="${AD_VENV:-$HOME/.venvs/ad-tools}"
BIN="${AD_BIN:-$HOME/.local/bin}"
mkdir -p "$TOOLS" "$BIN"
log(){ printf '\n\033[1;36m[*] %s\033[0m\n' "$*"; }
ok(){  printf '    \033[1;32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '    \033[1;33m[!]\033[0m %s\n' "$*"; }

run_sudo(){ if [ -n "${ROOTPW:-}" ]; then printf '%s\n' "$ROOTPW" | sudo -S -p '' "$@"; else sudo "$@"; fi; }

# ---------------------------------------------------------------------------
# 1) APT packages Kali ships that Ubuntu lacks (and are in Ubuntu universe)
# ---------------------------------------------------------------------------
APT_PKGS="ldap-utils smbclient krb5-user nbtscan dnsutils snmp onesixtyone \
samba-common-bin polenum nmap john hydra net-tools"
if [ "${AD_SKIP_APT:-0}" != "1" ]; then
  log "apt packages: $APT_PKGS"
  run_sudo env DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null 2>&1 || warn "apt-get update failed/blocked"
  if run_sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y $APT_PKGS; then ok "apt packages installed"; else warn "apt install failed/blocked (classifier?) — continuing; pip tools cover most avenues"; fi
else
  warn "AD_SKIP_APT=1 — skipping apt"
fi

# ---------------------------------------------------------------------------
# 2) Python venv tools (pip, no root)
# ---------------------------------------------------------------------------
log "python venv: $VENV"
python3 -m venv "$VENV" 2>/dev/null || true
# shellcheck disable=SC1091
. "$VENV/bin/activate"
python -m pip install -q -U pip wheel setuptools 2>&1 | tail -1
PIP_TOOLS=(certipy-ad impacket bloodhound ldap3 dnspython pywinrm \
  smbmap bloodyAD "git+https://github.com/dirkjanm/ldapdomaindump.git" \
  adidnsdump pywerview mitm6 coercer minikerberos certsync)
for p in "${PIP_TOOLS[@]}"; do
  if python -m pip install -q "$p" >/dev/null 2>&1; then ok "pip: $p"; else warn "pip FAILED: $p"; fi
done
# NetExec (nxc) — not on PyPI, install from git
if ! command -v nxc >/dev/null 2>&1 && [ ! -x "$VENV/bin/nxc" ]; then
  if python -m pip install -q "git+https://github.com/Pennyw0rth/NetExec.git" >/dev/null 2>&1; then ok "pip-git: NetExec (nxc)"; else warn "NetExec install FAILED"; fi
else ok "NetExec already present"; fi

# ---------------------------------------------------------------------------
# 3) Canonical Kali AD tool repos (git clone / update)
# ---------------------------------------------------------------------------
log "git repos -> $TOOLS"
REPOS=(
  https://github.com/lgandx/Responder.git            # LLMNR/NBT-NS/mDNS poisoner + relay (detect-only use)
  https://github.com/dirkjanm/krbrelayx.git          # kerberos (un)constrained delegation abuse / relay
  https://github.com/dirkjanm/PKINITtools.git        # PKINIT: cert -> TGT -> NT hash (UnPAC)
  https://github.com/p0dalirius/Coercer.git          # coercion (PetitPotam/PrinterBug/...) — detect
  https://github.com/cddmp/enum4linux-ng.git         # modern enum4linux
  https://github.com/ropnop/windapsearch.git         # LDAP enum
  https://github.com/dirkjanm/adidnsdump.git         # AD-integrated DNS dump
  https://github.com/login-securite/DonPAPI.git      # DPAPI loot (member creds)
  https://github.com/Group3r/Group3r.git             # GPO review (ref; .NET)
  https://github.com/Pennyw0rth/NetExec.git          # source ref (installed via pip-git above)
)
clone(){ local url="$1" d; d="$TOOLS/$(basename "$url" .git)";
  if [ -d "$d/.git" ]; then git -C "$d" pull --ff-only --quiet 2>/dev/null && ok "updated $(basename "$d")" || warn "update skipped $(basename "$d")";
  else git clone --depth 1 --quiet "$url" "$d" 2>/dev/null && ok "cloned $(basename "$d")" || warn "clone FAILED $(basename "$d")"; fi; }
for r in "${REPOS[@]}"; do clone "$r"; done

# ---------------------------------------------------------------------------
# 4) Expose venv entry points on PATH (~/.local/bin)
# ---------------------------------------------------------------------------
log "symlink venv entry points -> $BIN"
for t in nxc certipy bloodhound-python GetUserSPNs.py GetNPUsers.py secretsdump.py \
         findDelegation.py getST.py smbmap bloodyAD mitm6 coercer adidnsdump \
         ntlmrelayx.py wmiexec.py psexec.py; do
  [ -x "$VENV/bin/$t" ] && ln -sfn "$VENV/bin/$t" "$BIN/$t" && ok "link $t" || true
done

# purplesploit invokes ADCS via the `certipy-ad` name (Kali's binary name). The
# AD-Certipy pip wheel installs it as `certipy`, so provide a `certipy-ad` shim that
# points at the AD-Certipy we just installed (NOT whatever else may be named certipy
# on PATH). Only create it when the Kali-named binary is absent.
if ! command -v certipy-ad >/dev/null 2>&1; then
  if [ -x "$VENV/bin/certipy" ]; then
    ln -sfn "$VENV/bin/certipy" "$BIN/certipy-ad" && ok "shim certipy-ad -> venv certipy (AD-Certipy)"
  elif command -v certipy >/dev/null 2>&1; then
    ln -sfn "$(command -v certipy)" "$BIN/certipy-ad" && ok "shim certipy-ad -> $(command -v certipy)"
  fi
fi

# purplesploit invokes impacket examples by their KALI names (`impacket-GetUserSPNs`,
# `impacket-secretsdump`, ...). Kali's impacket-scripts package provides those; the
# pip impacket wheel installs 0 console scripts and ships the examples as `<Name>.py`.
# On a non-Kali host, shim each `impacket-<Name>` to the installed `<Name>.py` so the
# KERBEROAST/ASREP/dump/RBCD/relay/ticket techniques resolve their tool. Only shim
# when the Kali name is absent (don't shadow a real Kali binary).
log "provide Kali-style impacket-* names -> installed <Name>.py"
for pair in "impacket-GetUserSPNs:GetUserSPNs.py" "impacket-GetNPUsers:GetNPUsers.py" \
            "impacket-secretsdump:secretsdump.py" "impacket-ntlmrelayx:ntlmrelayx.py" \
            "impacket-rbcd:rbcd.py" "impacket-ticketer:ticketer.py" \
            "impacket-addcomputer:addcomputer.py" "impacket-dacledit:dacledit.py" \
            "impacket-owneredit:owneredit.py" "impacket-lookupsid:lookupsid.py" \
            "impacket-smbclient:smbclient.py" "impacket-dpapi:dpapi.py" \
            "impacket-getST:getST.py" "impacket-GetLAPSPassword:GetLAPSPassword.py"; do
  name="${pair%%:*}"; script="${pair##*:}"
  command -v "$name" >/dev/null 2>&1 && continue          # Kali already provides it
  src=""
  for cand in "$VENV/bin/$script" "$BIN/$script"; do [ -x "$cand" ] && { src="$cand"; break; }; done
  [ -z "$src" ] && src="$(command -v "$script" 2>/dev/null || true)"
  [ -n "$src" ] && ln -sfn "$src" "$BIN/$name" && ok "shim $name -> $src" || true
done

# ---------------------------------------------------------------------------
# 5) Summary
# ---------------------------------------------------------------------------
log "verification"
for t in nxc certipy bloodhound-python GetUserSPNs.py GetNPUsers.py secretsdump.py \
         findDelegation.py getST.py smbmap mitm6 coercer ntlmrelayx.py \
         ldapsearch smbclient rpcclient kinit nmap kerbrute; do
  p="$(command -v "$t" 2>/dev/null || [ -x "$VENV/bin/$t" ] && echo "$VENV/bin/$t")"
  printf '    %-20s %s\n' "$t" "${p:-MISSING}"
done
echo
ok "git repos in: $TOOLS"
ok "venv: $VENV   (entry points linked into $BIN)"
echo "DONE install-ad-toolchain rc=0"
