"""Pure Group Policy version and Scheduled Tasks extension transformations.

The caller must read both LDAP and SYSVOL baselines before using these helpers.
They never infer a missing version or silently repair an inconsistent policy.
"""

from __future__ import annotations

import re


TASK_CSE = "{AADCED64-746C-4633-A97C-D61349046527}"
TASK_TOOL = "{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}"
TASK_EXTENSION = f"[{TASK_CSE}{TASK_TOOL}]"
_VERSION = re.compile(r"(?m)^Version=(\d+)\s*$")
_GROUP = re.compile(r"\[(?:\{[0-9a-fA-F-]{36}\}){2,}\]")


class GpoProtocolError(ValueError):
    """A baseline cannot be safely transformed."""


def parse_gpt_version(data: bytes) -> int:
    """Read exactly one decimal Version entry from an ASCII-compatible gpt.ini."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError as exc:
        raise GpoProtocolError("gpt.ini encoding unsupported") from exc
    section = None
    versions = []
    for line in text.splitlines():
        header = re.fullmatch(r"\[([^\]\r\n]+)\]", line.strip())
        if header:
            section = header.group(1).casefold()
            continue
        match = _VERSION.fullmatch(line)
        if match:
            if section != "general":
                raise GpoProtocolError("gpt.ini Version outside General section")
            versions.append(int(match.group(1)))
    if len(versions) != 1:
        raise GpoProtocolError("gpt.ini Version is missing or ambiguous")
    version = versions[0]
    if version > 0xFFFFFFFF:
        raise GpoProtocolError("gpt.ini Version out of range")
    return version


def next_machine_version(version: int) -> int:
    """Advance only the machine 16 bits, with the protocol's zero-to-one rule."""
    if type(version) is not int or not 0 <= version <= 0xFFFFFFFF:
        raise GpoProtocolError("invalid GPO version")
    machine = ((version & 0xFFFF) + 1) & 0xFFFF
    return (version & 0xFFFF0000) | (machine or 1)


def rewrite_gpt_version(data: bytes, old: int, new: int) -> bytes:
    """Preserve every unrelated byte and the original line endings."""
    if parse_gpt_version(data) != old or next_machine_version(old) != new:
        raise GpoProtocolError("gpt.ini version baseline changed")
    match = _VERSION.search(data.decode("utf-8-sig"))
    assert match is not None
    prefix = b"\xef\xbb\xbf" if data.startswith(b"\xef\xbb\xbf") else b""
    text = data[len(prefix):].decode("utf-8")
    match = _VERSION.search(text)
    assert match is not None
    return prefix + (text[:match.start(1)] + str(new) + text[match.end(1):]).encode("utf-8")


def add_task_extension(existing: str | None) -> str:
    """Append the documented Scheduled Tasks CSE/tool pair once.

    Unknown extension syntax is rejected because replacing it could disable
    an unrelated Group Policy preference.
    """
    value = existing or ""
    if _GROUP.sub("", value).strip():
        raise GpoProtocolError("unsupported GPO extension syntax")
    return value if TASK_EXTENSION.casefold() in value.casefold() else value + TASK_EXTENSION
