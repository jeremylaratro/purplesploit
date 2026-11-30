"""GPO computer version and extension changes preserve unrelated policy data."""

import pytest

from purplesploit.validation.executors.gpo_protocol import (
    GpoProtocolError, TASK_EXTENSION, add_task_extension,
    next_machine_version, parse_gpt_version, rewrite_gpt_version,
)


def test_computer_version_changes_without_touching_user_half_or_other_ini_bytes():
    old = (13 << 16) | 11
    source = b"\xef\xbb\xbf[General]\r\nVersion=851979\r\ndisplayName=Keep this\r\n"
    assert parse_gpt_version(source) == old
    new = next_machine_version(old)
    assert new == (13 << 16) | 12
    changed = rewrite_gpt_version(source, old, new)
    assert changed == source.replace(b"Version=851979", b"Version=851980")
    assert parse_gpt_version(changed) == new
    assert next_machine_version((4 << 16) | 0xFFFF) == (4 << 16) | 1


@pytest.mark.parametrize("source", [
    b"[General]\r\n", b"Version=1\n", b"[General]\nVersion=1\nVersion=2\n",
    b"[General]\nVersion=4294967296\n", b"\xff\xfe[General]\nVersion=1\n",
    b"[General]\nfoo=bar\n[Other]\nVersion=1\n",
])
def test_ambiguous_or_unreadable_gpt_ini_fails_closed(source):
    with pytest.raises(GpoProtocolError):
        parse_gpt_version(source)


def test_version_write_refuses_changed_baseline():
    with pytest.raises(GpoProtocolError, match="baseline changed"):
        rewrite_gpt_version(b"[General]\nVersion=9\n", 8, 10)


def test_scheduled_task_extension_preserves_existing_assignments():
    original = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]"
    new = add_task_extension(original)
    assert new == original + TASK_EXTENSION
    assert add_task_extension(new) == new
    with pytest.raises(GpoProtocolError):
        add_task_extension("unexpected bytes")


def test_scheduled_task_extension_is_inserted_in_protocol_order():
    first = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"
    last = "[{D76B9641-3288-4F75-942D-087DE603E3EA}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"
    assert add_task_extension(first + last) == first + TASK_EXTENSION + last
    with pytest.raises(GpoProtocolError, match="unsorted"):
        add_task_extension(last + first)
