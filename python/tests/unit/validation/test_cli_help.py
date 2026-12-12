"""Offline help and compatibility coverage for the validate operator surface."""
import argparse

import pytest

from purplesploit.validation import cli, states
from purplesploit.validation.executors import IMPLEMENTED
from purplesploit.validation.technique_help import explain_text


def _commands(parser):
    return next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction)).choices


def _help(args, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == 0
    return capsys.readouterr().out


def test_run_list_is_grouped_complete_and_offline(monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail('help must not build an engagement or execute a technique')
    monkeypatch.setattr(cli, 'build_config', forbidden)
    monkeypatch.setattr(cli, 'finding_from_inputs', forbidden)
    out = _help(['run', '--list'], capsys)
    assert 'Certificates / ADCS' in out and 'Files / shares' in out
    for technique in IMPLEMENTED:
        assert f'  {technique} — ' in out
    assert 'mutating=' in out and 'recipe-verified=' in out
    assert 'Search a bounded Windows directory through WinRM.' in out


def test_run_explain_parameters_bounds_docs_and_no_secrets(monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail('explain must not use live inputs, credentials, or files')
    monkeypatch.setattr(cli, 'build_config', forbidden)
    monkeypatch.setattr(cli, 'resolve_credential', forbidden)
    monkeypatch.setattr(cli, '_read_key', forbidden)
    out = _help(['run', 'HOST-FILE-SEARCH', '--password', 'private-test-value',
                 '--forge-key-file', '/does/not/exist', '--explain'], capsys)
    for name in ('target_host', 'root', 'max_depth', 'max_entries', 'max_files',
                 'max_bytes', 'max_total_bytes', 'deadline', 'reauth_target'):
        assert f'  {name}: required=' in out
    assert 'max_depth: required=True; default=3' in out
    assert 'must be between 1 and 12' in out
    assert '--target maps to --param target_host=VALUE: WinRM host to search.' in out
    assert 'destructive=True' in out
    assert 'docs/HOST-FILE-SEARCH-OPERATOR.md' in out
    assert 'private-test-value' not in out and '/does/not/exist' not in out


@pytest.mark.parametrize('technique', sorted(IMPLEMENTED))
def test_every_technique_can_be_explained(technique):
    out = explain_text(technique)
    assert out.startswith(technique + ' — ')
    assert 'PARAMETERS' in out and 'default=' in out and 'required=' in out


@pytest.mark.parametrize(('command', 'guide'), sorted(cli._COMMAND_GUIDE.items()))
def test_command_help_points_at_an_existing_operator_guide(command, guide, capsys):
    # The CLI must connect each guided command's --help to its narrative guide,
    # and the guide it names must actually exist in docs/.
    import pathlib
    out = _help([command, '--help'], capsys)
    assert 'FULL GUIDE' in out
    assert f'docs/{guide}' in out
    repo_root = pathlib.Path(cli.__file__).resolve().parents[3]
    assert (repo_root / 'docs' / guide).is_file(), f'missing docs/{guide}'


def test_unguided_command_help_omits_the_guide_pointer(capsys):
    # A command with no narrative guide must not advertise one.
    assert 'chain' not in cli._COMMAND_GUIDE
    out = _help(['chain', '--help'], capsys)
    assert 'FULL GUIDE' not in out


@pytest.mark.parametrize(('technique', 'guide'), [
    ('PASSWORD-SPRAY', 'PASSWORD-SPRAY'),
    ('ADCS-ESC14-C', 'ADCS-ESC14-SUBJECT'),
    ('ADCS-ESC14-D-USER', 'ADCS-ESC14-USER-SUBJECT'),
    ('ADCS-ESC9-ACCOUNT-REWRITE', 'ADCS-ESC9-ACCOUNT-REWRITE'),
])
def test_explain_links_existing_operator_guides(technique, guide):
    assert f'docs/{guide}-OPERATOR.md' in explain_text(technique)


def test_run_default_help_prioritizes_parameters_and_folds_advanced(capsys):
    out = _help(['run', 'KERBEROAST', '--help'], capsys)
    assert len(out.splitlines()) < 100
    assert out.index('Technique / command options:') < out.index('Connection / credentials:')
    assert '--param KEY=VALUE' in out and 'accepted keys' in out
    assert '--forge-key-file' not in out and '--share-max-files' not in out
    assert '--spray-users-file' not in out and '--score-proof' not in out
    assert '--help-all' in out
    assert '{ADD-MEMBER,' not in out


def test_help_all_shows_every_flag_in_named_groups(capsys):
    out = _help(['run', 'KERBEROAST', '--help-all'], capsys)
    parser = _commands(cli.build_parser())['run']
    for action in parser._actions:
        for option in action.option_strings:
            assert option in out
    for group in ('SHARE-LOOT', 'Key forging / CA material', 'Password spray', 'Scoring / proof'):
        assert group in out


def test_advanced_flags_and_legacy_dispatch_still_parse():
    parser = cli.build_parser()
    args = parser.parse_args(['--domain', 'corp.local', '--dc-ip', '10.0.0.10',
                              'run', 'KERBEROAST', '--target', 'svc', '--share-max-files', '7',
                              '--forge-key-file', '/private/key', '--score-proof', 'score'])
    assert args.command == 'run' and args.technique == 'KERBEROAST'
    assert args.share_max_files == 7 and args.forge_key_file == '/private/key'
    assert args.score_proof == 'score' and args.target == ['svc']
    assert parser.parse_args(['--domain', 'corp.local', '--dc-ip', '10.0.0.10']).command == 'pipeline'


def test_blank_help_flags_and_goal_values_are_documented(capsys):
    out = _help(['chain', '--help'], capsys)
    assert 'capability goal (default S_DA)' in out
    assert all(state in out for state in states.BASE_STATES)
    assert 'bind TECHNIQUE=TARGET primary objects' in out
    out = _help(['creds', 'list', '--help'], capsys)
    assert 'private store directory' in out and 'either side of a creds action' in out
    assert '--show-flag' in out and '--insecure' in out


def test_root_help_groups_commands_and_explains_legacy_default(capsys):
    out = _help(['--help'], capsys)
    for goal in ('Read-only recon:', 'Prove one technique:', 'Compose / multi-hop:', 'Credential store:'):
        assert goal in out
    assert 'Certipy CA/template' in out and 'forest PKI Configuration' in out
    assert 'Enrollment Services' in out and 'legacy default' in out
    assert 'identity rescans' in out
    assert 'Choose a command' in _help(['--help-all'], capsys)


def test_all_commands_and_store_actions_follow_expanded_help_template():
    parsers = _commands(cli.build_parser())
    parsers = {**parsers, **_commands(parsers['creds'])}
    for name, parser in parsers.items():
        out = parser.format_help()
        for section in ('WHEN TO USE', 'REQUIRED', 'OPTIONAL', 'EXAMPLE', 'EXPECTED OUTPUT', 'COMMON FOLLOW-UPS'):
            assert section in out, (name, section)


def test_prerequisite_and_conflict_help(capsys):
    run = _help(['run', '--help-all'], capsys)
    assert 'requires --as-cred; conflicts with --target /' in run
    assert 'CERTIFRIED/NTLM-RELAY/RBCD/GENERIC-ALL' in run
    discover = ' '.join(_help(['discover', '--help'], capsys).split())
    assert '--scope-domain matching --domain' in discover
    assert 'no secrets/private paths' in discover
    autopwn = _help(['autopwn', '--help-all'], capsys)
    assert 'typed risk' in autopwn and '--proof-only conflicts with --retain-access' in autopwn
    assert 'requires --execute' in autopwn


# ---- UX: unknown-technique guidance (did-you-mean + catalog pointer) ----
def _run_err(args, capsys):
    """Run the validate CLI expecting an argparse error (exit 2); return stderr.
    Technique validation happens during parse_args, before any engagement build,
    so this never touches the network or credentials."""
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == 2
    return capsys.readouterr().err


_BASE = ['--domain', 'x', '--dc-ip', '1.2.3.4', '--user', 'u', '--output', '/tmp/psx-unused']


def test_run_unknown_technique_suggests_closest_and_points_to_catalog(capsys):
    err = _run_err(['run', 'KERBROAST', *_BASE], capsys)
    assert "unknown technique 'KERBROAST'" in err      # names the bad value verbatim
    assert 'KERBEROAST' in err                         # closest real technique suggested
    assert 'Did you mean' in err
    assert 'run --list' in err and '--explain' in err  # points at the teaching commands
    # and NOT the old 60-name argparse wall
    assert 'invalid choice' not in err


def test_run_unknown_long_name_typo_suggests_user_variant(capsys):
    # typos in the long ADCS names are exactly where a plain choices dump is useless
    err = _run_err(['run', 'ADCS-ESC14-C-USR', *_BASE], capsys)
    assert 'ADCS-ESC14-C-USER' in err


def test_run_gibberish_technique_has_no_bogus_suggestion(capsys):
    err = _run_err(['run', 'ZZZQQQ', *_BASE], capsys)
    assert "unknown technique 'ZZZQQQ'" in err
    assert 'Did you mean' not in err                   # no close match -> no misleading hint
    assert 'run --list' in err


def test_run_technique_is_case_insensitive():
    # a valid lowercase technique normalizes to the canonical name, not rejected
    ns = cli.build_parser().parse_args(['run', 'kerberoast', *_BASE])
    assert ns.technique == 'KERBEROAST'
