"""Regression: ADCS cert pfx/ccache paths must be ABSOLUTE so `certipy auth` (run
with cwd=out_dir) finds them even when --output is a relative path (01DEC2026)."""
import os
from pathlib import Path
from purplesploit.validation.executors.adcs_esc1 import ADCSESC1Executor


def test_parse_pfx_is_absolute_from_relative_out_dir():
    out = Path("relout")            # relative --output
    p = ADCSESC1Executor._parse_pfx("Wrote certificate and private key to 'administrator.pfx'", out, "administrator")
    assert os.path.isabs(p), p      # must be absolute, not 'relout/administrator.pfx'
    assert p.endswith("administrator.pfx")


def test_parse_pfx_fallback_is_absolute():
    p = ADCSESC1Executor._parse_pfx("no path here", Path("relout"), "administrator@essos.local")
    assert os.path.isabs(p)
    assert p.endswith("administrator.pfx")


def test_parse_ccache_is_absolute_from_relative_out_dir():
    p = ADCSESC1Executor._parse_ccache("Wrote credential cache to 'administrator.ccache'", Path("relout"))
    assert p is not None and os.path.isabs(p)
    assert p.endswith("administrator.ccache")
