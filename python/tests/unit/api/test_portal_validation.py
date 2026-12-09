"""The legacy web portal (api/server.py) now ALSO exposes the validation subsystem:
the validation router is mounted at /api/v1/validation/*, the Validation page is
served from web/static in the portal's style, and the nav links reach it — so one
portal carries the module-framework commands AND the new validation commands."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from purplesploit.api.server import app

client = TestClient(app)


def test_validation_routes_reachable_in_portal(monkeypatch):
    # Treat the request as loopback (the portal's no-token local path) so it routes
    # past the auth middleware to the mounted validation handler.
    import purplesploit.api.server as srv
    monkeypatch.setattr(srv, "INSECURE", False)               # --secure path
    monkeypatch.setattr(srv, "_is_loopback", lambda host: True)
    r = client.get("/api/v1/validation/techniques")
    assert r.status_code == 200 and r.json()["count"] > 20
    assert client.get("/api/v1/validation/ioc").status_code == 200
    assert type(srv.app.state.validation).__name__ == "ValidationService"


def test_insecure_mode_disables_auth(monkeypatch):
    # --insecure / PURPLESPLOIT_INSECURE opt-out: /api/* is reachable with NO token
    # and from a non-loopback caller.
    import purplesploit.api.server as srv
    monkeypatch.setattr(srv, "INSECURE", True)
    r = client.get("/api/v1/validation/techniques")           # no Authorization header
    assert r.status_code == 200 and r.json()["count"] > 20


def test_validation_routes_are_protected_by_the_portal_auth(monkeypatch):
    # --secure: /api/* is gated -- a non-loopback caller with no token is refused (no token
    # is configured in tests -> 403 remote-access, i.e. not world-open).
    import purplesploit.api.server as srv
    monkeypatch.setattr(srv, "INSECURE", False)
    assert client.get("/api/v1/validation/techniques").status_code in (401, 403)
    monkeypatch.setattr(srv, "API_TOKEN", "t" * 20)
    assert client.get("/api/v1/validation/techniques").status_code == 401
    ok = client.get("/api/v1/validation/techniques", headers={"Authorization": "Bearer " + "t" * 20})
    assert ok.status_code == 200


def test_portal_defaults_to_insecure_and_accepts_any_origin(monkeypatch):
    # Owner directive C: the portal is INSECURE by default (no token), and there is no
    # Origin guard -- a port-ful loopback origin and a LAN-IP origin are both served.
    import purplesploit.api.server as srv
    default = srv.resolve_insecure(env={})       # hermetic: an empty environment
    assert default is True
    monkeypatch.setattr(srv, "INSECURE", default)
    for origin in ("http://127.0.0.1:5099", "http://192.168.1.5:5000"):
        r = client.get("/api/v1/validation/techniques", headers={"Origin": origin})
        assert r.status_code == 200, origin


def test_portal_main_secure_and_insecure_flags(monkeypatch, capsys):
    # --secure re-enables auth; the default (and --insecure) runs insecure with a LOUD
    # stderr warning. uvicorn is stubbed: no listener is started.
    import os
    import sys
    from unittest import mock
    import purplesploit.api.server as srv
    started = []
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: started.append((a, k)))
    monkeypatch.setattr(srv, "INSECURE", True)
    with mock.patch.dict(os.environ, {}, clear=False):
        monkeypatch.setattr(sys, "argv", ["purplesploit-legacy-api", "--host", "0.0.0.0", "--port", "5077"])
        srv.main()
        err = capsys.readouterr().err
        assert "INSECURE" in err and "NO AUTHENTICATION" in err and "0.0.0.0:5077" in err
        assert "NOT loopback" in err
        assert srv.INSECURE is True and started[-1][1]["port"] == 5077

        monkeypatch.setattr(sys, "argv", ["purplesploit-legacy-api", "--secure"])
        srv.main()
        assert srv.INSECURE is False
        assert "INSECURE" not in capsys.readouterr().err        # no insecure warning in secure mode

        monkeypatch.setattr(sys, "argv", ["purplesploit-legacy-api", "--insecure"])
        srv.main()
        assert srv.INSECURE is True

        monkeypatch.setattr(sys, "argv", ["purplesploit-legacy-api", "--secure", "--insecure"])
        with pytest.raises(SystemExit):                         # mutually exclusive
            srv.main()
    monkeypatch.setattr(srv, "INSECURE", True)                  # leave the module as imported


def test_validation_page_served_in_portal_style():
    h = client.get("/static/validation.html")
    assert h.status_code == 200
    assert "AD Validation" in h.text
    assert "/static/css/style.css" in h.text                 # reuses the portal theme
    assert "/static/js/validation.js" in h.text
    assert client.get("/static/js/validation.js").status_code == 200


def test_validation_is_linked_from_the_portal_nav():
    # The supported root is now a single console workspace; compatibility pages
    # retain their old cross-page link until they are removed in a major release.
    assert 'data-view="validation"' in client.get("/").text
    for page in ("/static/targets.html", "/static/c2.html", "/static/exploits.html"):
        assert "/static/validation.html" in client.get(page).text, f"no nav link on {page}"
