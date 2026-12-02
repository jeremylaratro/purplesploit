"""The legacy web portal (api/server.py) now ALSO exposes the validation subsystem:
the validation router is mounted at /api/v1/validation/*, the Validation page is
served from web/static in the portal's style, and the nav links reach it — so one
portal carries the module-framework commands AND the new validation commands."""
from __future__ import annotations

from fastapi.testclient import TestClient

from purplesploit.api.server import app

client = TestClient(app)


def test_validation_routes_reachable_in_portal(monkeypatch):
    # Treat the request as loopback (the portal's no-token local path) so it routes
    # past the auth middleware to the mounted validation handler.
    import purplesploit.api.server as srv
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


def test_validation_routes_are_protected_by_the_portal_auth():
    # /api/* is gated: a non-loopback caller with no token is refused (no token is
    # configured in tests -> 403 remote-access, i.e. not world-open).
    assert client.get("/api/v1/validation/techniques").status_code in (401, 403)


def test_validation_page_served_in_portal_style():
    h = client.get("/static/validation.html")
    assert h.status_code == 200
    assert "AD Validation" in h.text
    assert "/static/css/style.css" in h.text                 # reuses the portal theme
    assert "/static/js/validation.js" in h.text
    assert client.get("/static/js/validation.js").status_code == 200


def test_validation_is_linked_from_the_portal_nav():
    for page in ("/", "/static/targets.html", "/static/c2.html", "/static/exploits.html"):
        assert "/static/validation.html" in client.get(page).text, f"no nav link on {page}"
