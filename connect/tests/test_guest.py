"""Tests for guest mode (core/guest.py): the API-key login connect signs in
with at startup, its persistence in /data, and the 403 gate main.py raises
for mutating routes outside the guest set."""

import os

import httpx

from core import guest
from core.paths import data_dir
from core.session import SessionState, _targets_status
from core.store import Document


def _guest_env(monkeypatch, **extra):
    monkeypatch.setenv("JELLYFIN_API_KEY", "the-key")
    monkeypatch.setenv("SERVER_URL", "http://jf:8096")
    monkeypatch.setenv("SERVER_TYPE", "jellyfin")
    monkeypatch.setenv("GUEST_MODE", "true")
    monkeypatch.setattr(guest, "_login", None)
    for name, value in extra.items():
        monkeypatch.setenv(name, value)


class _Response:
    def __init__(self, payload=None, status=200):
        self._payload = payload
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            request = httpx.Request("GET", "http://jf:8096")
            response = httpx.Response(self.status_code, request=request)
            raise httpx.HTTPStatusError("refused", request=request, response=response)

    def json(self):
        return self._payload


def _fake_jellyfin(monkeypatch, version="12.4.0", user=None, refuse=False, system=False):
    """media.http_client.get as the fake Jellyfin: answers the endpoints the
    guest bootstrap touches, recording how the key travelled to each.
    `system` for the server-level key Jellyfin 12 hands out from the
    dashboard: /Users/Me refuses it and /Auth/Keys names no owning user."""
    calls: list[tuple[str, dict, dict]] = []

    def fake_get(url, headers=None, params=None, **kwargs):
        calls.append((url, headers or {}, params or {}))
        if url.endswith("/System/Info/Public"):
            return _Response({"Version": version})
        if refuse:
            return _Response(status=401)
        if url.endswith("/Users/Me"):
            if system:
                return _Response(status=400)
            return _Response(user or {"Id": "user-guid-1", "Name": "Family"})
        if url.endswith("/Items"):
            return _Response({"Items": []})
        if url.endswith("/Users"):
            return _Response([user or {"Id": "user-guid-1", "Name": "Family"}])
        if url.endswith("/Auth/Keys"):
            return _Response({"Items": [{"AccessToken": "the-key", "UserId": "0" * 32}]})
        return _Response(user or {"Id": "user-guid-1", "Name": "Family"})

    monkeypatch.setattr("media.http_client.get", fake_get)
    return calls


async def test_authenticate_jellyfin_12(monkeypatch):
    _guest_env(monkeypatch)
    calls = _fake_jellyfin(monkeypatch)

    await guest.bootstrap()

    login = guest.login()
    assert login is not None
    assert login["user_id"] == "user-guid-1"
    assert login["username"] == "Family"
    # Jellyfin 12 refuses the header form and the lowercase parameter; the
    # key goes as the ApiKey query parameter instead.
    me = next(call for call in calls if call[0].endswith("/Users/Me"))
    assert me[2] == {"ApiKey": "the-key"}
    assert "X-Emby-Token" not in me[1]


async def test_authenticate_jellyfin_10(monkeypatch):
    _guest_env(monkeypatch)
    calls = _fake_jellyfin(monkeypatch, version="10.9.0")

    await guest.bootstrap()

    assert guest.login() is not None
    me = next(call for call in calls if call[0].endswith("/Users/Me"))
    assert me[1].get("X-Emby-Token") == "the-key"
    assert me[2] == {}


async def test_a_refused_key_fails_open(monkeypatch):
    _guest_env(monkeypatch)
    _fake_jellyfin(monkeypatch, refuse=True)

    await guest.bootstrap()

    assert guest.login() is None
    assert guest.gate_active() is False


async def test_the_stored_login_is_reused_while_the_key_matches(monkeypatch):
    _guest_env(monkeypatch)
    stored = {
        "server_type": "jellyfin",
        "url": "http://jf:8096",
        "credential": "",
        "user_id": "user-guid-1",
        "username": "Family",
        "api_key": "the-key",
        "api_key_as_param": True,
    }
    Document(os.path.join(data_dir(), "guest.json"), private=True).update(
        lambda data: data.__setitem__("login", stored)
    )
    calls = _fake_jellyfin(monkeypatch)

    await guest.bootstrap()
    # Reused, not re-authenticated from scratch: the conftest stubs
    # ping() (see its _stub_media_ping), so the whole run makes no calls
    # at all - a fresh bootstrap would have probed the version first.
    assert calls == []
    assert guest.login() == stored


async def test_attach_starts_a_session_out_on_the_guest_login(monkeypatch):
    _guest_env(monkeypatch)
    _fake_jellyfin(monkeypatch)
    await guest.bootstrap()

    session = SessionState(session_id="guest-1")
    assert session.authenticated is False
    guest.attach(session)

    assert session.authenticated is True
    assert session.media.api_key == "the-key"
    assert session.account_server_type == "jellyfin"
    assert session.account_is_admin is False
    # An attached session keeps its own login once it has one.
    session.authenticated = False
    session.account_server_type = "subsonic"
    guest.attach(session)
    assert session.account_server_type == "jellyfin"


async def test_gate_refuses_writes_outside_the_guest_set(client, monkeypatch):
    _guest_env(monkeypatch)
    _fake_jellyfin(monkeypatch)
    await guest.bootstrap()
    assert guest.gate_active() is True

    # A mutation outside the guest set meets the refusal, before routing.
    assert client.post("/rest/favorite").status_code == 403
    assert client.post("/api-keys").status_code == 403
    # Playback control and the login itself pass the gate on through.
    assert client.post("/play").status_code != 403
    assert client.post("/config").status_code != 403
    # Reads are untouched.
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["guest_mode"] is True
    assert health.json()["guest_authenticated"] is True


async def test_the_gate_stands_down_without_a_login(client, monkeypatch):
    _guest_env(monkeypatch)
    _fake_jellyfin(monkeypatch, refuse=True)
    await guest.bootstrap()

    assert guest.gate_active() is False
    # The fail-open direction: a dead key leaves the normal login working,
    # so nothing is refused.
    assert client.post("/rest/favorite").status_code != 403


def test_default_target_seed_and_remember(monkeypatch):
    _guest_env(monkeypatch, DEFAULT_OUTPUT_DEVICE="Wohnzimmer")
    monkeypatch.delenv("DEFAULT_OUTPUT_DEVICE", raising=False)
    guest.seed_default_target()
    assert guest.default_target() is None

    monkeypatch.setenv("DEFAULT_OUTPUT_DEVICE", "Wohnzimmer")
    guest.seed_default_target()
    assert guest.default_target() == {"type": "sonos", "name": "Wohnzimmer"}

    # A play that carried a different speaker replaces the seed...
    guest.remember_target(None, "Kitchen", "sonos")
    assert guest.default_target() == {"type": "sonos", "name": "Kitchen"}
    # ...and a restart with the same environment must not undo that.
    guest.seed_default_target()
    assert guest.default_target() == {"type": "sonos", "name": "Kitchen"}
    # A changed environment seeds again.
    monkeypatch.setenv("DEFAULT_OUTPUT_DEVICE", "sonos:Loft")
    guest.seed_default_target()
    assert guest.default_target() == {"type": "sonos", "name": "Loft"}
    # A multi-target cast names no single device and changes nothing.
    guest.remember_target([{"type": "sonos", "name": "A"}, {"type": "sonos", "name": "B"}], "", "")
    assert guest.default_target() == {"type": "sonos", "name": "Loft"}


def test_an_unparseable_default_device_is_ignored(monkeypatch):
    _guest_env(monkeypatch)
    monkeypatch.setenv("DEFAULT_OUTPUT_DEVICE", "bogus:Nope")
    guest.seed_default_target()
    assert guest.default_target() is None


def test_a_guest_with_nothing_active_reports_its_default_speaker(monkeypatch):
    # The renderer only dispatches through connect when a target is active,
    # so the guest default has to show up in /status itself — see
    # core/session.py's _targets_status.
    _guest_env(monkeypatch)
    monkeypatch.setattr(guest, "default_target", lambda: {"type": "sonos", "name": "Wohnzimmer"})

    session = SessionState(session_id="guest-1")

    assert _targets_status(session) == [
        {"name": "Wohnzimmer", "type": "sonos", "volume": None, "muted": None}
    ]


def test_without_guest_mode_the_reported_targets_stay_empty(monkeypatch):
    monkeypatch.delenv("GUEST_MODE", raising=False)
    monkeypatch.setattr(guest, "default_target", lambda: {"type": "sonos", "name": "Wohnzimmer"})

    session = SessionState(session_id="guest-2")

    assert _targets_status(session) == []


async def test_a_server_level_key_falls_back_to_the_first_user(monkeypatch):
    _guest_env(monkeypatch)
    _fake_jellyfin(monkeypatch, system=True)

    await guest.bootstrap()

    login = guest.login()
    assert login is not None
    assert login["user_id"] == "user-guid-1"
    assert login["username"] == "Family"
    # The flag that makes the bridge drop userId from its queries: a
    # server-level key's results come back empty once one is attached.
    assert login["api_key_server_level"] is True
