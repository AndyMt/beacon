"""core/guest.py - guest mode: an API-key login no device has to sign in for.

A deployment that serves guests (a kitchen screen, a family speaker) cannot
ask each of them for a media-server login, and the login a device does make
lives in that device's session alone - a restart or a new browser loses it.
With JELLYFIN_API_KEY set beside SERVER_URL and SERVER_TYPE=jellyfin, connect
signs in to Jellyfin with the key itself at startup and keeps the login here,
in the data folder like every other credential, so every session - a new
browser after a restart included - starts out authenticated.

The key travels the way its Jellyfin generation takes it: X-Emby-Token on
10.x, the ApiKey query parameter on 12 (see media/jellyfin.py's own comment
on why neither generation takes the other's spelling). Whether a generation
is meant is decided once at startup from /System/Info/Public and stored with
the login.

GUEST_MODE additionally hands the renderer the flag to hide the login screen
with (routes/devices.py's /health), and main.py's gate answers 403 on
mutating routes outside the playback set - defense in depth: the guest UI
never offers a write, and a hand-crafted one meets a refusal. The gate is
only active while a guest login exists, so a missing or dead key fails open
to the normal login instead of locking everybody out.

DEFAULT_OUTPUT_DEVICE names the speaker a guest's playback lands on without
anybody picking one ("sonos:Kitchen", or a bare name for Sonos). It seeds
the stored choice at startup whenever the environment names a different one,
and a play that carries an explicit target replaces the stored choice - the
device somebody actually used, remembered across restarts.
"""

import asyncio
import logging
import os

from core import media_login
from core.paths import data_dir
from core.store import Document
from media import http_client

logger = logging.getLogger("connect.guest")

_TRUE = ("1", "true", "yes", "on")
# The delivery types a stored/default target may name (core/state.py's own
# set, spelled the way /play's targets carry them).
_TARGET_TYPES = ("sonos", "airplay", "chromecast", "dlna")

# The login in memory once bootstrap() has verified it, None until then or
# whenever the key is missing/dead - the fail-open half of guest mode.
_login: dict | None = None


def _flag(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in _TRUE


def enabled() -> bool:
    """GUEST_MODE: guests get in without a login of their own."""
    return _flag("GUEST_MODE")


def api_key() -> str:
    return os.getenv("JELLYFIN_API_KEY", "").strip()


def server_url() -> str:
    return os.getenv("SERVER_URL", "").strip().rstrip("/")


def _document() -> Document:
    # private: the section holds the API key itself.
    return Document(os.path.join(data_dir(), "guest.json"), private=True)


def _stored_login() -> dict:
    return _document().read().get("login") or {}


def login() -> dict | None:
    """The verified guest login, None when there is none (or it is dead)."""
    return _login


def gate_active() -> bool:
    """Whether main.py's 403 gate is on: guest mode with a login to stand
    behind. Off while the key is missing or dead, so the normal login still
    works - see the module docstring."""
    return enabled() and _login is not None


def attach(session) -> None:
    """Starts an unauthenticated session out on the guest login. A no-op
    once the session has a login of its own, and whenever there is none to
    attach - both halves of failing open."""
    if session.authenticated or _login is None:
        return
    stored = _login
    session.media = media_login.client_for(stored)
    session.authenticated = True
    session.account_server_type = stored["server_type"]
    session.account_server_url = stored["url"]
    session.account_username = stored.get("username", "")
    # Never claimed to be an admin: the key's own rights are what they are,
    # and cast permissions treat an unlisted account by its rules, not by a
    # guess here (core/cast_permissions.py).
    session.account_is_admin = False
    session.account_role_known = False
    session.settings_identity = (
        stored["server_type"],
        stored["url"],
        stored.get("username", ""),
    )
    session.display_name = stored.get("username", "") or session.session_id


# ── The login itself ─────────────────────────────────────────────────────────


def _jellyfin_major(url: str) -> int:
    """The server's major version, 0 when it will not say. Decides how the
    API key travels: 12 answers the ApiKey parameter and refuses both the
    X-Emby-Token header and the lowercase api_key one (see
    media/jellyfin.py's get_stream_url comment)."""
    try:
        response = http_client.get(f"{url}/System/Info/Public", timeout=10)
        response.raise_for_status()
        return int(str(response.json().get("Version", "0")).split(".")[0])
    except Exception as e:
        logger.warning(f"[guest] Could not read the Jellyfin version at {url}: {e}")
        return 0


def _key_auth(url: str, major: int) -> tuple[dict, dict]:
    """(headers, params) that carry the API key the way this generation
    takes it. The env key is all that exists here - no token to fall back
    on - so the header is the identification-only one 10.x authenticates
    with, and 12 gets the parameter."""
    from media.jellyfin import _client_auth_header

    if major >= 12:
        return _client_auth_header(), {"ApiKey": api_key()}
    return {**_client_auth_header(), "X-Emby-Token": api_key()}, {}


def _authenticate() -> dict | None:
    """Signs in with the API key and returns the login capture()/client_for()
    can rebuild from — or None for a key the server refused.

    Verification is a data route the key must reach (a user route cannot
    stand in: Jellyfin 12 answers 400 to an API key on /Users/Me, because a
    key created in the dashboard is server-level and carries no user).

    Whom the login acts as is then resolved in three steps: /Users/Me where
    the key has a user of its own; else the owning user /Auth/Keys names,
    for a key that has one; else the first account — the views and playlists
    behind media/jellyfin_bridge.py need a user id and a server-level key
    cannot say whose, so the first account stands in and says so here."""
    url = server_url()
    major = _jellyfin_major(url)
    headers, params = _key_auth(url, major)
    try:
        response = http_client.get(
            f"{url}/Items", headers=headers, params={**params, "Limit": 1}, timeout=10
        )
        response.raise_for_status()
    except Exception as e:
        logger.warning(f"[guest] The API key was refused by {url}: {e}")
        return None

    users: list[dict] = []
    try:
        listed = http_client.get(f"{url}/Users", headers=headers, params=params, timeout=10).json()
        users = listed if isinstance(listed, list) else []
    except Exception:
        users = []

    user_id, username = "", ""
    server_level = False
    try:
        me = http_client.get(f"{url}/Users/Me", headers=headers, params=params, timeout=10)
        me.raise_for_status()
        data = me.json()
        user_id, username = data.get("Id", ""), data.get("Name", "")
    except Exception:
        owner = ""
        try:
            keys = http_client.get(
                f"{url}/Auth/Keys", headers=headers, params=params, timeout=10
            ).json()
            for item in keys.get("Items", []):
                if item.get("AccessToken") == api_key() and item.get("UserId", "").strip("0"):
                    owner = item["UserId"]
        except Exception:
            owner = ""
        if not owner and users:
            # Server-level key with nothing named in /Auth/Keys: the first
            # account acts for display, and the log says so. Jellyfin needs
            # no user id for a key like this — and empties its results the
            # moment one is attached — so the flag drops it from the
            # bridge's queries (media/jellyfin_bridge.py).
            owner = users[0].get("Id", "")
            server_level = True
            if owner:
                logger.info(f"[guest] The API key is server-level — acting as {owner}")
        if owner:
            user_id = owner
            username = next((u.get("Name", "") for u in users if u.get("Id") == owner), "")

    if not user_id:
        logger.warning(f"[guest] {url} named no user for the API key — browse would fail")
        return None
    return {
        "server_type": "jellyfin",
        "url": url,
        # No token: the key IS the credential, and JellyfinClient carries it
        # as api_key (see media/jellyfin.py).
        "credential": "",
        "user_id": user_id,
        "username": username,
        "api_key": api_key(),
        "api_key_as_param": major >= 12,
        "api_key_server_level": server_level,
    }


def _verify(stored: dict) -> bool:
    """Whether the stored login still gets in - the key could have been
    revoked, the server's auth changed since it was stored."""
    try:
        media = media_login.client_for(stored)
        media.ping()
        return True
    except Exception as e:
        logger.warning(f"[guest] The stored login no longer works: {e}")
        return False


async def bootstrap() -> None:
    """Startup: the stored login when its key is still the environment's
    and still works, a fresh one from the environment otherwise. Anything
    that fails leaves guest mode off for this run - the normal login takes
    over, which is the only safe direction to fail in."""
    global _login
    _login = None
    if not api_key() or not server_url():
        if os.getenv("JELLYFIN_API_KEY", "").strip() or os.getenv("SERVER_URL", "").strip():
            logger.info("[guest] JELLYFIN_API_KEY/SERVER_URL incomplete — guest login off")
        return
    if os.getenv("SERVER_TYPE", "subsonic").strip().lower() != "jellyfin":
        logger.warning("[guest] JELLYFIN_API_KEY set but SERVER_TYPE is not jellyfin — off")
        return

    stored = _stored_login()
    candidate = (
        stored
        if stored.get("api_key") == api_key()
        and stored.get("url") == server_url()
        and stored.get("server_type") == "jellyfin"
        and stored.get("user_id")
        else None
    )
    if candidate is None:
        candidate = await asyncio.to_thread(_authenticate)
        if candidate is not None:
            _document().update(lambda data: data.__setitem__("login", candidate))
    if candidate is None or not await asyncio.to_thread(_verify, candidate):
        logger.warning("[guest] No working guest login — guests will see the normal login")
        return
    _login = candidate
    logger.info(
        f"[guest] API-key login active for {candidate['url']} "
        f"(user: {candidate.get('username') or candidate['user_id']})"
    )


# ── The default output device ────────────────────────────────────────────────


def _parse_target(value: str) -> dict | None:
    """`sonos:Kitchen` (or `chromecast:Living`, ...) or a bare name, which
    is a Sonos. None for what no delivery could be named after."""
    value = value.strip()
    if not value:
        return None
    kind, _, name = value.partition(":")
    if not _:
        return {"type": "sonos", "name": value}
    kind = kind.strip().lower()
    name = name.strip()
    if kind not in _TARGET_TYPES or not name:
        logger.warning(f"[guest] DEFAULT_OUTPUT_DEVICE {value!r} is no type:name pair")
        return None
    return {"type": kind, "name": name}


def default_target() -> dict | None:
    """The speaker playback lands on when nothing names one, None where
    there is no stored choice."""
    stored = _document().read().get("default_target")
    if isinstance(stored, dict) and stored.get("name") and stored.get("type") in _TARGET_TYPES:
        return {"type": stored["type"], "name": stored["name"]}
    return None


def seed_default_target() -> None:
    """DEFAULT_OUTPUT_DEVICE seeds the stored choice at startup, whenever
    the environment names a different one than the seed it last set. What
    an explicit play then remembers replaces it until the next change."""
    env = os.getenv("DEFAULT_OUTPUT_DEVICE", "").strip()
    if not env:
        return
    target = _parse_target(env)
    if target is None:
        return

    def change(data: dict) -> None:
        # Seeding runs on every start, so it keys off the seed it last set
        # rather than the stored choice: a play that remembered a different
        # speaker in the meantime is exactly what this must not undo.
        if data.get("seeded") == env:
            return
        data["seeded"] = env
        data["default_target"] = target

    _document().update(change)


def remember_target(
    targets: list[dict] | None, target_name: str | None, target_type: str | None
) -> None:
    """Stores the device a play actually carried, so the next one - after
    any restart - lands on it without being asked again. A multi-target cast
    names no single device and leaves the choice alone, as does a play that
    named none in the first place."""
    if targets or not target_name or target_type not in _TARGET_TYPES:
        return
    _document().update(
        lambda data: data.__setitem__("default_target", {"type": target_type, "name": target_name})
    )
