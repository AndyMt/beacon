"""core/log_redaction.py — credentials out of every log line.

Media-server URLs carry their credentials in the query string: Subsonic's
u/t/s (or p, or apiKey), Jellyfin's api_key, Plex's X-Plex-Token, and
Beacon's own ?token= / ?session= / ?password= fallbacks for EventSource. Those URLs
end up in log lines - the ffmpeg command, its stderr, httpx at TRACE - and
logs get attached to public issues. A Subsonic token and salt are as good
as the password for as long as the password stays the same (#56).

main.py's formatter runs every finished line through redact(), so this
covers our own loggers, the third-party ones and tracebacks alike. The
error bodies the UI shows go through redact() too, and API keys — whose
values this process knows — are replaced with _APIKEY_MASK wherever they
show up in the text, in any spelling.
"""

import logging
import re

logger = logging.getLogger("connect.log_redaction")

_MASK = "***"
_APIKEY_MASK = "ooooooooo"

_SECRET_PARAMS = (
    "u",
    "p",
    "t",
    "s",
    "apiKey",
    "api_key",
    "X-Plex-Token",
    "token",
    "session",
    "password",
    "access_token",
)
_NAMES = "|".join(re.escape(name) for name in _SECRET_PARAMS)

# name=value right after ? or &. The value ends where the query string's
# next parameter, the fragment, or the surrounding text (whitespace, a
# quote, a closing bracket) begins.
_PLAIN_PARAM = re.compile(rf"(?<=[?&])({_NAMES})=[^&#\s'\"<>)\]]*", re.IGNORECASE)
# The same, percent-encoded inside another URL's query (?url=...%3Fu%3D...).
_ENCODED_PARAM = re.compile(rf"(%3F|%26)({_NAMES})%3D.*?(?=%26|[&#\s'\"<>)\]]|$)", re.IGNORECASE)
# connect's own addresses that open a media server or one of its pictures
# (core/media_gate.py), also percent-encoded.
_GATE = re.compile(r"(media-(?:gate|cover)(?:/|%2F))[\w-]+", re.IGNORECASE)
# http://user:password@host
_USERINFO = re.compile(r"(?<=://)[^/\s@:]+:[^/\s@]+@")

# A value is replaced as a key only from this length up: anything shorter
# would hit ordinary words in the same text and mangle them.
_MIN_KEY_LEN = 8

# Re-entrancy guard: redact() runs on every log line, including the line a
# failed key source logs about itself — without this the warning would
# recurse back into known_api_keys(). Log-once for the same reason: a
# broken source would otherwise warn on every single line.
_collecting = False
_warned = False


def known_api_keys() -> list[str]:
    """The API keys this process holds right now: the installation-wide
    ones (core/api_keys.py), the guest-mode Jellyfin key (core/guest.py)
    and the Jellyfin API keys of signed-in sessions. Read fresh on every
    call — Settings can change a key while the process runs. A source that
    cannot be read fails open (what it holds is simply not masked), and
    says so once."""
    global _collecting, _warned
    if _collecting:
        return []
    _collecting = True
    keys: list[str] = []
    try:
        from core import api_keys

        keys.extend(api_keys.get(service) for service in api_keys.SERVICES)
        from core import guest

        keys.append(guest.api_key())
        keys.append((guest.login() or {}).get("api_key", ""))
        from core.session import registry

        for session in registry.all():
            keys.append(getattr(getattr(session, "media", None), "api_key", "") or "")
    except Exception as e:
        if not _warned:
            _warned = True
            logger.warning(f"[redaction] could not read every API-key source: {e}")
    finally:
        _collecting = False
    return [key for key in keys if isinstance(key, str) and len(key) >= _MIN_KEY_LEN]


def redact(text: str) -> str:
    text = _PLAIN_PARAM.sub(lambda m: f"{m.group(1)}={_MASK}", text)
    text = _ENCODED_PARAM.sub(lambda m: f"{m.group(1)}{m.group(2)}%3D{_MASK}", text)
    text = _GATE.sub(lambda m: f"{m.group(1)}{_MASK}", text)
    text = _USERINFO.sub(f"{_MASK}@", text)
    for key in known_api_keys():
        text = text.replace(key, _APIKEY_MASK)
    return text
