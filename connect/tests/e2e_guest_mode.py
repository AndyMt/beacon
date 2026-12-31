"""End-to-end check of guest mode against a fake Jellyfin.

Not a pytest test: it spawns a real connect backend and a real fake media
server as processes and drives them over HTTP, the way the deployment does.
Covers what the unit tests in test_guest.py cannot: the startup bootstrap
against a live socket, the login surviving a backend restart, and the 403
gate standing down when the key is dead (the fail-open direction).

Run from connect/:  uv run python tests/e2e_guest_mode.py
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

JF_PORT = 18096
APP_PORT = 18097
API_KEY = "e2e-fake-key"
TOKEN = "e2e-token"
CONNECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = "/tmp/beacon-e2e-guest-connect.log"

failures: list[str] = []


def check(name: str, ok: bool, detail: str = ""):
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        failures.append(name)


class FakeJellyfin(BaseHTTPRequestHandler):
    """The two endpoints guest mode's bootstrap and verify touch."""

    def log_message(self, *args):
        pass

    def _send(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    SYSTEM = False

    def do_GET(self):
        if self.path.startswith("/System/Info/Public"):
            self._send(200, {"Version": "12.4.0", "ProductName": "FakeJellyfin"})
        elif self.path.startswith("/Users/Me"):
            query = parse_qs(urlparse(self.path).query)
            key_ok = query.get("ApiKey") == [API_KEY] or self.headers.get("X-Emby-Token") == API_KEY
            if type(self).SYSTEM:
                # Jellyfin 12 answers a server-level key here with 400.
                self._send(400, {"error": "no user for this key"})
            elif key_ok:
                self._send(200, {"Id": "guest-user", "Name": "Family"})
            else:
                self._send(401, {"error": "not authorized"})
        elif self.path.startswith("/Items"):
            query = parse_qs(urlparse(self.path).query)
            key_ok = query.get("ApiKey") == [API_KEY] or self.headers.get("X-Emby-Token") == API_KEY
            self._send(200, {"Items": []}) if key_ok else self._send(
                401, {"error": "not authorized"}
            )
        elif self.path.startswith("/Users"):
            self._send(200, [{"Id": "guest-user", "Name": "Family"}])
        elif self.path.startswith("/Auth/Keys"):
            owner = "0" * 32 if type(self).SYSTEM else "guest-user"
            self._send(200, {"Items": [{"AccessToken": API_KEY, "UserId": owner}]})
        else:
            self._send(404, {"error": "no such endpoint"})


def req(path: str, method: str = "GET", session: str | None = None, body: bytes | None = None):
    headers = {"X-Connect-Token": TOKEN}
    if session:
        headers["X-Connect-Session"] = session
    request = urllib.request.Request(
        f"http://127.0.0.1:{APP_PORT}{path}", method=method, data=body, headers=headers
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        raw = error.read()
        try:
            return error.code, json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return error.code, {}
    except urllib.error.URLError:
        return 0, {}


def tail(size: int = 3000) -> str:
    try:
        with open(LOG) as handle:
            return handle.read()[-size:]
    except OSError:
        return ""


def start_app(data_dir: str, key: str = API_KEY) -> subprocess.Popen:
    env = {
        **os.environ,
        "CONNECT_DATA_DIR": data_dir,
        "CONNECT_INTERNAL_TOKEN": TOKEN,
        "JELLYFIN_API_KEY": key,
        "SERVER_URL": f"http://127.0.0.1:{JF_PORT}",
        "SERVER_TYPE": "jellyfin",
        "GUEST_MODE": "true",
        "DEFAULT_OUTPUT_DEVICE": "Wohnzimmer",
        "SERVER_LOCK": "true",
        "PYTHONUNBUFFERED": "1",
    }
    with open(LOG, "w") as log:
        process = subprocess.Popen(
            ["uv", "run", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", str(APP_PORT)],
            cwd=CONNECT,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    for _ in range(60):
        time.sleep(0.5)
        if process.poll() is not None:
            raise RuntimeError("connect exited during startup: " + tail())
        if req("/health")[0] == 200:
            return process
    process.terminate()
    raise RuntimeError("connect did not come up within 30s: " + tail())


def stop_app(process: subprocess.Popen):
    # The whole group: uv run is a wrapper, and terminating only it
    # orphans the uvicorn child, which then keeps the port and answers
    # the next run.
    os.killpg(os.getpgid(process.pid), signal.SIGTERM)
    process.wait(timeout=15)


def main():
    server = ThreadingHTTPServer(("127.0.0.1", JF_PORT), FakeJellyfin)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    FakeJellyfin.SYSTEM = True  # the production case: a server-level key

    data_dir = tempfile.mkdtemp(prefix="beacon-e2e-guest-")
    dead_dir = tempfile.mkdtemp(prefix="beacon-e2e-guest-dead-")
    try:
        # ── First boot: the key signs connect in, and every session starts
        # out on that login without a /config of its own.
        app = start_app(data_dir)
        try:
            code, health = req("/health")
            check("health answers", code == 200, str(code))
            check("guest mode reported", health.get("guest_mode") is True)
            check("guest login works", health.get("guest_authenticated") is True)
            check(
                "default device seeded",
                health.get("default_output_device") == {"type": "sonos", "name": "Wohnzimmer"},
                str(health.get("default_output_device")),
            )
            check("session is jellyfin", health.get("session_server_type") == "jellyfin")
            # A brand-new session id, never signed in anywhere: the guest
            # login attaches to it server-side.
            code, _ = req("/discover", session="brand-new-browser")
            check("new session reaches /discover without login", code == 200, str(code))
            # The gate: writes outside the guest set are refused...
            check("guest write refused", req("/rest/favorite", "POST", body=b"{}")[0] == 403)
            # ...while playback and the login itself pass on through.
            check("play passes the gate", req("/play", "POST", body=b"{}")[0] not in (0, 403))
            check("config passes the gate", req("/config", "POST", body=b"{}")[0] not in (0, 403))
        finally:
            stop_app(app)
            shutil.copy(LOG, LOG + ".run1")

        # ── Second boot, same data dir: the stored login is reused and
        # re-verified, not lost.
        app = start_app(data_dir)
        try:
            code, health = req("/health")
            check("login survives a restart", health.get("guest_authenticated") is True, str(code))
        finally:
            stop_app(app)

        # ── A dead key fails open: no guest login, no gate, the normal
        # login screen's endpoints keep working.
        app = start_app(dead_dir, key="wrong-key")
        try:
            code, health = req("/health")
            check("dead key: guest mode off", health.get("guest_authenticated") is False, str(code))
            check(
                "dead key: gate stands down",
                req("/rest/favorite", "POST", body=b"{}")[0] not in (0, 403),
            )
        finally:
            stop_app(app)
    finally:
        shutil.rmtree(data_dir, ignore_errors=True)
        shutil.rmtree(dead_dir, ignore_errors=True)
        server.shutdown()

    if failures:
        for suffix in (".run1", ""):
            print(f"\n--- connect.log{suffix} tail ---")
            try:
                with open(LOG + suffix) as handle:
                    print(handle.read()[-1500:])
            except OSError:
                print("(missing)")
            print(tail())
    print(f"\n{len(failures)} failure(s)" if failures else "\nall checks passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
