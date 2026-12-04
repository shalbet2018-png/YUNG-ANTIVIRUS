"""Regression tests for the security audit fixes."""
import http.client
import json
import threading
from http.server import ThreadingHTTPServer
from functools import partial

import pytest

from yungav.app import clean_settings
from yungav.devserver import Handler
from yungav.quarantine import Vault


class FakeApi:
    def get_state(self):
        return {"ok": True}


@pytest.fixture
def server(tmp_path):
    (tmp_path / "index.html").write_text("<p>hud</p>")
    Handler.api = FakeApi()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=str(tmp_path)))
    Handler.port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield Handler.port
    httpd.shutdown()


def call(port, method, path, host=None, headers=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Host": host or f"127.0.0.1:{port}", **(headers or {})}
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    return r.status, r.read()


def test_devserver_answers_localhost(server):
    assert call(server, "GET", "/index.html")[0] == 200
    st, body = call(server, "POST", "/api/get_state", headers={"X-YungAV": "1"}, body=b"[]")
    assert st == 200 and json.loads(body) == {"ok": True}


def test_devserver_blocks_dns_rebinding(server):
    evil = f"evil.example:{server}"
    assert call(server, "GET", "/index.html", host=evil)[0] == 403
    assert call(server, "POST", "/api/get_state", host=evil, headers={"X-YungAV": "1"}, body=b"[]")[0] == 403


def test_devserver_rejects_bad_bodies(server):
    h = {"X-YungAV": "1"}
    assert call(server, "POST", "/api/get_state", headers=h, body=b"{}")[0] == 400
    assert call(server, "POST", "/api/get_state", headers=h, body=b"not json")[0] == 400


def test_vault_ignores_crafted_ids(tmp_path):
    v = Vault(tmp_path / "vault")
    outside = tmp_path / "victim.vault"
    outside.write_text("keep me")
    v.destroy("../victim")
    assert outside.exists()
    with pytest.raises(KeyError):
        v.restore("../victim")


def test_vault_roundtrip_still_works(tmp_path):
    f = tmp_path / "bad.exe"
    f.write_bytes(b"MZ evil")
    v = Vault(tmp_path / "vault")
    item = v.quarantine(str(f), {"name": "X"})
    assert not f.exists()
    assert v.restore(item["id"]) == str(f) and f.read_bytes() == b"MZ evil"


def test_clean_settings_types():
    out = clean_settings({
        "max_file_mb": '"><img src=x onerror=alert(1)>',
        "auto_neutralize_seconds": "15",
        "sound": "yes",
        "realtime_enabled": False,
        "schedule_time": "<b>",
        "exclusions": ["C:\\ok", 5, ""],
        "not_a_setting": 1,
    })
    assert out == {"auto_neutralize_seconds": 15, "realtime_enabled": False, "exclusions": ["C:\\ok"]}
    assert clean_settings({"schedule_time": "07:30"}) == {"schedule_time": "07:30"}
    assert clean_settings("junk") == {}
