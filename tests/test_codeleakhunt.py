"""CodeLeakHunt against a fake GitHub API on localhost."""
import http.server
import json
import threading

import pytest

from codeleakhunt import cli

# fake-looking but pattern-shaped values (not real credentials)
AWS = "AKIA" + "QX7ZLABTESTKEY42"
FRAG = "spring.datasource.url=jdbc:mysql://db.corp.example.com/app\naws_access_key_id = %s\npassword=Winter2026Lab!" % AWS
SEEN = []


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        SEEN.append((self.path, self.headers.get("Authorization"), self.headers.get("Accept")))
        if self.path.startswith("/search/code"):
            body = {"total_count": 2, "items": [
                {"path": "config/application.properties", "html_url": "https://github.example/acme/app/blob/main/config/application.properties",
                 "repository": {"full_name": "acme/app", "fork": False}, "text_matches": [{"fragment": FRAG}]},
                {"path": "README.md", "html_url": "https://github.example/someone/notes/blob/main/README.md",
                 "repository": {"full_name": "someone/notes", "fork": False}, "text_matches": [{"fragment": "see example.com password reset page"}]},
            ]}
        elif self.path.startswith("/orgs/acme/repos"):
            body = [{"full_name": "acme/app", "html_url": "https://github.example/acme/app", "fork": False, "pushed_at": "2026-01-01T00:00:00Z"}]
        else:
            self.send_response(404)
            self.end_headers()
            return
        b = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


@pytest.fixture()
def api():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    SEEN.clear()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


def test_queries():
    q = cli.queries(["example.com"], ["acme"], ["x"], ["password", "token"])
    assert ('"example.com"', "example.com") in q
    assert ('"example.com" password', "example.com") in q
    assert ("org:acme token", "acme") in q
    assert ("x", "x") in q


def test_scan_item_masks():
    r = cli.scan_item({"path": "a", "repository": {"full_name": "acme/app"}, "text_matches": [{"fragment": FRAG}]}, ["example.com"])
    assert r["secrets"] >= 1
    blob = json.dumps(r)
    assert AWS not in blob and "Winter2026Lab!" not in blob
    assert "example.com" in r["mentions"]


def test_needs_token(monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    with pytest.raises(SystemExit) as e:
        cli.main(["example.com", "-q"])
    assert e.value.code != 0
    assert "token" in capsys.readouterr().err


def test_run(api, tmp_path, capsys):
    out = tmp_path / "r.json"
    rc = cli.main(["example.com", "--org", "acme", "--token", "t0k", "--api-url", api, "--search-delay", "0", "--keywords",
                   str(_kw(tmp_path)), "--list-repos", "-q", "-o", str(out), "--format", "json"])
    assert rc == 0
    doc = json.loads(out.read_text())
    text = out.read_text()
    assert AWS not in text and "Winter2026Lab!" not in text
    checks = {f["check"] for f in doc["findings"]}
    assert "code-leak" in checks and "code-org-repos" in checks
    leak = [f for f in doc["findings"] if f["check"] == "code-leak"][0]
    assert leak["host"] == "acme/app" and leak["severity"] == "high"
    assert all(a == "Bearer t0k" for _, a, _ in SEEN)
    assert any("text-match" in (acc or "") for p, _, acc in SEEN if p.startswith("/search"))


def _kw(tmp_path):
    p = tmp_path / "kw.txt"
    p.write_text("password\n")
    return p
