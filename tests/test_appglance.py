"""Tests for AppGlance. Run from the repository root:  python -m unittest -v"""
import http.server
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="appglance-test-")
os.environ["APPGLANCE_DATA"] = os.path.join(TMP, "data")
os.environ["APPGLANCE_LOGIN"] = os.path.join(TMP, "login")
sys.path.insert(0, os.path.join(ROOT, "app"))

import checks  # noqa: E402
import db  # noqa: E402
import discover  # noqa: E402
import monitor  # noqa: E402
import notify  # noqa: E402
import server  # noqa: E402

db.init()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/missing":
            self.send_response(404)
            self.end_headers()
            return
        body = b"<html><head><title>Demo App | Dashboard</title></head><body>hello world</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Hook(http.server.BaseHTTPRequestHandler):
    received = []

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        Hook.received.append(json.loads(self.rfile.read(n)))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


def serve(handler):
    port = free_port()
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, port


class UnitTests(unittest.TestCase):
    def test_expect(self):
        self.assertEqual(checks.parse_expect("200-399, 401"), [(200, 399), (401, 401)])
        self.assertTrue(checks.code_ok(302, "200-399"))
        self.assertFalse(checks.code_ok(404, "200-399"))
        self.assertTrue(checks.code_ok(401, "200-399,401"))
        self.assertEqual(checks.parse_expect(""), [(200, 399)])

    def test_title(self):
        self.assertEqual(checks.page_title(b"<title>\n  A &amp; B </title>"), "A & B")
        self.assertEqual(checks.page_title(b"<html></html>"), "")

    def test_name_from_title(self):
        self.assertEqual(discover._name_from_title("Dashboard | Jellyfin"), "Jellyfin")
        self.assertEqual(discover._name_from_title("Gitea - Git with a cup of tea"), "Gitea")
        self.assertEqual(discover._name_from_title(""), "")

    def test_catalog(self):
        self.assertGreater(len(discover.CATALOG), 100)
        for port, app in discover.CATALOG.items():
            self.assertTrue(8000 <= port <= 19999, port)
            self.assertTrue(app["name"])

    def test_password(self):
        h = server.hash_password("correct horse battery")
        self.assertTrue(server.verify_password("correct horse battery", h))
        self.assertFalse(server.verify_password("wrong", h))
        pw = server.new_password()
        self.assertEqual(len(pw), 20)
        self.assertTrue(any(c.isupper() for c in pw) and any(c.islower() for c in pw) and any(c.isdigit() for c in pw))

    def test_monitor_validation(self):
        m = server.clean_monitor({"name": "x", "kind": "http", "port": 8080, "path": "/health"})
        self.assertEqual(m["port"], 8080)
        for bad in ({"name": "", "port": 1}, {"name": "x", "port": 70000}, {"name": "x", "port": 80, "kind": "icmp"},
                    {"name": "x", "port": 80, "path": "no-slash"}, {"name": "x", "port": 80, "expect": "abc"},
                    {"name": "x", "port": 80, "host": "bad host"}, {"name": "x", "port": 80, "interval": 5}):
            with self.assertRaises(server.Bad, msg=bad):
                server.clean_monitor(bad)

    def test_channel_secrets(self):
        cfg = notify.validate("telegram", {"bot_token": "123:abc", "chat_id": "42"})
        pub = notify.public_config("telegram", cfg)
        self.assertNotIn("123:abc", json.dumps(pub))
        self.assertEqual(pub["chat_id"], "42")
        merged = notify.merge_secrets("telegram", dict(pub), cfg)
        self.assertEqual(merged["bot_token"], "123:abc")
        with self.assertRaises(notify.NotifyError):
            notify.validate("telegram", {"chat_id": "42"})
        with self.assertRaises(notify.NotifyError):
            notify.validate("email", {"host": "h", "port": "25", "security": "rot13", "sender": "a@b", "to": "c@d"})

    def test_duration(self):
        db.set_setting("language", "en")
        self.assertEqual(monitor.fmt_duration(3725), "1 h 2 min")
        db.set_setting("language", "zh-CN")
        self.assertEqual(monitor.fmt_duration(90), "1分30秒")
        db.set_setting("language", "")


class CheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd, cls.port = serve(Target)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def mon(self, **kw):
        m = {"kind": "http", "host": "127.0.0.1", "port": self.port, "scheme": "http", "path": "/",
             "expect": "200-399", "keyword": "", "verify_tls": 0, "timeout": 3}
        m.update(kw)
        return m

    def test_http_up(self):
        r = checks.run_check(self.mon())
        self.assertTrue(r["up"])
        self.assertEqual(r["code"], 200)

    def test_keyword(self):
        self.assertTrue(checks.run_check(self.mon(keyword="hello"))["up"])
        r = checks.run_check(self.mon(keyword="absent"))
        self.assertFalse(r["up"])
        self.assertEqual(r["error"], "keyword not found")

    def test_status(self):
        r = checks.run_check(self.mon(path="/missing"))
        self.assertFalse(r["up"])
        self.assertEqual(r["error"], "HTTP 404")
        self.assertTrue(checks.run_check(self.mon(path="/missing", expect="200-499"))["up"])

    def test_tcp_and_refused(self):
        self.assertTrue(checks.run_check(self.mon(kind="tcp"))["up"])
        r = checks.run_check(self.mon(port=free_port()))
        self.assertFalse(r["up"])
        self.assertEqual(r["error"], "connection refused")

    def test_fingerprint(self):
        info = discover.fingerprint("127.0.0.1", self.port)
        self.assertEqual(info["kind"], "http")
        self.assertEqual(info["title"], "Demo App | Dashboard")
        self.assertEqual(info["name"], "Demo App")


class ApiTests(unittest.TestCase):
    """Runs the real server on a free port and talks to it over HTTP."""

    @classmethod
    def setUpClass(cls):
        db.set_setting("first_discovery_done", "1")
        server.setup_password()
        with open(server.PASSWORD_FILE) as f:
            cls.password = [l.split(": ", 1)[1].strip() for l in f if l.startswith("Password:")][0]
        cls.port = free_port()
        cls.httpd = server.Server(("127.0.0.1", cls.port), server.Handler)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.target, cls.tport = serve(Target)
        cls.hook, cls.hport = serve(Hook)
        cls.cookie = None

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.target.shutdown()
        cls.hook.shutdown()

    def call(self, method, path, body=None, header=True, cookie=True):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.port, path), data=data, method=method)
        if header:
            req.add_header("X-Requested-With", "AppGlance")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if cookie and ApiTests.cookie:
            req.add_header("Cookie", ApiTests.cookie)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                sc = r.headers.get("Set-Cookie")
                if sc:
                    ApiTests.cookie = sc.split(";")[0]
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def login(self):
        if not ApiTests.cookie:
            st, _ = self.call("POST", "/api/login", {"username": "admin", "password": self.password})
            self.assertEqual(st, 200)

    def test_1_auth(self):
        self.assertEqual(self.call("GET", "/api/state", cookie=False)[0], 401)
        self.assertEqual(self.call("POST", "/api/login", {"username": "admin", "password": self.password}, header=False)[0], 403)
        self.assertEqual(self.call("POST", "/api/login", {"username": "admin", "password": "nope"}, cookie=False)[0], 401)
        self.login()
        self.assertEqual(self.call("GET", "/api/state")[0], 200)

    def test_2_monitor_flow(self):
        self.login()
        st, j = self.call("POST", "/api/monitors", {"name": "Demo", "host": "127.0.0.1", "port": self.tport})
        self.assertEqual(st, 201)
        mid = j["id"]
        st, j = self.call("POST", "/api/channels", {"kind": "webhook", "name": "hook",
                                                    "config": {"url": "http://127.0.0.1:%d/" % self.hport}})
        self.assertEqual(st, 201)
        self.assertTrue(self.call("POST", "/api/channels/%d/test" % j["id"], {})[1]["ok"])
        # Point the check at a closed port: it must go down and alert once.
        dead = free_port()
        self.call("PUT", "/api/monitors/%d" % mid, {"port": dead, "failures": 1})
        st, j = self.call("POST", "/api/monitors/%d/check" % mid, {})
        self.assertEqual(j["monitor"]["status"], "down")
        self.call("PUT", "/api/monitors/%d" % mid, {"port": self.tport})
        st, j = self.call("POST", "/api/monitors/%d/check" % mid, {})
        self.assertEqual(j["monitor"]["status"], "up")
        time.sleep(1)
        events = [r.get("event") for r in Hook.received]
        self.assertEqual(events, ["test", "down", "up"])
        inc = self.call("GET", "/api/monitors/%d/incidents" % mid)[1]["incidents"]
        self.assertEqual(len(inc), 1)
        self.assertIsNotNone(inc[0]["ended"])
        self.assertGreaterEqual(len(self.call("GET", "/api/monitors/%d/history?range=24h" % mid)[1]["points"]), 2)

    def test_3_public_page(self):
        self.login()
        self.call("PUT", "/api/settings", {"public_enabled": "1"})
        tok = self.call("GET", "/api/settings")[1]["public_token"]
        self.assertTrue(tok)
        self.assertEqual(self.call("GET", "/api/public/wrong", cookie=False)[0], 404)
        st, j = self.call("GET", "/api/public/" + tok, cookie=False)
        self.assertEqual(st, 200)
        self.assertNotIn("127.0.0.1", json.dumps(j))

    def test_4_export_import(self):
        self.login()
        req = urllib.request.Request("http://127.0.0.1:%d/api/export" % self.port, headers={"Cookie": ApiTests.cookie})
        with urllib.request.urlopen(req) as r:
            backup = json.loads(r.read())
        self.assertIn("monitors", backup)
        st, j = self.call("POST", "/api/import", backup)
        self.assertEqual(j["monitors"], 0)          # duplicates are skipped
        self.assertEqual(self.call("POST", "/api/import", {"x": 1})[0], 400)

    def test_5_password_change(self):
        self.login()
        self.assertEqual(self.call("POST", "/api/password", {"current": "bad", "new": "x" * 12})[0], 400)
        self.assertEqual(self.call("POST", "/api/password", {"current": self.password, "new": "short"})[0], 400)
        self.assertEqual(self.call("POST", "/api/password", {"current": self.password, "new": "a-new-long-password"})[0], 200)
        with open(server.PASSWORD_FILE) as f:
            self.assertNotIn("a-new-long-password", f.read())
        ApiTests.password = "a-new-long-password"


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
