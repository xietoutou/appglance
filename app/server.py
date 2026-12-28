"""AppGlance web server: JSON API, static files and the login."""
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import signal
import string
import sys
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import checks
import db
import discover
import monitor
import notify

VERSION = "1.0.0"
HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "static")
LOGIN_DIR = os.environ.get("APPGLANCE_LOGIN", "/login")
PASSWORD_FILE = os.path.join(LOGIN_DIR, "admin-password.txt")
RESET_MARKER = os.path.join(LOGIN_DIR, "reset-password")
PORT = int(os.environ.get("APPGLANCE_PORT", "8080"))
COOKIE = "appglance_session"
SESSION_DAYS = 30
MAX_BODY = 1024 * 1024

scheduler = monitor.Scheduler()
_fail_lock = threading.Lock()
_failures = {}

HOST_RE = re.compile(r"^[A-Za-z0-9._:\-\[\]]{0,253}$")
EXPECT_RE = re.compile(r"^\s*\d{3}(\s*-\s*\d{3})?(\s*,\s*\d{3}(\s*-\s*\d{3})?)*\s*$")


# ---------------------------------------------------------------- passwords

def hash_password(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt$%s$%s" % (salt.hex(), dk.hex())


def verify_password(pw, stored):
    try:
        _, salt, dk = stored.split("$")
        test = hashlib.scrypt(pw.encode("utf-8"), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1, dklen=32)
        return hmac.compare_digest(test.hex(), dk)
    except (ValueError, TypeError):
        return False


def new_password(n=20):
    alphabet = string.ascii_letters + string.digits
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(n))
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw):
            return pw


def write_password_file(text):
    os.makedirs(LOGIN_DIR, exist_ok=True)
    tmp = PASSWORD_FILE + ".tmp"
    old = os.umask(0o022)
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, PASSWORD_FILE)
    finally:
        os.umask(old)


def password_file_text(pw):
    return ("AppGlance administrator\n"
            "Username: admin\n"
            "Password: %s\n\n"
            "Change it in AppGlance under Settings > Password.\n"
            "Forgot it? Create an empty file named reset-password in this folder\n"
            "and restart AppGlance: a new password is written here.\n" % pw)


def setup_password():
    reset = os.path.exists(RESET_MARKER)
    if db.get_setting("admin_hash", "") and not reset:
        return
    pw = new_password()
    db.set_setting("admin_hash", hash_password(pw))
    db.run("DELETE FROM sessions")
    write_password_file(password_file_text(pw))
    if reset:
        try:
            os.remove(RESET_MARKER)
        except OSError:
            pass
        print("AppGlance: administrator password reset, new password written to the login folder", flush=True)
    else:
        print("AppGlance: administrator password written to the login folder", flush=True)


# ---------------------------------------------------------------- validation

class Bad(Exception):
    pass


def _int(v, lo, hi, name):
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise Bad("%s must be a number" % name)
    if not lo <= n <= hi:
        raise Bad("%s must be between %d and %d" % (name, lo, hi))
    return n


def clean_monitor(d, partial=False, base=None):
    m = dict(base or {})
    s = db.all_settings()

    def has(k):
        return k in d or not partial

    if has("name"):
        name = str(d.get("name", "")).strip()
        if not name or len(name) > 80:
            raise Bad("name: 1 to 80 characters")
        m["name"] = name
    if has("kind"):
        kind = d.get("kind", "http")
        if kind not in ("http", "tcp"):
            raise Bad("type must be http or tcp")
        m["kind"] = kind
    if has("host"):
        host = str(d.get("host", "") or "").strip()
        if not HOST_RE.match(host):
            raise Bad("host: letters, digits, dots, dashes or an IP address")
        m["host"] = host
    if has("port"):
        m["port"] = _int(d.get("port"), 1, 65535, "port")
    if has("scheme"):
        sch = d.get("scheme", "http") or "http"
        if sch not in ("http", "https"):
            raise Bad("protocol must be http or https")
        m["scheme"] = sch
    if has("path"):
        path = str(d.get("path", "/") or "/").strip()
        if not path.startswith("/") or len(path) > 300 or any(ch in path for ch in "\r\n "):
            raise Bad("path must start with / and contain no spaces")
        m["path"] = path
    if has("expect"):
        exp = str(d.get("expect", "") or "").strip() or "200-399"
        if not EXPECT_RE.match(exp):
            raise Bad("expected status: for example 200-399 or 200,401")
        m["expect"] = exp
    if has("keyword"):
        kw = str(d.get("keyword", "") or "")
        if len(kw) > 200:
            raise Bad("keyword: at most 200 characters")
        m["keyword"] = kw
    if has("verify_tls"):
        m["verify_tls"] = 1 if d.get("verify_tls") else 0
    if has("interval"):
        m["interval"] = _int(d.get("interval") or s["interval"], 20, 86400, "interval")
    if has("timeout"):
        m["timeout"] = _int(d.get("timeout") or s["timeout"], 1, 60, "timeout")
    if has("failures"):
        m["failures"] = _int(d.get("failures") or s["failures"], 1, 20, "failures")
    if has("group_name"):
        g = str(d.get("group_name", "") or "").strip()
        if len(g) > 40:
            raise Bad("group: at most 40 characters")
        m["group_name"] = g
    if has("public"):
        m["public"] = 1 if d.get("public") else 0
    if has("enabled"):
        m["enabled"] = 0 if d.get("enabled") is False or d.get("enabled") == 0 else 1
    return m


MON_FIELDS = ["name", "kind", "host", "port", "scheme", "path", "expect", "keyword", "verify_tls",
              "interval", "timeout", "failures", "group_name", "public", "enabled"]


def insert_monitor(m, source="manual", catalog_id=""):
    m = dict(m)
    m.setdefault("enabled", 1)
    m.setdefault("public", 0)
    sort = (db.q1("SELECT COALESCE(MAX(sort), 0) + 1 AS n FROM monitors") or {"n": 1})["n"]
    cols = MON_FIELDS + ["source", "catalog_id", "created", "sort", "status"]
    vals = [m.get(c) for c in MON_FIELDS] + [source, catalog_id, int(time.time()), sort,
                                              "unknown" if m.get("enabled", 1) else "paused"]
    return db.run("INSERT INTO monitors (%s) VALUES (%s)" % (", ".join(cols), ", ".join("?" * len(cols))), vals)


def monitor_out(m, st):
    out = {k: m[k] for k in ("id", "name", "kind", "host", "port", "scheme", "path", "expect", "keyword",
                             "verify_tls", "interval", "timeout", "failures", "enabled", "public",
                             "muted_until", "group_name", "sort", "source", "catalog_id", "status",
                             "status_since", "last_check", "last_latency", "last_code", "last_error",
                             "cert_expires")}
    cat = discover.CATALOG.get(m["port"]) if not m["host"] and m["catalog_id"] else None
    out["docs"] = cat.get("docs", "") if cat else ""
    out.update(st.get(m["id"], {}))
    return out


# ---------------------------------------------------------------- handler

class Handler(BaseHTTPRequestHandler):
    server_version = "AppGlance"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    # ---- helpers
    def client_ip(self):
        return self.client_address[0]

    def send_json(self, data, status=200, headers=None):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.common_headers()
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def common_headers(self):
        self.send_header("X-AppGlance", VERSION)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self'; "
                         "script-src 'self'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'")

    def error(self, status, message):
        self.send_json({"error": message}, status)

    def read_body(self):
        """Read the whole body before anything else, so a keep-alive
        connection never sees leftover bytes as the next request."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n > MAX_BODY:
            self.close_connection = True
            raise Bad("request too large")
        self.body = self.rfile.read(n) if n > 0 else b""

    def read_json(self):
        raw = self.body
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except ValueError:
            raise Bad("invalid JSON")
        if not isinstance(data, (dict, list)):
            raise Bad("invalid JSON")
        return data

    def session_token(self):
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
        except Exception:
            return None
        return c[COOKIE].value if COOKIE in c else None

    def authed(self):
        tok = self.session_token()
        if not tok:
            return False
        h = hashlib.sha256(tok.encode()).hexdigest()
        row = db.q1("SELECT expires FROM sessions WHERE token_hash = ?", (h,))
        return bool(row and row["expires"] > time.time())

    def serve_file(self, path, cache=True):
        full = os.path.realpath(os.path.join(STATIC, path))
        if not full.startswith(os.path.realpath(STATIC) + os.sep) or not os.path.isfile(full):
            return self.error(404, "not found")
        with open(full, "rb") as f:
            body = f.read()
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",):
            ctype += "; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=300" if cache else "no-cache")
        self.common_headers()
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    # ---- dispatch
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_PUT(self):
        self.route("PUT")

    def do_DELETE(self):
        self.route("DELETE")

    def route(self, method):
        url = urlparse(self.path)
        path = url.path
        self.query = parse_qs(url.query)
        self.body = b""
        try:
            self.read_body()
            if method in ("GET",) and not path.startswith("/api/"):
                return self.static_route(path)
            if path == "/api/health":
                return self.send_json({"ok": True, "version": VERSION})
            if path.startswith("/api/public/"):
                return self.public_api(path[len("/api/public/"):])
            if method != "GET":
                # Browsers cannot add this header to a cross-site form post.
                if self.headers.get("X-Requested-With") != "AppGlance":
                    return self.error(403, "missing request header")
            if path == "/api/login" and method == "POST":
                return self.login()
            if not self.authed():
                return self.error(401, "login required")
            return self.api(method, path)
        except (Bad, notify.NotifyError) as e:
            return self.error(400, str(e))
        except BrokenPipeError:
            return
        except Exception as e:
            db.add_event("error", "%s %s: %s" % (method, path, str(e)[:200]))
            return self.error(500, "internal error")

    def static_route(self, path):
        if path in ("/", "/index.html"):
            return self.serve_file("index.html", cache=False)
        if path.startswith("/s/"):
            return self.serve_file("status.html", cache=False)
        if path.startswith("/static/"):
            return self.serve_file(path[len("/static/"):])
        if path == "/favicon.svg":
            return self.serve_file("icon.svg")
        return self.error(404, "not found")

    # ---- login
    def login(self):
        ip = self.client_ip()
        now = time.time()
        with _fail_lock:
            recent = [t for t in _failures.get(ip, []) if now - t < 300]
            _failures[ip] = recent
            if len(recent) >= 8:
                return self.error(429, "too many attempts, wait a few minutes")
        d = self.read_json()
        user = str(d.get("username", "")).strip()
        pw = str(d.get("password", ""))
        if user != "admin" or not verify_password(pw, db.get_setting("admin_hash", "")):
            with _fail_lock:
                _failures.setdefault(ip, []).append(now)
            time.sleep(0.5)
            return self.error(401, "wrong username or password")
        with _fail_lock:
            _failures.pop(ip, None)
        tok = secrets.token_urlsafe(32)
        exp = int(now) + SESSION_DAYS * 86400
        db.run("INSERT INTO sessions (token_hash, created, expires) VALUES (?, ?, ?)",
               (hashlib.sha256(tok.encode()).hexdigest(), int(now), exp))
        cookie = "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict" % (COOKIE, tok, SESSION_DAYS * 86400)
        return self.send_json({"ok": True}, headers={"Set-Cookie": cookie})

    def logout(self):
        tok = self.session_token()
        if tok:
            db.run("DELETE FROM sessions WHERE token_hash = ?", (hashlib.sha256(tok.encode()).hexdigest(),))
        return self.send_json({"ok": True}, headers={
            "Set-Cookie": "%s=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" % COOKIE})

    # ---- public status page
    def public_api(self, token):
        want = db.get_setting("public_token", "")
        if db.get_setting("public_enabled", "0") != "1" or not want or not hmac.compare_digest(token, want):
            return self.error(404, "not found")
        st = monitor.stats()
        items = []
        for m in db.q("SELECT * FROM monitors WHERE public = 1 ORDER BY group_name, sort, id"):
            s = st.get(m["id"], {})
            items.append({"name": m["name"], "group": m["group_name"],
                          "status": m["status"] if m["enabled"] else "paused",
                          "since": m["status_since"], "uptime_24h": s.get("uptime_24h"),
                          "uptime_30d": s.get("uptime_30d"), "bars": s.get("bars")})
        return self.send_json({"title": db.get_setting("public_title", "Service status"),
                               "updated": int(time.time()), "monitors": items})

    # ---- authenticated API
    def api(self, method, path):
        parts = [p for p in path.split("/") if p][1:]  # drop "api"
        if parts == ["logout"] and method == "POST":
            return self.logout()
        if parts == ["state"] and method == "GET":
            return self.state()
        if parts and parts[0] == "monitors":
            return self.monitors_api(method, parts[1:])
        if parts and parts[0] == "discover":
            return self.discover_api(method, parts[1:])
        if parts and parts[0] == "channels":
            return self.channels_api(method, parts[1:])
        if parts == ["settings"]:
            return self.settings_api(method)
        if parts == ["password"] and method == "POST":
            return self.change_password()
        if parts == ["events"] and method == "GET":
            rows = db.q("SELECT e.*, m.name AS monitor FROM events e LEFT JOIN monitors m ON m.id = e.monitor_id "
                        "ORDER BY e.id DESC LIMIT 200")
            return self.send_json({"events": rows})
        if parts == ["export"] and method == "GET":
            return self.export()
        if parts == ["import"] and method == "POST":
            return self.import_config()
        if parts == ["public", "token"] and method == "POST":
            db.set_setting("public_token", secrets.token_urlsafe(18))
            return self.send_json({"public_token": db.get_setting("public_token")})
        return self.error(404, "not found")

    def state(self):
        st = monitor.stats()
        mons = [monitor_out(m, st) for m in db.q("SELECT * FROM monitors ORDER BY sort, id")]
        s = db.all_settings()
        return self.send_json({
            "version": VERSION,
            "now": int(time.time()),
            "nas_host": checks.nas_host(),
            "nas_host_auto": not s.get("nas_host"),
            "monitors": mons,
            "channels": db.q1("SELECT COUNT(*) AS n FROM channels WHERE enabled = 1")["n"],
            "open_incidents": db.q1("SELECT COUNT(*) AS n FROM incidents WHERE ended IS NULL")["n"],
            "language": s.get("language", ""),
        })

    def monitors_api(self, method, rest):
        if not rest:
            if method == "POST":
                m = clean_monitor(self.read_json())
                mid = insert_monitor(m)
                threading.Thread(target=scheduler.check_now, args=(mid,), daemon=True).start()
                return self.send_json({"id": mid}, 201)
            return self.error(405, "method not allowed")
        if rest == ["order"] and method == "POST":
            ids = self.read_json().get("ids", [])
            db.many([("UPDATE monitors SET sort = ? WHERE id = ?", (i, int(mid))) for i, mid in enumerate(ids)])
            return self.send_json({"ok": True})
        try:
            mid = int(rest[0])
        except ValueError:
            return self.error(404, "not found")
        mon = db.q1("SELECT * FROM monitors WHERE id = ?", (mid,))
        if not mon:
            return self.error(404, "not found")
        action = rest[1] if len(rest) > 1 else ""
        if not action:
            if method == "GET":
                return self.send_json(monitor_out(mon, monitor.stats()))
            if method == "PUT":
                m = clean_monitor(self.read_json(), partial=True, base={k: mon[k] for k in MON_FIELDS})
                sets = ", ".join("%s = ?" % k for k in MON_FIELDS)
                vals = [m[k] for k in MON_FIELDS]
                extra = ""
                if not m["enabled"]:
                    extra = ", status = 'paused', fail_count = 0"
                elif mon["status"] == "paused":
                    extra = ", status = 'unknown', last_check = 0, fail_count = 0"
                db.run("UPDATE monitors SET %s%s WHERE id = ?" % (sets, extra), vals + [mid])
                return self.send_json({"ok": True})
            if method == "DELETE":
                db.many([("DELETE FROM monitors WHERE id = ?", (mid,)),
                         ("DELETE FROM checks WHERE monitor_id = ?", (mid,)),
                         ("DELETE FROM hourly WHERE monitor_id = ?", (mid,)),
                         ("DELETE FROM incidents WHERE monitor_id = ?", (mid,)),
                         ("DELETE FROM settings WHERE key = ?", ("cert_warned_%d" % mid,))])
                return self.send_json({"ok": True})
        if action == "history" and method == "GET":
            rng = (self.query.get("range") or ["24h"])[0]
            if rng not in ("24h", "7d", "30d"):
                rng = "24h"
            return self.send_json({"range": rng, "points": monitor.history(mid, rng)})
        if action == "incidents" and method == "GET":
            return self.send_json({"incidents": db.q(
                "SELECT * FROM incidents WHERE monitor_id = ? ORDER BY started DESC LIMIT 50", (mid,))})
        if action == "check" and method == "POST":
            if not mon["enabled"]:
                return self.error(409, "this monitor is paused")
            res = scheduler.check_now(mid)
            if res == "busy":
                return self.send_json({"busy": True})
            return self.send_json({"result": res, "monitor": monitor_out(
                db.q1("SELECT * FROM monitors WHERE id = ?", (mid,)), monitor.stats())})
        if action == "mute" and method == "POST":
            hours = _int(self.read_json().get("hours", 0), 0, 24 * 30, "hours")
            until = int(time.time()) + hours * 3600 if hours else 0
            db.run("UPDATE monitors SET muted_until = ? WHERE id = ?", (until, mid))
            return self.send_json({"muted_until": until})
        return self.error(404, "not found")

    def discover_api(self, method, rest):
        if not rest and method == "GET":
            st = discover.state()
            watched = discover.monitored_ports(st.get("host") or checks.nas_host())
            ignored = {r["port"] for r in db.q("SELECT port FROM seen_ports WHERE ignored = 1")}
            for r in st["results"]:
                r["monitored"] = r["port"] in watched
                r["ignored"] = r["port"] in ignored
            st["nas_host"] = checks.nas_host()
            st["catalog_size"] = len({a["id"] for a in discover.CATALOG.values()})
            return self.send_json(st)
        if not rest and method == "POST":
            started = discover.start_background()
            return self.send_json({"started": started}, 202)
        if rest == ["add"] and method == "POST":
            items = self.read_json().get("ports", [])
            st = discover.state()
            by_port = {r["port"]: r for r in st["results"]}
            watched = discover.monitored_ports(st.get("host") or checks.nas_host())
            added = []
            for p in items:
                r = by_port.get(int(p))
                if not r or r["port"] in watched:
                    continue
                d = discover.monitor_from_result(r)
                m = clean_monitor(d)
                mid = insert_monitor(m, "discovered", d["catalog_id"])
                added.append(mid)
                watched.add(r["port"])
            for mid in added:
                threading.Thread(target=scheduler.check_now, args=(mid,), daemon=True).start()
            return self.send_json({"added": added})
        if rest == ["ignore"] and method == "POST":
            d = self.read_json()
            port = _int(d.get("port"), 1, 65535, "port")
            db.run("INSERT INTO seen_ports (port, first_seen, last_seen, ignored) VALUES (?, ?, ?, ?) "
                   "ON CONFLICT(port) DO UPDATE SET ignored = excluded.ignored",
                   (port, int(time.time()), int(time.time()), 1 if d.get("ignored", True) else 0))
            return self.send_json({"ok": True})
        return self.error(404, "not found")

    def channels_api(self, method, rest):
        if not rest:
            if method == "GET":
                rows = db.q("SELECT * FROM channels ORDER BY id")
                out = []
                for r in rows:
                    cfg = db.channel_config(r)
                    r["config"] = notify.public_config(r["kind"], cfg)
                    out.append(r)
                return self.send_json({"channels": out, "kinds": {k: [f[0] for f in v] for k, v in notify.KINDS.items()}})
            if method == "POST":
                d = self.read_json()
                kind = d.get("kind")
                cfg = notify.validate(kind, d.get("config") or {}) if kind in notify.KINDS else None
                if cfg is None:
                    raise Bad("unknown channel type")
                name = str(d.get("name") or kind).strip()[:60]
                cid = db.run("INSERT INTO channels (kind, name, config, enabled, on_down, on_up, on_new_app, on_cert, created) "
                             "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                             (kind, name, json.dumps(cfg), 1, *self._flags(d), int(time.time())))
                return self.send_json({"id": cid}, 201)
            return self.error(405, "method not allowed")
        try:
            cid = int(rest[0])
        except ValueError:
            return self.error(404, "not found")
        ch = db.q1("SELECT * FROM channels WHERE id = ?", (cid,))
        if not ch:
            return self.error(404, "not found")
        action = rest[1] if len(rest) > 1 else ""
        if not action and method == "PUT":
            d = self.read_json()
            old = db.channel_config(ch)
            new = notify.merge_secrets(ch["kind"], dict(d.get("config") or {}), old)
            cfg = notify.validate(ch["kind"], new)
            name = str(d.get("name") or ch["name"]).strip()[:60]
            enabled = 1 if d.get("enabled", True) else 0
            db.run("UPDATE channels SET name = ?, config = ?, enabled = ?, on_down = ?, on_up = ?, "
                   "on_new_app = ?, on_cert = ? WHERE id = ?",
                   (name, json.dumps(cfg), enabled, *self._flags(d), cid))
            return self.send_json({"ok": True})
        if not action and method == "DELETE":
            db.run("DELETE FROM channels WHERE id = ?", (cid,))
            return self.send_json({"ok": True})
        if action == "test" and method == "POST":
            try:
                monitor.test_channel(ch)
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)[:300]})
            return self.send_json({"ok": True})
        return self.error(404, "not found")

    @staticmethod
    def _flags(d):
        return tuple(1 if d.get(k, True) else 0 for k in ("on_down", "on_up", "on_new_app", "on_cert"))

    SETTING_RULES = {
        "nas_host": lambda v: v if HOST_RE.match(v) else None,
        "interval": lambda v: v if v.isdigit() and 20 <= int(v) <= 86400 else None,
        "timeout": lambda v: v if v.isdigit() and 1 <= int(v) <= 60 else None,
        "failures": lambda v: v if v.isdigit() and 1 <= int(v) <= 20 else None,
        "retention_days": lambda v: v if v.isdigit() and 7 <= int(v) <= 400 else None,
        "public_enabled": lambda v: v if v in ("0", "1") else None,
        "public_title": lambda v: v if len(v) <= 80 else None,
        "watch_new_apps": lambda v: v if v in ("0", "1") else None,
        "watch_hour": lambda v: v if v.isdigit() and 0 <= int(v) <= 23 else None,
        "cert_warn_days": lambda v: v if v.isdigit() and 0 <= int(v) <= 90 else None,
        "timezone": lambda v: v if re.match(r"^[A-Za-z0-9_+\-/]{0,60}$", v) else None,
        "language": lambda v: v if v in ("", "en", "zh-CN", "zh-TW") else None,
    }

    def settings_api(self, method):
        if method == "GET":
            s = db.all_settings()
            out = {k: s.get(k, "") for k in self.SETTING_RULES}
            out["public_token"] = s.get("public_token", "")
            out["detected_gateway"] = checks.default_gateway()
            out["env_timezone"] = os.environ.get("TZ", "")
            return self.send_json(out)
        if method == "PUT":
            d = self.read_json()
            changes = {}
            for k, v in d.items():
                if k not in self.SETTING_RULES:
                    continue
                v = str(v).strip()
                ok = self.SETTING_RULES[k](v)
                if ok is None:
                    raise Bad("invalid value for %s" % k)
                changes[k] = ok
            for k, v in changes.items():
                db.set_setting(k, v)
            if changes.get("public_enabled") == "1" and not db.get_setting("public_token"):
                db.set_setting("public_token", secrets.token_urlsafe(18))
            return self.send_json({"ok": True})
        return self.error(405, "method not allowed")

    def change_password(self):
        d = self.read_json()
        if not verify_password(str(d.get("current", "")), db.get_setting("admin_hash", "")):
            time.sleep(0.5)
            raise Bad("the current password is wrong")
        new = str(d.get("new", ""))
        if len(new) < 10 or len(new) > 128:
            raise Bad("the new password needs 10 to 128 characters")
        db.set_setting("admin_hash", hash_password(new))
        keep = self.session_token()
        keep_hash = hashlib.sha256(keep.encode()).hexdigest() if keep else ""
        db.run("DELETE FROM sessions WHERE token_hash != ?", (keep_hash,))
        write_password_file(
            "AppGlance administrator\nUsername: admin\n\n"
            "The password was changed in the web interface on %s.\n"
            "Forgot it? Create an empty file named reset-password in this folder\n"
            "and restart AppGlance: a new password is written here.\n" % monitor.fmt_time(time.time()))
        return self.send_json({"ok": True})

    def export(self):
        mons = [{k: m[k] for k in MON_FIELDS + ["catalog_id", "source"]}
                for m in db.q("SELECT * FROM monitors ORDER BY sort, id")]
        chans = []
        for c in db.q("SELECT * FROM channels ORDER BY id"):
            chans.append({"kind": c["kind"], "name": c["name"], "config": db.channel_config(c),
                          "enabled": c["enabled"], "on_down": c["on_down"], "on_up": c["on_up"],
                          "on_new_app": c["on_new_app"], "on_cert": c["on_cert"]})
        s = db.all_settings()
        data = {"appglance": VERSION, "exported": int(time.time()), "monitors": mons, "channels": chans,
                "settings": {k: s.get(k, "") for k in self.SETTING_RULES}}
        body = json.dumps(data, ensure_ascii=False, indent=1).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="appglance-backup.json"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.common_headers()
        self.end_headers()
        self.wfile.write(body)

    def import_config(self):
        d = self.read_json()
        if not isinstance(d, dict) or "monitors" not in d:
            raise Bad("this is not an AppGlance backup file")
        existing = {(m["host"], m["port"], m["kind"], m["path"]) for m in db.q("SELECT * FROM monitors")}
        added_m = 0
        for raw in d.get("monitors", [])[:500]:
            m = clean_monitor(raw)
            key = (m["host"], m["port"], m["kind"], m["path"])
            if key in existing:
                continue
            insert_monitor(m, raw.get("source") if raw.get("source") in ("manual", "discovered") else "manual",
                           str(raw.get("catalog_id", ""))[:80])
            existing.add(key)
            added_m += 1
        added_c = 0
        for raw in d.get("channels", [])[:50]:
            kind = raw.get("kind")
            if kind not in notify.KINDS:
                continue
            try:
                cfg = notify.validate(kind, raw.get("config") or {})
            except notify.NotifyError:
                continue
            db.run("INSERT INTO channels (kind, name, config, enabled, on_down, on_up, on_new_app, on_cert, created) "
                   "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (kind, str(raw.get("name") or kind)[:60], json.dumps(cfg), 1 if raw.get("enabled", 1) else 0,
                    *self._flags(raw), int(time.time())))
            added_c += 1
        for k, v in (d.get("settings") or {}).items():
            if k in self.SETTING_RULES and self.SETTING_RULES[k](str(v)) is not None:
                db.set_setting(k, str(v))
        return self.send_json({"monitors": added_m, "channels": added_c})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def first_start_discovery():
    """On the very first start, find the installed apps and watch them."""
    if db.get_setting("first_discovery_done", "0") == "1":
        return
    results = discover.run_discovery() or []
    for r in results:
        if r.get("kind") != "http" or r.get("monitored"):
            continue
        try:
            insert_monitor(clean_monitor(discover.monitor_from_result(r)), "discovered", r.get("catalog_id", ""))
        except Bad:
            continue
    db.set_setting("first_discovery_done", "1")
    db.add_event("discover", "first start: %d apps found and watched" % len([r for r in results if r.get("kind") == "http"]))


def main():
    db.init()
    setup_password()
    httpd = Server(("0.0.0.0", PORT), Handler)

    def stop(*_):
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    scheduler.start()
    threading.Thread(target=first_start_discovery, daemon=True, name="first-discovery").start()
    print("AppGlance %s listening on port %d, NAS address %s" % (VERSION, PORT, checks.nas_host()), flush=True)
    httpd.serve_forever()
    scheduler.stop.set()
    print("AppGlance stopped", flush=True)
    sys.exit(0)


if __name__ == "__main__":
    main()
