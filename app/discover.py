"""Finds the apps installed on the NAS.

TOS 7 App Center apps publish their web port on the NAS in the range
8000-19999, so a quick TCP scan of that range on the NAS address, followed
by one HTTP request per open port, lists every installed app with a web page.
Nothing outside the NAS is ever scanned automatically.
"""
import asyncio
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import checks
import db

PORT_MIN = 8000
PORT_MAX = 19999
# The TOS desktop itself (default ports), checked in addition to the app range.
SYSTEM_PORTS = {5443: "TOS desktop (HTTPS)", 8181: "TOS desktop"}
CATALOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "catalog.json")

_state_lock = threading.Lock()
_state = {"running": False, "started": 0, "finished": 0, "host": "", "progress": 0,
          "results": [], "error": ""}


def load_catalog():
    try:
        with open(CATALOG_PATH, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    by_port = {}
    for app in data.get("apps", []):
        for i, p in enumerate(app.get("ports", [])):
            entry = dict(app)
            entry["secondary"] = i > 0
            by_port.setdefault(int(p), entry)
    return by_port


CATALOG = load_catalog()


def state():
    with _state_lock:
        return json.loads(json.dumps(_state))


async def _probe(host, port, sem, timeout, found, counter):
    async with sem:
        try:
            fut = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(fut, timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            found.append(port)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            counter[0] += 1
            if counter[0] % 250 == 0:
                with _state_lock:
                    _state["progress"] = int(counter[0] * 100 / (PORT_MAX - PORT_MIN + 1))


async def _scan(host, timeout=0.6, concurrency=400):
    sem = asyncio.Semaphore(concurrency)
    found = []
    counter = [0]
    ports = sorted(set(range(PORT_MIN, PORT_MAX + 1)) | set(SYSTEM_PORTS))
    await asyncio.gather(*[_probe(host, p, sem, timeout, found, counter) for p in ports])
    return sorted(found)


def scan_ports(host):
    return asyncio.run(_scan(host))


def fingerprint(host, port):
    """What answers on this port: scheme, status, page title, catalog match."""
    info = {"port": port, "scheme": "", "code": None, "title": "", "server": "",
            "kind": "tcp", "catalog_id": "", "name": "", "docs": "", "self": False}
    for scheme in ("http", "https"):
        try:
            r = checks.http_get(host, port, scheme, "/", timeout=4, verify=False, max_body=131072)
        except Exception:
            continue
        info["scheme"] = scheme
        info["code"] = r["code"]
        info["kind"] = "http"
        info["server"] = r["headers"].get("server", "")[:60]
        info["title"] = checks.page_title(r["body"])
        if r["headers"].get("x-appglance"):
            info["self"] = True
        if not info["title"] and r["code"] in (301, 302, 303, 307, 308):
            loc = r["headers"].get("location", "")
            info["title"] = ""
            info["redirect"] = loc[:200]
        break
    cat = CATALOG.get(port)
    if port in SYSTEM_PORTS and not cat:
        info["name"] = SYSTEM_PORTS[port]
        info["catalog_id"] = "tos"
    elif cat:
        info["catalog_id"] = cat["id"]
        info["name"] = cat["name"] + (" (%d)" % port if cat.get("secondary") else "")
        info["docs"] = cat.get("docs", "")
        info["category"] = cat.get("category", "")
    else:
        info["name"] = _name_from_title(info["title"]) or ("Port %d" % port)
    return info


def _name_from_title(title):
    if not title:
        return ""
    for sep in (" | ", " - ", " – ", " — ", " · ", " :: "):
        if sep in title:
            parts = [p.strip() for p in title.split(sep) if p.strip()]
            if parts:
                # The brand is usually the shortest end of the title.
                return min((parts[0], parts[-1]), key=len)[:60]
    return title[:60]


def monitored_ports(host):
    rows = db.q("SELECT port, host FROM monitors")
    nas = checks.nas_host()
    return {r["port"] for r in rows if (r["host"] or nas) in (host, "")}


def run_discovery(host=None):
    """Blocking scan. Returns the result list."""
    host = host or checks.nas_host()
    with _state_lock:
        if _state["running"]:
            return None
        _state.update(running=True, started=int(time.time()), finished=0, host=host,
                      progress=0, results=[], error="")
    try:
        ports = scan_ports(host)
        with ThreadPoolExecutor(max_workers=16) as ex:
            results = list(ex.map(lambda p: fingerprint(host, p), ports))
        results = [r for r in results if not r["self"]]
        watched = monitored_ports(host)
        now = int(time.time())
        stmts = []
        for r in results:
            r["monitored"] = r["port"] in watched
            stmts.append(("INSERT INTO seen_ports (port, scheme, title, first_seen, last_seen) "
                          "VALUES (?, ?, ?, ?, ?) ON CONFLICT(port) DO UPDATE SET "
                          "scheme = excluded.scheme, title = excluded.title, last_seen = excluded.last_seen",
                          (r["port"], r["scheme"], r["title"], now, now)))
        if stmts:
            db.many(stmts)
        ignored = {row["port"] for row in db.q("SELECT port FROM seen_ports WHERE ignored = 1")}
        for r in results:
            r["ignored"] = r["port"] in ignored
        with _state_lock:
            _state.update(results=results, progress=100)
        return results
    except Exception as e:  # pragma: no cover - reported to the UI
        with _state_lock:
            _state["error"] = str(e)[:200]
        return []
    finally:
        with _state_lock:
            _state["running"] = False
            _state["finished"] = int(time.time())


def start_background(host=None):
    with _state_lock:
        if _state["running"]:
            return False
    threading.Thread(target=run_discovery, args=(host,), daemon=True, name="discover").start()
    return True


def monitor_from_result(r):
    """Default monitor settings for a discovered port."""
    is_http = r.get("kind") == "http"
    return {
        "name": r.get("name") or "Port %d" % r["port"],
        "kind": "http" if is_http else "tcp",
        "host": "",
        "port": int(r["port"]),
        "scheme": r.get("scheme") or "http",
        "path": "/",
        # Any answer from the app counts as up: login pages often answer 401/403.
        "expect": "200-499" if is_http else "",
        "source": "discovered",
        "catalog_id": r.get("catalog_id", ""),
        "group_name": "NAS apps",
    }
