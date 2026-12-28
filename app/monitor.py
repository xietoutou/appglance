"""Background scheduler: runs checks, keeps statistics, raises incidents,
sends notifications, watches for newly installed apps and prunes history."""
import datetime
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import checks
import db
import discover
import notify

MSG = {
    "en": {
        "down_title": "\U0001F534 {name} is down",
        "down_text": "{name} ({target}) stopped answering at {time}.\nReason: {reason}",
        "up_title": "\U0001F7E2 {name} is back",
        "up_text": "{name} ({target}) is answering again at {time}.\nIt was down for {duration}.",
        "new_title": "New app found on the NAS",
        "new_text": "{count} new service(s) answer on the NAS:\n{list}\nOpen AppGlance to start watching them.",
        "cert_title": "\u26A0 Certificate of {name} expires soon",
        "cert_text": "The HTTPS certificate of {name} ({target}) expires on {date} ({days} days left).",
        "test_title": "AppGlance test message",
        "test_text": "If you can read this, the channel \u201c{name}\u201d works.",
    },
    "zh-CN": {
        "down_title": "\U0001F534 {name} 已离线",
        "down_text": "{name}（{target}）于 {time} 停止响应。\n原因：{reason}",
        "up_title": "\U0001F7E2 {name} 已恢复",
        "up_text": "{name}（{target}）于 {time} 恢复响应。\n离线时长：{duration}。",
        "new_title": "NAS 上发现新应用",
        "new_text": "NAS 上出现了 {count} 个新服务：\n{list}\n打开 AppGlance 即可开始监控。",
        "cert_title": "\u26A0 {name} 的证书即将过期",
        "cert_text": "{name}（{target}）的 HTTPS 证书将于 {date} 过期（还剩 {days} 天）。",
        "test_title": "AppGlance 测试消息",
        "test_text": "能看到这条消息，说明通知渠道「{name}」可以正常使用。",
    },
    "zh-TW": {
        "down_title": "\U0001F534 {name} 已離線",
        "down_text": "{name}（{target}）於 {time} 停止回應。\n原因：{reason}",
        "up_title": "\U0001F7E2 {name} 已恢復",
        "up_text": "{name}（{target}）於 {time} 恢復回應。\n離線時長：{duration}。",
        "new_title": "NAS 上發現新應用程式",
        "new_text": "NAS 上出現了 {count} 個新服務：\n{list}\n開啟 AppGlance 即可開始監控。",
        "cert_title": "\u26A0 {name} 的憑證即將到期",
        "cert_text": "{name}（{target}）的 HTTPS 憑證將於 {date} 到期（還剩 {days} 天）。",
        "test_title": "AppGlance 測試訊息",
        "test_text": "能看到這則訊息，代表通知管道「{name}」可以正常使用。",
    },
}


def lang():
    l = (db.get_setting("language") or "").strip()
    return l if l in MSG else "en"


def msg(key, **kw):
    return MSG[lang()][key].format(**kw)


def tzinfo():
    name = (db.get_setting("timezone") or "").strip() or os.environ.get("TZ", "")
    if name:
        try:
            from zoneinfo import ZoneInfo
            return ZoneInfo(name)
        except Exception:
            pass
    return datetime.timezone.utc


def fmt_time(ts):
    d = datetime.datetime.fromtimestamp(ts, tzinfo())
    return d.strftime("%Y-%m-%d %H:%M:%S %Z").strip()


def fmt_duration(sec):
    sec = max(0, int(sec))
    zh = lang().startswith("zh")
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    parts = []
    units = ("天", "小时" if lang() == "zh-CN" else "小時", "分", "秒") if zh else ("d", "h", "min", "s")
    for val, unit in ((d, units[0]), (h, units[1]), (m, units[2]), (s, units[3])):
        if val:
            parts.append("%d%s%s" % (val, "" if zh else " ", unit))
    return (" " if not zh else "").join(parts[:2]) or ("0" + (" s" if not zh else "秒"))


def target_label(mon):
    host = mon.get("host") or "NAS"
    if mon["kind"] == "tcp":
        return "%s:%s" % (host, mon["port"])
    return "%s://%s:%s%s" % (mon.get("scheme") or "http", host, mon["port"],
                             mon.get("path") if mon.get("path") not in ("", "/") else "")


class Scheduler:
    def __init__(self):
        self.pool = ThreadPoolExecutor(max_workers=12, thread_name_prefix="check")
        self.inflight = set()
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.last_prune = 0
        self.last_watch_day = ""

    def start(self):
        threading.Thread(target=self.loop, daemon=True, name="scheduler").start()

    def loop(self):
        while not self.stop.is_set():
            try:
                self.tick()
            except Exception as e:  # keep the loop alive whatever happens
                db.add_event("error", "scheduler: %s" % str(e)[:200])
            self.stop.wait(1.0)

    def tick(self):
        now = int(time.time())
        rows = db.q("SELECT * FROM monitors WHERE enabled = 1")
        for mon in rows:
            interval = max(20, int(mon["interval"] or 60))
            if now - mon["last_check"] >= interval:
                self.submit(mon)
        if now - self.last_prune > 3600:
            self.last_prune = now
            self.prune(now)
        self.maybe_watch(now)

    def submit(self, mon):
        with self.lock:
            if mon["id"] in self.inflight:
                return False
            self.inflight.add(mon["id"])
        self.pool.submit(self._run, mon)
        return True

    def check_now(self, mon_id):
        mon = db.q1("SELECT * FROM monitors WHERE id = ?", (mon_id,))
        if not mon:
            return None
        with self.lock:
            if mon_id in self.inflight:
                return "busy"
            self.inflight.add(mon_id)
        try:
            return self._run(mon)
        except Exception:
            return None

    def _run(self, mon):
        try:
            res = checks.run_check(mon)
            self.record(mon, res)
            return res
        finally:
            with self.lock:
                self.inflight.discard(mon["id"])

    def record(self, mon, res):
        now = int(time.time())
        hour = now - now % 3600
        up = 1 if res["up"] else 0
        lat = res["latency"] if res["up"] else None
        # Re-read: settings may have changed while the check ran.
        cur = db.q1("SELECT * FROM monitors WHERE id = ?", (mon["id"],))
        if not cur:
            return
        status = cur["status"]
        fail_count = 0 if up else cur["fail_count"] + 1
        new_status = status
        if up:
            new_status = "up"
        elif fail_count >= max(1, int(cur["failures"] or 1)):
            new_status = "down"
        elif status == "unknown":
            new_status = "unknown"
        since = cur["status_since"] if new_status == status else now
        stmts = [
            ("INSERT INTO checks (monitor_id, ts, up, latency, code) VALUES (?, ?, ?, ?, ?)",
             (cur["id"], now, up, lat, res["code"])),
            ("INSERT INTO hourly (monitor_id, hour, total, up, lat_sum, lat_n) VALUES (?, ?, 1, ?, ?, ?) "
             "ON CONFLICT(monitor_id, hour) DO UPDATE SET total = total + 1, up = up + excluded.up, "
             "lat_sum = lat_sum + excluded.lat_sum, lat_n = lat_n + excluded.lat_n",
             (cur["id"], hour, up, lat or 0, 1 if lat is not None else 0)),
            ("UPDATE monitors SET status = ?, status_since = ?, fail_count = ?, last_check = ?, "
             "last_latency = ?, last_code = ?, last_error = ?, cert_expires = CASE WHEN ? > 0 THEN ? ELSE cert_expires END "
             "WHERE id = ?",
             (new_status, since, fail_count, now, lat, res["code"], res["error"],
              res["cert_expires"], res["cert_expires"], cur["id"])),
        ]
        if new_status == "down" and status != "down":
            stmts.append(("INSERT INTO incidents (monitor_id, started, reason) VALUES (?, ?, ?)",
                          (cur["id"], now, res["error"] or "down")))
        if new_status == "up" and status == "down":
            stmts.append(("UPDATE incidents SET ended = ? WHERE monitor_id = ? AND ended IS NULL",
                          (now, cur["id"])))
        db.many(stmts)
        muted = cur["muted_until"] > now
        if new_status == "down" and status != "down":
            db.add_event("down", "%s: %s" % (cur["name"], res["error"] or "down"), cur["id"])
            if not muted:
                self.alert("down", cur, reason=res["error"] or "down", ts=now)
        elif new_status == "up" and status == "down":
            dur = now - cur["status_since"]
            db.add_event("up", "%s (%s)" % (cur["name"], fmt_duration(dur)), cur["id"])
            if not muted:
                self.alert("up", cur, duration=dur, ts=now)
        if res["cert_expires"]:
            self.maybe_cert_warning(cur, res["cert_expires"], now)

    def alert(self, kind, mon, reason="", duration=0, ts=None):
        ts = ts or int(time.time())
        kw = {"name": mon["name"], "target": target_label(mon), "time": fmt_time(ts),
              "reason": reason, "duration": fmt_duration(duration)}
        title = msg(kind + "_title", **kw)
        text = msg(kind + "_text", **kw)
        notify.dispatch(kind, title, text, {
            "event": kind, "monitor": mon["name"], "monitor_id": mon["id"],
            "target": target_label(mon), "time": ts, "reason": reason, "down_seconds": duration,
        })

    def maybe_cert_warning(self, mon, expires, now):
        warn_days = db.get_int("cert_warn_days", 14)
        days = int((expires - now) // 86400)
        if warn_days <= 0 or days > warn_days:
            return
        key = "cert_warned_%d" % mon["id"]
        stamp = str(expires)
        if db.get_setting(key, "") == stamp:
            return
        db.set_setting(key, stamp)
        date = datetime.datetime.fromtimestamp(expires, tzinfo()).strftime("%Y-%m-%d")
        kw = {"name": mon["name"], "target": target_label(mon), "date": date, "days": max(days, 0)}
        db.add_event("cert", "%s: %s" % (mon["name"], date), mon["id"])
        notify.dispatch("cert", msg("cert_title", **kw), msg("cert_text", **kw),
                        {"event": "cert", "monitor": mon["name"], "expires": expires})

    def maybe_watch(self, now):
        """Once a day, at the configured hour, look for newly installed apps."""
        if db.get_setting("watch_new_apps", "1") != "1":
            return
        local = datetime.datetime.fromtimestamp(now, tzinfo())
        day = local.strftime("%Y-%m-%d")
        if local.hour != db.get_int("watch_hour", 4) or day == self.last_watch_day:
            return
        self.last_watch_day = day
        threading.Thread(target=self.watch_new_apps, daemon=True, name="watch").start()

    def watch_new_apps(self):
        before = {r["port"] for r in db.q("SELECT port FROM seen_ports")}
        results = discover.run_discovery()
        if not results:
            return
        fresh = [r for r in results
                 if r["port"] not in before and not r.get("monitored") and not r.get("ignored")]
        if not fresh:
            return
        for r in fresh:
            db.add_event("new_app", "%s (port %d)" % (r["name"], r["port"]))
        lines = "\n".join("\u2022 %s (%d)" % (r["name"], r["port"]) for r in fresh[:20])
        notify.dispatch("new_app", msg("new_title"), msg("new_text", count=len(fresh), list=lines),
                        {"event": "new_app", "apps": [{"port": r["port"], "name": r["name"]} for r in fresh]})

    def prune(self, now):
        days = max(7, db.get_int("retention_days", 90))
        db.many([
            ("DELETE FROM checks WHERE ts < ?", (now - 3 * 86400,)),
            ("DELETE FROM hourly WHERE hour < ?", (now - days * 86400,)),
            ("DELETE FROM incidents WHERE ended IS NOT NULL AND ended < ?", (now - days * 86400,)),
            ("DELETE FROM events WHERE ts < ?", (now - days * 86400,)),
            ("DELETE FROM sessions WHERE expires < ?", (now,)),
        ])


def test_channel(channel):
    notify.send(channel, msg("test_title"), msg("test_text", name=channel["name"]),
                {"event": "test"})


def stats(mon_ids=None):
    """Uptime and latency summaries for the dashboard."""
    now = int(time.time())
    out = {}
    for row in db.q("SELECT monitor_id, "
                    "SUM(CASE WHEN hour >= ? THEN total END) t1, SUM(CASE WHEN hour >= ? THEN up END) u1, "
                    "SUM(CASE WHEN hour >= ? THEN total END) t7, SUM(CASE WHEN hour >= ? THEN up END) u7, "
                    "SUM(total) t30, SUM(up) u30, "
                    "SUM(CASE WHEN hour >= ? THEN lat_sum END) ls, SUM(CASE WHEN hour >= ? THEN lat_n END) ln "
                    "FROM hourly WHERE hour >= ? GROUP BY monitor_id",
                    (now - 86400, now - 86400, now - 7 * 86400, now - 7 * 86400,
                     now - 86400, now - 86400, now - 30 * 86400)):
        def pct(u, t):
            return round(100.0 * (u or 0) / t, 2) if t else None
        out[row["monitor_id"]] = {
            "uptime_24h": pct(row["u1"], row["t1"]),
            "uptime_7d": pct(row["u7"], row["t7"]),
            "uptime_30d": pct(row["u30"], row["t30"]),
            "avg_latency_24h": int(row["ls"] / row["ln"]) if row["ln"] else None,
        }
    # 24 hourly bars per monitor for the tile strip.
    start = now - now % 3600 - 23 * 3600
    bars = {}
    for row in db.q("SELECT monitor_id, hour, total, up FROM hourly WHERE hour >= ?", (start,)):
        idx = (row["hour"] - start) // 3600
        if 0 <= idx < 24:
            bars.setdefault(row["monitor_id"], [None] * 24)[idx] = (
                round(row["up"] / row["total"], 3) if row["total"] else None)
    for mid, b in bars.items():
        out.setdefault(mid, {})["bars"] = b
    return out


def history(mon_id, rng):
    now = int(time.time())
    if rng == "24h":
        rows = db.q("SELECT ts, up, latency FROM checks WHERE monitor_id = ? AND ts >= ? ORDER BY ts",
                    (mon_id, now - 86400))
        return [{"t": r["ts"], "up": r["up"], "lat": r["latency"]} for r in rows]
    span = 7 * 86400 if rng == "7d" else 30 * 86400
    rows = db.q("SELECT hour, total, up, lat_sum, lat_n FROM hourly WHERE monitor_id = ? AND hour >= ? ORDER BY hour",
                (mon_id, now - span))
    return [{"t": r["hour"], "up": round(r["up"] / r["total"], 3) if r["total"] else None,
             "lat": int(r["lat_sum"] / r["lat_n"]) if r["lat_n"] else None} for r in rows]
