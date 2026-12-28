"""Single health checks (HTTP/HTTPS and TCP) and NAS address detection."""
import http.client
import re
import socket
import ssl
import struct
import time

import db

USER_AGENT = "AppGlance/1.0 (+status check)"
TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)


def default_gateway():
    """The container's default gateway. On a Docker bridge network this is
    the NAS itself, so every published App Center port is reachable there."""
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) > 2 and parts[1] == "00000000" and int(parts[3], 16) & 2:
                    return socket.inet_ntoa(struct.pack("<L", int(parts[2], 16)))
    except (OSError, ValueError):
        pass
    return "127.0.0.1"


def nas_host():
    h = (db.get_setting("nas_host") or "").strip()
    return h or default_gateway()


def target_host(mon):
    return (mon.get("host") or "").strip() or nas_host()


def parse_expect(expect):
    """'200-399,401' -> list of (lo, hi) ranges."""
    out = []
    for part in (expect or "200-399").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            try:
                out.append((int(a), int(b)))
            except ValueError:
                continue
        else:
            try:
                n = int(part)
                out.append((n, n))
            except ValueError:
                continue
    return out or [(200, 399)]


def code_ok(code, expect):
    return any(lo <= code <= hi for lo, hi in parse_expect(expect))


def _tls_context(verify):
    if verify:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_get(host, port, scheme="http", path="/", timeout=10, verify=False, max_body=262144):
    """One GET request without following redirects.
    Returns dict(code, headers, body, latency_ms, cert_expires)."""
    start = time.monotonic()
    if scheme == "https":
        c = http.client.HTTPSConnection(host, port, timeout=timeout, context=_tls_context(verify))
    else:
        c = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        c.request("GET", path or "/", headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/json;q=0.9,*/*;q=0.5",
            "Connection": "close",
        })
        cert_expires = 0
        if scheme == "https" and c.sock is not None:
            cert_expires = _cert_expiry(c.sock)
        r = c.getresponse()
        body = r.read(max_body)
        latency = int((time.monotonic() - start) * 1000)
        return {
            "code": r.status,
            "headers": {k.lower(): v for k, v in r.getheaders()},
            "body": body,
            "latency": latency,
            "cert_expires": cert_expires,
        }
    finally:
        c.close()


def _cert_expiry(sock):
    try:
        der = sock.getpeercert(binary_form=True)
        if not der:
            return 0
        info = sock.getpeercert()
        if info and info.get("notAfter"):
            return int(ssl.cert_time_to_seconds(info["notAfter"]))
        return _der_not_after(der)
    except (ValueError, OSError, AttributeError):
        return 0


def _der_not_after(der):
    """notAfter from a DER certificate when the peer was not verified
    (getpeercert() returns an empty dict then). Minimal ASN.1 walk."""
    def read(buf, i):
        tag = buf[i]
        ln = buf[i + 1]
        i += 2
        if ln & 0x80:
            n = ln & 0x7F
            ln = int.from_bytes(buf[i:i + n], "big")
            i += n
        return tag, i, ln

    try:
        _, i, _ = read(der, 0)            # Certificate
        _, i, _ = read(der, i)            # TBSCertificate
        tag, j, ln = read(der, i)
        if tag == 0xA0:                   # [0] version
            i = j + ln
        for _ in range(3):                # serial, signature alg, issuer
            _, j, ln = read(der, i)
            i = j + ln
        _, i, _ = read(der, i)            # validity SEQUENCE
        _, j, ln = read(der, i)           # notBefore
        i = j + ln
        tag, j, ln = read(der, i)         # notAfter
        s = der[j:j + ln].decode()
        if tag == 0x17:                   # UTCTime YYMMDDHHMMSSZ
            yy = int(s[0:2])
            s = ("20" if yy < 50 else "19") + s
        t = time.strptime(s[:14], "%Y%m%d%H%M%S")
        import calendar
        return int(calendar.timegm(t))
    except Exception:
        return 0


def page_title(body):
    m = TITLE_RE.search(body or b"")
    if not m:
        return ""
    raw = m.group(1)
    for enc in ("utf-8", "latin-1"):
        try:
            t = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    t = re.sub(r"\s+", " ", t).strip()
    t = (t.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
          .replace("&quot;", '"').replace("&#39;", "'").replace("&#x27;", "'"))
    return t[:120]


def tcp_check(host, port, timeout):
    start = time.monotonic()
    s = socket.create_connection((host, port), timeout=timeout)
    s.close()
    return int((time.monotonic() - start) * 1000)


def run_check(mon):
    """Returns dict(up, latency, code, error, cert_expires)."""
    host = target_host(mon)
    port = int(mon["port"])
    timeout = max(1, min(int(mon.get("timeout") or 10), 60))
    try:
        if mon["kind"] == "tcp":
            lat = tcp_check(host, port, timeout)
            return {"up": True, "latency": lat, "code": None, "error": "", "cert_expires": 0}
        r = http_get(host, port, mon.get("scheme") or "http", mon.get("path") or "/",
                     timeout, bool(mon.get("verify_tls")))
        ok = code_ok(r["code"], mon.get("expect"))
        err = "" if ok else "HTTP %d" % r["code"]
        kw = (mon.get("keyword") or "").strip()
        if ok and kw:
            if kw.encode("utf-8") not in r["body"]:
                ok = False
                err = "keyword not found"
        return {"up": ok, "latency": r["latency"], "code": r["code"], "error": err,
                "cert_expires": r["cert_expires"]}
    except ssl.SSLCertVerificationError as e:
        return {"up": False, "latency": None, "code": None,
                "error": "certificate: " + (e.verify_message or "not trusted"), "cert_expires": 0}
    except ssl.SSLError as e:
        return {"up": False, "latency": None, "code": None, "error": "TLS: " + (e.reason or str(e)), "cert_expires": 0}
    except socket.timeout:
        return {"up": False, "latency": None, "code": None, "error": "timeout", "cert_expires": 0}
    except ConnectionRefusedError:
        return {"up": False, "latency": None, "code": None, "error": "connection refused", "cert_expires": 0}
    except socket.gaierror:
        return {"up": False, "latency": None, "code": None, "error": "host name not found", "cert_expires": 0}
    except (OSError, http.client.HTTPException) as e:
        msg = getattr(e, "strerror", None) or e.__class__.__name__
        return {"up": False, "latency": None, "code": None, "error": str(msg)[:120], "cert_expires": 0}
