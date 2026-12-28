/* AppGlance web interface. Plain JavaScript, no build step, no external requests. */
(function () {
  "use strict";

  var LANGS = { "en": "English", "zh-CN": "简体中文", "zh-TW": "繁體中文" };
  var lang = pickLang();
  var data = null;          // last /api/state
  var pollTimer = null;
  var openDetailId = null;

  function pickLang() {
    var saved = localStorage.getItem("appglance.lang");
    if (saved && LANGS[saved]) return saved;
    var nav = (navigator.languages || [navigator.language || "en"]);
    for (var i = 0; i < nav.length; i++) {
      var l = String(nav[i]).toLowerCase();
      if (l.indexOf("zh") === 0) {
        return (l.indexOf("tw") > 0 || l.indexOf("hk") > 0 || l.indexOf("mo") > 0 || l.indexOf("hant") > 0) ? "zh-TW" : "zh-CN";
      }
      if (l.indexOf("en") === 0) return "en";
    }
    return "en";
  }

  function t(key, vars) {
    var dict = window.AG_I18N[lang] || window.AG_I18N.en;
    var s = dict[key];
    if (s === undefined) s = window.AG_I18N.en[key];
    if (s === undefined) s = key;
    if (vars) Object.keys(vars).forEach(function (k) { s = s.split("{" + k + "}").join(String(vars[k])); });
    return s;
  }

  // ------------------------------------------------------------ DOM helper
  function h(tag, attrs) {
    var el = document.createElement(tag);
    attrs = attrs || {};
    Object.keys(attrs).forEach(function (k) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) return;
      if (k === "text") el.textContent = v;
      else if (k === "class") el.className = v;
      else if (k.slice(0, 2) === "on") el.addEventListener(k.slice(2), v);
      else if (k === "value") el.value = v;
      else if (k === "checked") el.checked = !!v;
      else el.setAttribute(k, v === true ? "" : v);
    });
    for (var i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function add(el, c) {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { add(el, x); }); return; }
    el.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
  }
  function svg(tag, attrs) {
    var el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs || {}).forEach(function (k) { el.setAttribute(k, attrs[k]); });
    for (var i = 2; i < arguments.length; i++) if (arguments[i]) el.appendChild(arguments[i]);
    return el;
  }

  function toast(msg, bad) {
    var el = document.getElementById("toast");
    el.textContent = msg;
    el.className = "show" + (bad ? " bad" : "");
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { el.className = ""; }, bad ? 5000 : 2500);
  }

  // ------------------------------------------------------------ API
  function api(method, path, body) {
    var opts = { method: method, headers: { "X-Requested-With": "AppGlance" }, credentials: "same-origin" };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    return fetch(path, opts).then(function (r) {
      if (r.status === 401 && path !== "/api/login") { showLogin(); throw new Error("login"); }
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) { var e = new Error(j.error || ("HTTP " + r.status)); e.status = r.status; throw e; }
        return j;
      });
    });
  }
  function fail(e) { if (e && e.message !== "login") toast(t("error") + ": " + e.message, true); }

  // ------------------------------------------------------------ formatting
  function fmtDur(sec) {
    sec = Math.max(0, Math.round(sec));
    var d = Math.floor(sec / 86400), hh = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60), s = sec % 60;
    var parts = [];
    var sp = lang === "en" ? " " : "";
    if (d) parts.push(d + sp + t("days_short"));
    if (hh) parts.push(hh + sp + t("hours_short"));
    if (m && parts.length < 2) parts.push(m + sp + t("minutes_short"));
    if (!parts.length) parts.push(s + sp + t("seconds_short"));
    return parts.slice(0, 2).join(lang === "en" ? " " : "");
  }
  function ago(ts) {
    if (!ts) return t("never");
    var sec = Date.now() / 1000 - ts;
    if (sec < 10) return t("just_now");
    return t("ago", { t: fmtDur(sec) });
  }
  function fmtTime(ts) { return new Date(ts * 1000).toLocaleString(lang); }
  function fmtDate(ts) { return new Date(ts * 1000).toLocaleDateString(lang); }
  function pct(v) { return v === null || v === undefined ? "–" : (v >= 99.995 ? "100" : v.toFixed(v >= 99 ? 2 : 1)) + "%"; }
  function ms(v) { return v === null || v === undefined ? "–" : (v < 1 ? "<1" : v) + " ms"; }

  function openUrl(m) {
    if (m.kind !== "http") return null;
    var host = m.host || location.hostname;
    if (host.indexOf(":") >= 0 && host[0] !== "[") host = "[" + host + "]";
    return m.scheme + "://" + host + ":" + m.port + (m.path && m.path !== "/" ? m.path : "/");
  }
  function targetText(m) {
    var host = m.host || location.hostname;
    if (m.kind === "tcp") return host + " : " + m.port + " (TCP)";
    return m.scheme + "://" + host + ":" + m.port + (m.path && m.path !== "/" ? m.path : "");
  }
  function statusOf(m) { return m.enabled ? m.status : "paused"; }
  var ERRORS = { "connection refused": "err_refused", "timeout": "err_timeout", "keyword not found": "err_keyword", "host name not found": "err_dns" };
  function errText(e) { return ERRORS[e] ? t(ERRORS[e]) : e; }
  function groupLabel(g) { return g === "NAS apps" ? t("group_nas") : g; }

  // ------------------------------------------------------------ login
  function showLogin() {
    stopPoll();
    closeAllDialogs();
    var app = document.getElementById("app");
    app.className = "";
    app.textContent = "";
    var err = h("div", { class: "err" });
    var user = h("input", { type: "text", name: "username", autocomplete: "username", value: "admin" });
    var pass = h("input", { type: "password", name: "password", autocomplete: "current-password" });
    var btn = h("button", { class: "primary", type: "submit", text: t("sign_in") });
    var form = h("form", {
      class: "login", onsubmit: function (ev) {
        ev.preventDefault();
        btn.disabled = true; err.textContent = "";
        api("POST", "/api/login", { username: user.value, password: pass.value })
          .then(function () { start(); })
          .catch(function (e) { err.textContent = e.message; btn.disabled = false; pass.select(); });
      }
    },
      h("div", { class: "brand" }, h("img", { src: "/static/icon.svg", alt: "" }), "AppGlance"),
      h("p", { text: t("app_tagline") }),
      h("label", { text: t("username") }), user,
      h("label", { text: t("password") }), pass,
      btn, err,
      h("p", { class: "hint", text: t("login_hint") }),
      langSelect());
    app.appendChild(h("div", { class: "login-wrap" }, form));
    setTimeout(function () { pass.focus(); }, 50);
  }

  function langSelect() {
    var sel = h("select", {
      class: "lang", "aria-label": "Language", onchange: function () {
        lang = sel.value; localStorage.setItem("appglance.lang", lang);
        document.documentElement.lang = lang;
        if (data) renderDashboard(); else showLogin();
      }
    });
    Object.keys(LANGS).forEach(function (k) { sel.appendChild(h("option", { value: k, text: LANGS[k] })); });
    sel.value = lang;
    return sel;
  }

  // ------------------------------------------------------------ dashboard
  function start() {
    document.documentElement.lang = lang;
    load().then(function () { startPoll(); });
  }
  function load() {
    return api("GET", "/api/state").then(function (j) { data = j; renderDashboard(); }).catch(fail);
  }
  function startPoll() {
    stopPoll();
    pollTimer = setInterval(function () { if (!document.hidden) load(); }, 15000);
  }
  function stopPoll() { if (pollTimer) clearInterval(pollTimer); pollTimer = null; }

  function renderDashboard() {
    var app = document.getElementById("app");
    app.className = "";
    var scrollY = window.scrollY;
    app.textContent = "";
    var mons = data.monitors;
    var down = mons.filter(function (m) { return statusOf(m) === "down"; });
    var up = mons.filter(function (m) { return statusOf(m) === "up"; });
    var paused = mons.filter(function (m) { return statusOf(m) === "paused"; });

    var top = h("header", { class: "top" }, h("div", { class: "top-inner" },
      h("div", { class: "brand" }, h("img", { src: "/static/icon.svg", alt: "" }), "AppGlance"),
      h("span", { class: "nas hide-sm", text: t("nas") + " " + location.hostname }),
      h("div", { class: "spacer" }),
      h("div", { class: "actions" },
        h("button", { class: "primary", text: t("discover"), onclick: openDiscover }),
        h("button", { text: t("add"), onclick: function () { openEdit(null); } }),
        h("button", { text: t("notifications") + (data.channels ? " (" + data.channels + ")" : ""), onclick: openChannels }),
        h("button", { text: t("events"), onclick: openEvents }),
        h("button", { text: t("settings"), onclick: openSettings }),
        langSelect(),
        h("button", { class: "ghost", text: t("sign_out"), onclick: function () { api("POST", "/api/logout", {}).then(function () { data = null; showLogin(); }).catch(fail); } })
      )));
    app.appendChild(top);

    var main = h("main");
    if (!mons.length) {
      main.appendChild(h("div", { class: "empty" },
        h("h2", { text: t("no_monitors") }),
        h("p", { text: t("no_monitors_hint") }),
        h("button", { class: "primary", text: t("discover"), onclick: openDiscover }), " ",
        h("button", { text: t("add"), onclick: function () { openEdit(null); } })));
    } else {
      var sum = h("div", { class: "summary " + (down.length ? "bad" : "ok") },
        h("span", { class: "dot " + (down.length ? "down" : "up") }),
        h("span", { class: "big", text: down.length ? t("some_down", { n: down.length }) : t("all_up") }),
        h("span", { class: "pill" }, h("span", { class: "dot up" }), t("up") + " " + up.length),
        h("span", { class: "pill" }, h("span", { class: "dot down" }), t("down") + " " + down.length),
        paused.length ? h("span", { class: "pill" }, h("span", { class: "dot paused" }), t("paused") + " " + paused.length) : null);
      main.appendChild(sum);
      var groups = {};
      var order = [];
      mons.forEach(function (m) {
        var g = m.group_name || "";
        if (!groups[g]) { groups[g] = []; order.push(g); }
        groups[g].push(m);
      });
      order.sort(function (a, b) { return a === "" ? 1 : b === "" ? -1 : a.localeCompare(b); });
      order.forEach(function (g) {
        if (order.length > 1 || g) main.appendChild(h("div", { class: "group-title", text: groupLabel(g) || "—" }));
        var grid = h("div", { class: "grid" });
        groups[g].slice().sort(function (a, b) {
          var rank = { down: 0, unknown: 1, up: 2, paused: 3 };
          return (rank[statusOf(a)] - rank[statusOf(b)]) || (a.sort - b.sort) || (a.id - b.id);
        }).forEach(function (m) { grid.appendChild(tile(m)); });
        main.appendChild(grid);
      });
    }
    main.appendChild(h("footer", { text: t("footer", { v: data.version }) }));
    app.appendChild(main);
    window.scrollTo(0, scrollY);
  }

  function bars(list) {
    var el = h("div", { class: "bars", "aria-hidden": "true" });
    for (var i = 0; i < 24; i++) {
      var v = list ? list[i] : null;
      var cls = v === null || v === undefined ? "" : v >= 0.999 ? "u" : v <= 0.5 ? "d" : "p";
      el.appendChild(h("span", { class: cls, title: v === null || v === undefined ? "" : pct(v * 100) }));
    }
    return el;
  }

  function tile(m) {
    var st = statusOf(m);
    var url = openUrl(m);
    var now = Date.now() / 1000;
    var badges = [];
    if (m.muted_until > now) badges.push(h("span", { class: "badge", text: t("muted") }));
    if (m.cert_expires && m.cert_expires - now < 14 * 86400) badges.push(h("span", { class: "badge warn", text: "TLS " + fmtDate(m.cert_expires) }));
    var foot = h("div", { class: "tile-foot" },
      st === "down" ? h("span", { class: "err", text: errText(m.last_error) || t("down") }) :
        h("span", { class: "ok hint", text: st === "paused" ? t("paused") : st === "unknown" ? t("unknown") : t(st === "up" ? "up_for" : "down_for", { t: fmtDur(now - m.status_since) }) }),
      url && st !== "paused" ? h("a", { href: url, target: "_blank", rel: "noopener", text: t("open") + " ↗", onclick: function (e) { e.stopPropagation(); } }) : null);
    return h("div", {
      class: "tile " + st, tabindex: "0", role: "button",
      onclick: function () { openDetail(m.id); },
      onkeydown: function (e) { if (e.key === "Enter") openDetail(m.id); }
    },
      h("div", { class: "tile-head" },
        h("span", { class: "dot " + st, title: t(st === "unknown" ? "unknown" : st) }),
        h("div", { class: "grow" }, h("div", { class: "tile-name", text: m.name }), h("div", { class: "tile-target", text: targetText(m) })),
        badges),
      bars(m.bars),
      h("div", { class: "tile-meta" },
        h("span", {}, t("uptime") + " ", h("b", { text: pct(m.uptime_24h) })),
        h("span", {}, t("latency") + " ", h("b", { text: st === "up" ? ms(m.last_latency) : "–" }))),
      foot);
  }

  // ------------------------------------------------------------ dialogs
  function dialog(title, body, buttons, wide) {
    var dlg = h("dialog", { class: wide ? "wide" : "" });
    var close = function () { dlg.close(); };
    dlg.addEventListener("close", function () { dlg.remove(); });
    dlg.appendChild(h("div", { class: "dlg-head" }, h("h3", { text: title }), h("button", { class: "ghost", "aria-label": t("close"), text: "✕", onclick: close })));
    var bodyEl = h("div", { class: "dlg-body" }, body);
    dlg.appendChild(bodyEl);
    if (buttons && buttons.length) dlg.appendChild(h("div", { class: "dlg-foot" }, buttons));
    document.body.appendChild(dlg);
    dlg.showModal();
    return { dlg: dlg, close: close, body: bodyEl };
  }
  function closeAllDialogs() { Array.prototype.forEach.call(document.querySelectorAll("dialog"), function (d) { d.close(); }); }

  // ------------------------------------------------------------ detail
  function findMon(id) { return data.monitors.filter(function (m) { return m.id === id; })[0]; }

  function openDetail(id) {
    var m = findMon(id);
    if (!m) return;
    openDetailId = id;
    var content = h("div");
    var d = dialog(m.name, content, null, true);
    d.dlg.addEventListener("close", function () { openDetailId = null; });
    fillDetail(content, m, d);
  }

  function fillDetail(content, m, d) {
    content.textContent = "";
    var st = statusOf(m);
    var now = Date.now() / 1000;
    var url = openUrl(m);
    var head = h("div", { class: "toolbar" },
      h("span", { class: "pill" }, h("span", { class: "dot " + st }), t(st === "unknown" ? "unknown" : st), m.status_since && st !== "unknown" ? " · " + fmtDur(now - m.status_since) : ""),
      h("span", { class: "pill mono", text: targetText(m) }),
      url ? h("a", { href: url, target: "_blank", rel: "noopener", class: "pill", text: t("open") + " ↗" }) : null,
      m.docs ? h("a", { href: m.docs, target: "_blank", rel: "noopener", class: "pill", text: t("docs") + " ↗" }) : null);
    content.appendChild(head);
    if (st === "down" && m.last_error) content.appendChild(h("div", { class: "badge warn", text: errText(m.last_error) }));
    if (m.muted_until > now) content.appendChild(h("p", { class: "hint", text: t("muted_until", { t: fmtTime(m.muted_until) }) }));
    if (m.cert_expires) content.appendChild(h("p", { class: "hint", text: t("cert_expires", { d: fmtDate(m.cert_expires), n: Math.floor((m.cert_expires - now) / 86400) }) }));

    content.appendChild(h("div", { class: "stats" },
      stat(pct(m.uptime_24h), t("uptime") + " · " + t("last_24h")),
      stat(pct(m.uptime_7d), t("uptime") + " · " + t("last_7d")),
      stat(pct(m.uptime_30d), t("uptime") + " · " + t("last_30d")),
      stat(ms(m.avg_latency_24h), t("avg_response") + " · " + t("last_24h"))));

    var chartBox = h("div");
    var tabs = h("div", { class: "tabs" });
    ["24h", "7d", "30d"].forEach(function (r) {
      var b = h("button", {
        text: t(r === "24h" ? "last_24h" : r === "7d" ? "last_7d" : "last_30d"), onclick: function () {
          Array.prototype.forEach.call(tabs.children, function (x) { x.className = ""; });
          b.className = "on"; loadChart(m.id, r, chartBox);
        }
      });
      if (r === "24h") b.className = "on";
      tabs.appendChild(b);
    });
    content.appendChild(tabs);
    content.appendChild(chartBox);
    loadChart(m.id, "24h", chartBox);

    var tb = h("div", { class: "toolbar" });
    var checkBtn = h("button", {
      text: t("check_now"), disabled: !m.enabled, onclick: function () {
        checkBtn.disabled = true;
        api("POST", "/api/monitors/" + m.id + "/check", {}).then(function (j) {
          if (j.monitor) { replaceMon(j.monitor); fillDetail(content, j.monitor, d); renderDashboard(); }
          else checkBtn.disabled = false;
        }).catch(function (e) { checkBtn.disabled = false; fail(e); });
      }
    });
    tb.appendChild(checkBtn);
    tb.appendChild(h("button", { text: t("edit"), onclick: function () { d.close(); openEdit(m); } }));
    tb.appendChild(h("button", {
      text: m.enabled ? t("pause") : t("resume"), onclick: function () {
        api("PUT", "/api/monitors/" + m.id, { enabled: !m.enabled }).then(function () { return load(); }).then(function () {
          var nm = findMon(m.id); if (nm) fillDetail(content, nm, d);
        }).catch(fail);
      }
    }));
    var muteSel = h("select", {
      class: "lang", "aria-label": t("mute"), onchange: function () {
        var hours = parseInt(muteSel.value, 10);
        if (isNaN(hours)) return;
        api("POST", "/api/monitors/" + m.id + "/mute", { hours: hours }).then(function () { return load(); }).then(function () {
          var nm = findMon(m.id); if (nm) fillDetail(content, nm, d);
        }).catch(fail);
      }
    }, h("option", { value: "", text: t("mute") + "…" }),
      h("option", { value: "1", text: t("mute_1h") }), h("option", { value: "8", text: t("mute_8h") }),
      h("option", { value: "24", text: t("mute_24h") }), h("option", { value: "168", text: t("mute_7d") }),
      m.muted_until > now ? h("option", { value: "0", text: t("unmute") }) : null);
    tb.appendChild(muteSel);
    tb.appendChild(h("button", {
      class: "danger", text: t("delete"), onclick: function () {
        if (!confirm(t("delete_confirm", { name: m.name }))) return;
        api("DELETE", "/api/monitors/" + m.id).then(function () { d.close(); load(); }).catch(fail);
      }
    }));
    content.appendChild(tb);

    var inc = h("div");
    content.appendChild(h("section", { class: "block" }, h("h4", { text: t("incidents") }), inc));
    api("GET", "/api/monitors/" + m.id + "/incidents").then(function (j) {
      if (!j.incidents.length) { inc.appendChild(h("p", { class: "hint", text: t("no_incidents") })); return; }
      var ul = h("ul", { class: "list" });
      j.incidents.forEach(function (i) {
        ul.appendChild(h("li", {},
          h("span", { class: "dot " + (i.ended ? "paused" : "down") }),
          h("div", { class: "grow" },
            h("div", { text: fmtTime(i.started) }),
            h("div", { class: "sub", text: errText(i.reason) })),
          h("span", { class: "badge", text: i.ended ? t("lasted", { t: fmtDur(i.ended - i.started) }) : t("ongoing") })));
      });
      inc.appendChild(ul);
    }).catch(fail);
  }

  function replaceMon(nm) {
    data.monitors = data.monitors.map(function (m) { return m.id === nm.id ? nm : m; });
  }
  function stat(v, k) { return h("div", { class: "stat" }, h("div", { class: "v", text: v }), h("div", { class: "k", text: k })); }

  function loadChart(id, range, box) {
    api("GET", "/api/monitors/" + id + "/history?range=" + range).then(function (j) {
      box.textContent = "";
      box.appendChild(chart(j.points, range));
    }).catch(fail);
  }

  function chart(points, range) {
    var W = 800, H = 170, L = 40, R = 8, T = 8, B = 20;
    var now = Date.now() / 1000;
    var span = range === "24h" ? 86400 : range === "7d" ? 7 * 86400 : 30 * 86400;
    var t0 = now - span;
    // Young checks: start the axis at the first data point instead of leaving it empty.
    if (points.length && points[0].t > t0) {
      t0 = Math.max(t0, points[0].t - (range === "24h" ? 300 : 3600));
      if (now - t0 < 1800) t0 = now - 1800;
      span = now - t0;
    }
    var root = svg("svg", { viewBox: "0 0 " + W + " " + H, class: "chart", preserveAspectRatio: "none", role: "img" });
    if (!points.length) {
      var tx = svg("text", { x: W / 2, y: H / 2, "text-anchor": "middle" });
      tx.textContent = t("chart_empty");
      root.appendChild(tx);
      return root;
    }
    var maxLat = 1;
    points.forEach(function (p) { if (p.lat && p.lat > maxLat) maxLat = p.lat; });
    maxLat = niceMax(maxLat);
    function x(ts) { return L + (ts - t0) / span * (W - L - R); }
    function y(v) { return T + (1 - v / maxLat) * (H - T - B); }
    [0, 0.5, 1].forEach(function (f) {
      var yy = y(maxLat * f);
      root.appendChild(svg("line", { x1: L, x2: W - R, y1: yy, y2: yy, class: "grid-line" }));
      var lb = svg("text", { x: L - 4, y: yy + 3, "text-anchor": "end" });
      lb.textContent = Math.round(maxLat * f) + "";
      root.appendChild(lb);
    });
    var step = span <= 2 * 3600 ? 900 : span <= 8 * 3600 ? 3600 : span <= 86400 ? 6 * 3600 : span <= 7 * 86400 ? 86400 : 5 * 86400;
    for (var s = Math.ceil(t0 / step) * step; s < now; s += step) {
      var lab = svg("text", { x: x(s), y: H - 5, "text-anchor": "middle" });
      var dt = new Date(s * 1000);
      lab.textContent = span <= 86400 ? dt.toLocaleTimeString(lang, { hour: "2-digit", minute: "2-digit" }) : dt.toLocaleDateString(lang, { month: "numeric", day: "numeric" });
      root.appendChild(lab);
    }
    var bw = range === "24h" ? Math.max(2, (W - L - R) / (span / 60)) : Math.max(2, (W - L - R) / (span / 3600));
    bw = Math.min(bw, 24);
    var path = "", area = "", first = null, last = null;
    points.forEach(function (p) {
      var failShare = range === "24h" ? (p.up ? 0 : 1) : (p.up === null ? 0 : 1 - p.up);
      if (failShare > 0) {
        var hh = (H - T - B) * failShare;
        root.appendChild(svg("rect", { x: x(p.t), y: H - B - hh, width: bw, height: hh, class: "fail" }));
      }
      if (p.lat !== null && p.lat !== undefined) {
        var px = x(p.t).toFixed(1), py = y(p.lat).toFixed(1);
        path += (path ? " L" : "M") + px + " " + py;
        if (first === null) first = px;
        last = px;
      }
    });
    if (path) {
      area = path + " L" + last + " " + (H - B) + " L" + first + " " + (H - B) + " Z";
      root.appendChild(svg("path", { d: area, class: "area" }));
      root.appendChild(svg("path", { d: path, class: "lat" }));
    }
    var unit = svg("text", { x: 2, y: T + 8 });
    unit.textContent = "ms";
    root.appendChild(unit);
    return root;
  }
  function niceMax(v) {
    var p = Math.pow(10, Math.floor(Math.log10(v)));
    var n = v / p;
    return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
  }

  // ------------------------------------------------------------ edit monitor
  function field(label, input, hint) {
    return h("div", {}, h("label", { text: label }), input, hint ? h("div", { class: "hint", text: hint }) : null);
  }

  function openEdit(m) {
    var isNew = !m;
    m = m || { name: "", kind: "http", host: "", port: "", scheme: "http", path: "/", expect: "200-399", keyword: "", verify_tls: 0, interval: "", timeout: "", failures: "", group_name: "", public: 0, enabled: 1 };
    var f = {
      name: h("input", { type: "text", value: m.name, maxlength: "80", required: true }),
      kind: h("select", {}, h("option", { value: "http", text: t("type_http") }), h("option", { value: "tcp", text: t("type_tcp") })),
      host: h("input", { type: "text", value: m.host, placeholder: data.nas_host }),
      port: h("input", { type: "number", min: "1", max: "65535", value: m.port }),
      scheme: h("select", {}, h("option", { value: "http", text: "http" }), h("option", { value: "https", text: "https" })),
      path: h("input", { type: "text", value: m.path }),
      expect: h("input", { type: "text", value: m.expect }),
      keyword: h("input", { type: "text", value: m.keyword }),
      verify_tls: h("input", { type: "checkbox", checked: !!m.verify_tls }),
      interval: h("input", { type: "number", min: "20", value: m.interval, placeholder: "60" }),
      timeout: h("input", { type: "number", min: "1", max: "60", value: m.timeout, placeholder: "10" }),
      failures: h("input", { type: "number", min: "1", max: "20", value: m.failures, placeholder: "3" }),
      group_name: h("input", { type: "text", value: m.group_name, maxlength: "40", list: "ag-groups" }),
      public: h("input", { type: "checkbox", checked: !!m.public }),
      enabled: h("input", { type: "checkbox", checked: !!m.enabled })
    };
    f.kind.value = m.kind; f.scheme.value = m.scheme;
    var groups = h("datalist", { id: "ag-groups" });
    var seen = {};
    data.monitors.forEach(function (x) { if (x.group_name && !seen[x.group_name]) { seen[x.group_name] = 1; groups.appendChild(h("option", { value: x.group_name })); } });
    var httpOnly = h("div", {},
      h("div", { class: "row" }, field(t("protocol"), f.scheme), field(t("path"), f.path)),
      field(t("expect"), f.expect, t("expect_hint")),
      field(t("keyword"), f.keyword),
      h("label", { class: "check" }, f.verify_tls, t("verify_tls")));
    function sync() { httpOnly.hidden = f.kind.value !== "http"; }
    f.kind.addEventListener("change", sync);
    var body = h("form", { onsubmit: function (e) { e.preventDefault(); save(); } },
      field(t("name"), f.name),
      field(t("type"), f.kind),
      h("div", { class: "row" }, field(t("host"), f.host), field(t("port"), f.port)),
      h("div", { class: "hint", text: t("host_hint") }),
      httpOnly,
      h("div", { class: "row" }, field(t("interval"), f.interval), field(t("timeout"), f.timeout), field(t("failures"), f.failures)),
      field(t("group"), f.group_name), groups,
      h("label", { class: "check" }, f.public, t("public")),
      h("label", { class: "check" }, f.enabled, t("enabled")),
      h("button", { type: "submit", hidden: true }));
    sync();
    var d = dialog(isNew ? t("add_monitor") : t("edit_monitor"), body, [
      h("button", { text: t("cancel"), onclick: function () { d.close(); } }),
      h("button", { class: "primary", text: t("save"), onclick: save })]);
    function save() {
      var payload = {
        name: f.name.value, kind: f.kind.value, host: f.host.value, port: f.port.value, scheme: f.scheme.value,
        path: f.path.value, expect: f.expect.value, keyword: f.keyword.value, verify_tls: f.verify_tls.checked,
        interval: f.interval.value, timeout: f.timeout.value, failures: f.failures.value,
        group_name: f.group_name.value, public: f.public.checked, enabled: f.enabled.checked
      };
      var req = isNew ? api("POST", "/api/monitors", payload) : api("PUT", "/api/monitors/" + m.id, payload);
      req.then(function () { d.close(); toast(t("saved")); setTimeout(load, 600); }).catch(fail);
    }
    setTimeout(function () { f.name.focus(); }, 50);
  }

  // ------------------------------------------------------------ discover
  function openDiscover() {
    var box = h("div");
    var d = dialog(t("scan_title"), box, null, true);
    var timer = null;
    d.dlg.addEventListener("close", function () { clearInterval(timer); load(); });
    function refresh() {
      return api("GET", "/api/discover").then(function (st) {
        draw(st);
        if (!st.running) { clearInterval(timer); timer = null; }
      }).catch(function (e) { clearInterval(timer); fail(e); });
    }
    function startScan() {
      api("POST", "/api/discover", {}).then(function () {
        refresh();
        clearInterval(timer);
        timer = setInterval(refresh, 1000);
      }).catch(fail);
    }
    function draw(st) {
      box.textContent = "";
      box.appendChild(h("p", { text: t("scan_intro", { host: location.hostname }) }));
      if (st.running) {
        var bar = h("div", { class: "progress" }, h("div"));
        bar.firstChild.style.width = (st.progress || 2) + "%";
        box.appendChild(h("p", { text: t("scanning", { p: st.progress || 0 }) }));
        box.appendChild(bar);
        return;
      }
      if (!st.finished) {
        box.appendChild(h("button", { class: "primary", text: t("scan_start"), onclick: startScan }));
        return;
      }
      var res = st.results || [];
      var known = res.filter(function (r) { return r.catalog_id; }).length;
      box.appendChild(h("div", { class: "toolbar" },
        h("span", { class: "grow", text: res.length ? t("scan_found", { n: res.length, k: known }) : t("scan_none") }),
        h("button", { text: t("scan_again"), onclick: startScan })));
      if (!res.length) return;
      var checks = [];
      var table = h("table", { class: "scan" },
        h("thead", {}, h("tr", {}, h("th"), h("th", { text: t("port") }), h("th", { text: t("name") }), h("th", { text: "" }), h("th", { text: "" }))));
      var tbody = h("tbody");
      res.forEach(function (r) {
        var cb = h("input", { type: "checkbox", checked: !r.monitored && !r.ignored && r.kind === "http", disabled: r.monitored });
        cb.dataset.port = r.port;
        if (!r.monitored) checks.push(cb);
        tbody.appendChild(h("tr", { class: r.monitored || r.ignored ? "dim" : "" },
          h("td", {}, cb),
          h("td", { class: "mono", text: String(r.port) }),
          h("td", {},
            h("div", { text: r.name }),
            h("div", { class: "hint", text: [r.kind === "http" ? r.scheme + " · " + (r.code || "") : t("tcp_only"), r.title && r.title !== r.name ? r.title : ""].filter(Boolean).join(" · ") })),
          h("td", {}, r.catalog_id ? h("span", { class: "badge", text: t("known_app") }) : null,
            r.monitored ? h("span", { class: "badge", text: t("already") }) : r.ignored ? h("span", { class: "badge", text: t("ignored") }) : null),
          h("td", {}, r.monitored ? null : h("button", {
            class: "ghost", text: r.ignored ? t("unignore") : t("ignore"), onclick: function () {
              api("POST", "/api/discover/ignore", { port: r.port, ignored: !r.ignored }).then(refresh).catch(fail);
            }
          }))));
      });
      table.appendChild(tbody);
      box.appendChild(table);
      box.appendChild(h("div", { class: "toolbar" }, h("div", { class: "spacer" }), h("button", {
        class: "primary", text: t("add_selected"), onclick: function () {
          var ports = checks.filter(function (c) { return c.checked; }).map(function (c) { return parseInt(c.dataset.port, 10); });
          if (!ports.length) return;
          api("POST", "/api/discover/add", { ports: ports }).then(function (j) {
            toast(t("saved")); d.close();
          }).catch(fail);
        }
      })));
    }
    refresh().then(function () {
      // A scan that is running (or the first-start scan) is picked up automatically.
      api("GET", "/api/discover").then(function (st) { if (st.running) { timer = setInterval(refresh, 1000); } });
    });
  }

  // ------------------------------------------------------------ channels
  var FIELD_TYPES = { token: "password", bot_token: "password", secret: "password", sendkey: "password", password: "password", header_value: "password", webhook: "password" };
  var PLACEHOLDERS = {
    ntfy: { url: "https://ntfy.sh/your-topic" }, gotify: { url: "http://192.168.1.10:8080" },
    bark: { url: "https://api.day.app/YOUR_KEY" }, telegram: { chat_id: "123456789" },
    dingtalk: { webhook: "https://oapi.dingtalk.com/robot/send?access_token=…" },
    feishu: { webhook: "https://open.feishu.cn/open-apis/bot/v2/hook/…" },
    wecom: { webhook: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=…" },
    email: { port: "587", security: "starttls" }
  };

  function openChannels() {
    var box = h("div");
    var d = dialog(t("channels_title"), box, null);
    var kinds = {};
    function refresh() {
      api("GET", "/api/channels").then(function (j) {
        kinds = j.kinds;
        box.textContent = "";
        box.appendChild(h("p", { class: "hint", text: t("channels_intro") }));
        if (!j.channels.length) box.appendChild(h("p", { text: t("no_channels") }));
        var ul = h("ul", { class: "list" });
        j.channels.forEach(function (c) {
          var res = h("span", { class: "hint" });
          ul.appendChild(h("li", {},
            h("span", { class: "dot " + (c.enabled ? "up" : "paused") }),
            h("div", { class: "grow" }, h("div", { text: c.name }), h("div", { class: "sub", text: t("k_" + c.kind) })),
            res,
            h("button", {
              text: t("test"), onclick: function (e) {
                var b = e.target; b.disabled = true; res.textContent = "…";
                api("POST", "/api/channels/" + c.id + "/test", {}).then(function (r) {
                  b.disabled = false;
                  res.textContent = r.ok ? t("test_ok") : t("test_fail", { e: r.error });
                }).catch(function (er) { b.disabled = false; res.textContent = ""; fail(er); });
              }
            }),
            h("button", { text: t("edit"), onclick: function () { editChannel(c, kinds, refresh); } }),
            h("button", {
              class: "danger", text: t("delete"), onclick: function () {
                if (!confirm(t("delete_confirm", { name: c.name }))) return;
                api("DELETE", "/api/channels/" + c.id).then(refresh).catch(fail);
              }
            })));
        });
        box.appendChild(ul);
        var sel = h("select", { class: "lang" });
        Object.keys(kinds).forEach(function (k) { sel.appendChild(h("option", { value: k, text: t("k_" + k) })); });
        box.appendChild(h("div", { class: "toolbar" }, sel, h("button", { class: "primary", text: t("add_channel"), onclick: function () { editChannel({ kind: sel.value }, kinds, refresh); } })));
      }).catch(fail);
    }
    d.dlg.addEventListener("close", load);
    refresh();
  }

  function editChannel(c, kinds, done) {
    var isNew = !c.id;
    var cfg = c.config || {};
    var name = h("input", { type: "text", value: c.name || t("k_" + c.kind), maxlength: "60" });
    var inputs = {};
    var form = h("form", { onsubmit: function (e) { e.preventDefault(); save(); } }, field(t("name"), name));
    (kinds[c.kind] || []).forEach(function (fname) {
      var input;
      if (fname === "security") {
        input = h("select", {}, h("option", { value: "starttls", text: "STARTTLS" }), h("option", { value: "ssl", text: "SSL/TLS" }), h("option", { value: "none", text: "—" }));
        input.value = cfg[fname] || "starttls";
      } else {
        input = h("input", { type: FIELD_TYPES[fname] || "text", value: cfg[fname] || (isNew && PLACEHOLDERS[c.kind] && fname === "port" ? PLACEHOLDERS[c.kind].port : ""), placeholder: (PLACEHOLDERS[c.kind] || {})[fname] || "", autocomplete: "off" });
      }
      inputs[fname] = input;
      form.appendChild(field(t("f_" + fname), input));
    });
    var flags = {};
    var flagRow = h("div", { class: "flags" });
    ["on_down", "on_up", "on_new_app", "on_cert"].forEach(function (k) {
      flags[k] = h("input", { type: "checkbox", checked: isNew ? true : !!c[k] });
      flagRow.appendChild(h("label", { class: "check" }, flags[k], t(k)));
    });
    var enabled = h("input", { type: "checkbox", checked: isNew ? true : !!c.enabled });
    form.appendChild(h("section", { class: "block" }, flagRow, h("label", { class: "check" }, enabled, t("enabled"))));
    form.appendChild(h("button", { type: "submit", hidden: true }));
    var d = dialog(t("k_" + c.kind), form, [
      h("button", { text: t("cancel"), onclick: function () { d.close(); } }),
      h("button", { class: "primary", text: t("save"), onclick: save })]);
    function save() {
      var payload = { kind: c.kind, name: name.value, config: {}, enabled: enabled.checked };
      Object.keys(inputs).forEach(function (k) { payload.config[k] = inputs[k].value; });
      Object.keys(flags).forEach(function (k) { payload[k] = flags[k].checked; });
      var req = isNew ? api("POST", "/api/channels", payload) : api("PUT", "/api/channels/" + c.id, payload);
      req.then(function () { d.close(); toast(t("saved")); done(); }).catch(fail);
    }
  }

  // ------------------------------------------------------------ settings
  function openSettings() {
    var box = h("div");
    var d = dialog(t("settings_title"), box, null);
    d.dlg.addEventListener("close", load);
    api("GET", "/api/settings").then(function (s) {
      var f = {
        nas_host: h("input", { type: "text", value: s.nas_host, placeholder: s.detected_gateway }),
        interval: h("input", { type: "number", min: "20", value: s.interval }),
        timeout: h("input", { type: "number", min: "1", max: "60", value: s.timeout }),
        failures: h("input", { type: "number", min: "1", max: "20", value: s.failures }),
        retention_days: h("input", { type: "number", min: "7", max: "400", value: s.retention_days }),
        cert_warn_days: h("input", { type: "number", min: "0", max: "90", value: s.cert_warn_days }),
        watch_new_apps: h("input", { type: "checkbox", checked: s.watch_new_apps === "1" }),
        watch_hour: h("input", { type: "number", min: "0", max: "23", value: s.watch_hour }),
        timezone: h("input", { type: "text", value: s.timezone, placeholder: s.env_timezone || "UTC" }),
        language: h("select", {}, h("option", { value: "", text: t("lang_auto") }), h("option", { value: "zh-CN", text: "简体中文" }), h("option", { value: "zh-TW", text: "繁體中文" })),
        public_enabled: h("input", { type: "checkbox", checked: s.public_enabled === "1" }),
        public_title: h("input", { type: "text", value: s.public_title, maxlength: "80" })
      };
      f.language.value = s.language;
      var link = h("div", { class: "mono" });
      function showLink(tok) {
        link.textContent = "";
        if (s.public_enabled === "1" && tok) {
          var u = location.origin + "/s/" + tok;
          link.appendChild(h("a", { href: u, target: "_blank", rel: "noopener", text: u }));
        }
      }
      showLink(s.public_token);
      function saveAll() {
        var payload = {};
        Object.keys(f).forEach(function (k) { payload[k] = f[k].type === "checkbox" ? (f[k].checked ? "1" : "0") : f[k].value; });
        return api("PUT", "/api/settings", payload).then(function () {
          toast(t("saved"));
          return api("GET", "/api/settings").then(function (ns) { s = ns; showLink(ns.public_token); });
        }).catch(fail);
      }
      var cur = h("input", { type: "password", autocomplete: "current-password" });
      var nw = h("input", { type: "password", autocomplete: "new-password", minlength: "10" });
      var fileIn = h("input", { type: "file", accept: "application/json,.json", hidden: true });
      fileIn.addEventListener("change", function () {
        var file = fileIn.files[0];
        if (!file) return;
        file.text().then(function (txt) {
          var parsed;
          try { parsed = JSON.parse(txt); } catch (e) { toast(t("error"), true); return; }
          api("POST", "/api/import", parsed).then(function (j) { toast(t("imported", { m: j.monitors, c: j.channels })); }).catch(fail);
        });
      });
      box.appendChild(h("section", { class: "block" },
        h("h4", { text: t("nas_address") }), f.nas_host, h("div", { class: "hint", text: t("nas_address_hint", { g: s.detected_gateway }) })));
      box.appendChild(h("section", { class: "block" },
        h("h4", { text: t("defaults") }),
        h("div", { class: "row" }, field(t("interval"), f.interval), field(t("timeout"), f.timeout), field(t("failures"), f.failures)),
        h("div", { class: "row" }, field(t("retention"), f.retention_days), field(t("cert_warn"), f.cert_warn_days)),
        h("div", { class: "row" }, h("label", { class: "check" }, f.watch_new_apps, t("watch_new")), field(t("watch_hour"), f.watch_hour)),
        h("div", { class: "row" }, field(t("timezone"), f.timezone, t("timezone_hint", { z: s.env_timezone || "UTC" })), field(t("msg_language"), f.language))));
      box.appendChild(h("section", { class: "block" },
        h("h4", { text: t("public_page") }),
        h("label", { class: "check" }, f.public_enabled, t("public_enable")),
        field(t("public_title"), f.public_title),
        h("label", { text: t("public_link") }), link,
        h("div", { class: "toolbar" }, h("button", {
          text: t("new_link"), onclick: function () {
            api("POST", "/api/public/token", {}).then(function (j) { showLink(j.public_token); }).catch(fail);
          }
        }))));
      box.appendChild(h("div", { class: "toolbar" }, h("div", { class: "spacer" }), h("button", { class: "primary", text: t("save"), onclick: saveAll })));
      box.appendChild(h("section", { class: "block" },
        h("h4", { text: t("change_password") }),
        field(t("current_password"), cur), field(t("new_password"), nw),
        h("div", { class: "toolbar" }, h("button", {
          text: t("change_password"), onclick: function () {
            api("POST", "/api/password", { current: cur.value, new: nw.value }).then(function () {
              cur.value = ""; nw.value = ""; toast(t("password_changed"));
            }).catch(fail);
          }
        }))));
      box.appendChild(h("section", { class: "block" },
        h("h4", { text: t("backup") }),
        h("div", { class: "hint", text: t("backup_hint") }),
        h("div", { class: "toolbar" },
          h("a", { href: "/api/export", class: "pill", download: "appglance-backup.json", text: t("export") }),
          h("button", { text: t("import"), onclick: function () { fileIn.click(); } }), fileIn)));
    }).catch(fail);
  }

  // ------------------------------------------------------------ events
  function openEvents() {
    var box = h("div");
    dialog(t("events"), box, null);
    api("GET", "/api/events").then(function (j) {
      if (!j.events.length) { box.appendChild(h("p", { class: "hint", text: t("no_events") })); return; }
      var ul = h("ul", { class: "list" });
      j.events.forEach(function (e) {
        ul.appendChild(h("li", {},
          h("span", { class: "ev-kind " + e.kind, text: t("ev_" + e.kind) }),
          h("div", { class: "grow" }, h("div", { text: e.text }), h("div", { class: "sub", text: fmtTime(e.ts) }))));
      });
      box.appendChild(ul);
    }).catch(fail);
  }

  // ------------------------------------------------------------ boot
  document.addEventListener("visibilitychange", function () { if (!document.hidden && data) load(); });
  document.addEventListener("DOMContentLoaded", start);
})();
