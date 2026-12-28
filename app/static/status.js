/* Read-only public status page: names, state and uptime only, no addresses. */
(function () {
  "use strict";
  var nav = String((navigator.languages || [navigator.language || "en"])[0]).toLowerCase();
  var lang = nav.indexOf("zh") === 0 ? (/tw|hk|mo|hant/.test(nav) ? "zh-TW" : "zh-CN") : "en";
  function t(k, v) {
    var s = (window.AG_I18N[lang] || {})[k] || window.AG_I18N.en[k] || k;
    Object.keys(v || {}).forEach(function (x) { s = s.split("{" + x + "}").join(v[x]); });
    return s;
  }
  function h(tag, cls, text) {
    var el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined) el.textContent = text;
    return el;
  }
  function pct(v) { return v === null || v === undefined ? "–" : (v >= 99.995 ? "100" : v.toFixed(v >= 99 ? 2 : 1)) + "%"; }
  var token = location.pathname.split("/").pop();

  function load() {
    fetch("/api/public/" + encodeURIComponent(token), { credentials: "omit" }).then(function (r) {
      if (!r.ok) throw new Error(r.status);
      return r.json();
    }).then(draw).catch(function () {
      var root = document.getElementById("status");
      root.textContent = "";
      root.appendChild(h("div", "empty", "404"));
    });
  }

  function draw(d) {
    document.title = d.title;
    document.documentElement.lang = lang;
    var root = document.getElementById("status");
    root.textContent = "";
    var down = d.monitors.filter(function (m) { return m.status === "down"; }).length;
    root.appendChild(h("h1", "", d.title));
    var sum = h("div", "summary " + (down ? "bad" : "ok"));
    sum.appendChild(h("span", "dot " + (down ? "down" : "up")));
    sum.appendChild(h("span", "big", down ? t("status_some_down") : t("status_all_ok")));
    root.appendChild(sum);
    var grid = h("div", "grid");
    d.monitors.forEach(function (m) {
      var tile = h("div", "tile " + m.status);
      var head = h("div", "tile-head");
      head.appendChild(h("span", "dot " + m.status));
      head.appendChild(h("div", "tile-name grow", m.name));
      head.appendChild(h("span", "badge", t(m.status === "unknown" ? "unknown" : m.status)));
      tile.appendChild(head);
      var bars = h("div", "bars");
      for (var i = 0; i < 24; i++) {
        var v = m.bars ? m.bars[i] : null;
        bars.appendChild(h("span", v === null || v === undefined ? "" : v >= 0.999 ? "u" : v <= 0.5 ? "d" : "p"));
      }
      tile.appendChild(bars);
      var meta = h("div", "tile-meta");
      meta.appendChild(h("span", "", t("uptime") + " " + t("last_24h") + ": " + pct(m.uptime_24h)));
      meta.appendChild(h("span", "", t("last_30d") + ": " + pct(m.uptime_30d)));
      tile.appendChild(meta);
      grid.appendChild(tile);
    });
    root.appendChild(grid);
    root.appendChild(h("footer", "", t("status_page_updated", { t: new Date(d.updated * 1000).toLocaleString(lang) })));
  }
  document.addEventListener("DOMContentLoaded", function () { load(); setInterval(load, 60000); });
})();
