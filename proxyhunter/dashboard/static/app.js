/*
 * ProxyHunter dashboard.
 *
 * Data source resolution (first that responds wins):
 *   1. ?data=api|static|checkout selects one of the sources below first
 *   2. ../api/v1/stats            (served by `python main.py serve`)
 *   3. ./results/statistics.json   (static hosting, e.g. GitHub Pages)
 *   4. ../results/statistics.json  (dashboard opened from the repository checkout)
 *   5. ./statistics.json
 *
 * All values coming from the data file are rendered with textContent / SVG
 * attributes only (never innerHTML), so source names or error messages cannot
 * inject markup.
 */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const REFRESH_MS = 60000;
  const PROTOCOL_COLORS = {
    vmess: "#7c5cff",
    vless: "#22d3ee",
    trojan: "#f472b6",
    shadowsocks: "#f59e0b",
    socks5: "#22c55e",
    http: "#60a5fa",
    https: "#3b82f6",
    mtproto: "#a3e635",
  };
  const QUALITY = ["excellent", "good", "average", "poor"];
  let activeSource = null;

  const $ = (id) => document.getElementById(id);

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svg(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs || {}).forEach(([key, value]) => node.setAttribute(key, String(value)));
    return node;
  }

  function fmtNumber(value) {
    if (value === null || value === undefined || Number.isNaN(value)) return "–";
    return Number(value).toLocaleString();
  }

  function fmtMs(value) {
    if (value === null || value === undefined) return "–";
    return `${Math.round(value).toLocaleString()} ms`;
  }

  function fmtPercent(value) {
    if (value === null || value === undefined) return "–";
    return `${(value * 100).toFixed(value >= 0.995 || value === 0 ? 0 : 1)}%`;
  }

  function relativeTime(iso) {
    if (!iso) return "never";
    const then = new Date(iso);
    if (Number.isNaN(then.getTime())) return "–";
    const seconds = Math.round((Date.now() - then.getTime()) / 1000);
    if (seconds < 60) return "just now";
    const units = [["d", 86400], ["h", 3600], ["m", 60]];
    for (const [unit, size] of units) {
      if (seconds >= size) return `${Math.floor(seconds / size)}${unit} ago`;
    }
    return "just now";
  }

  const aggregateView = document.querySelector('meta[name="proxyhunter-view"][content="aggregates"]') !== null;

  function candidateUrls() {
    // The Pages artifact contains aggregates only; never query sibling projects or raw feeds.
    if (aggregateView) return ["./results/statistics.json"];
    const params = new URLSearchParams(window.location.search);
    const urls = [];
    // ?data= selects one of the fixed sources below; URLs from the query string are never
    // fetched, so a crafted link cannot make this page display someone else's data.
    switch (params.get("data")) {
      case "api":
        urls.push("../api/v1/stats");
        break;
      case "static":
        urls.push("./results/statistics.json");
        break;
      case "checkout":
        urls.push("../results/statistics.json");
        break;
      default:
        break;
    }
    urls.push("../api/v1/stats", "./results/statistics.json", "../results/statistics.json", "./statistics.json");
    return urls;
  }

  async function loadStats() {
    const urls = activeSource ? [activeSource, ...candidateUrls()] : candidateUrls();
    let lastError = null;
    for (const url of urls) {
      try {
        const response = await fetch(url, { redirect: "error", cache: "no-store", headers: { Accept: "application/json" } });
        if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
        const data = await response.json();
        if (!data || typeof data !== "object" || !data.totals) throw new Error(`${url}: unexpected format`);
        activeSource = url;
        return data;
      } catch (error) {
        lastError = error;
      }
    }
    throw lastError || new Error("no data source available");
  }

  function renderKpis(stats) {
    const totals = stats.totals || {};
    const tested = (totals.working || 0) + (totals.offline || 0);
    $("kpi-total").textContent = fmtNumber(totals.discovered);
    $("kpi-total-note").textContent = `${fmtNumber(totals.pending || 0)} pending · ${fmtNumber(totals.invalid || 0)} rejected`;
    $("kpi-working").textContent = fmtNumber(totals.working);
    $("kpi-working-note").textContent = tested ? `${fmtPercent((totals.working || 0) / tested)} of tested` : "not tested yet";
    $("kpi-offline").textContent = fmtNumber(totals.offline);
    $("kpi-offline-note").textContent = `${fmtNumber(totals.expired || 0)} expired · ${fmtNumber(totals.untestable || 0)} untestable`;
    $("kpi-latency").textContent = fmtMs(stats.average_latency_ms);
    $("kpi-latency-note").textContent = stats.median_latency_ms != null ? `median ${fmtMs(stats.median_latency_ms)}` : "no working configs";
    const telegram = stats.telegram || {};
    $("kpi-telegram").textContent = `${fmtNumber(telegram.working || 0)} / ${fmtNumber(telegram.total || 0)}`;
    $("kpi-telegram-note").textContent = "working / discovered";
  }

  function renderProtocols(stats) {
    const chart = $("protocol-chart");
    const legend = $("protocol-legend");
    chart.replaceChildren();
    legend.replaceChildren();
    const rows = (stats.protocols || []).filter((row) => row.total > 0);
    const total = rows.reduce((sum, row) => sum + row.total, 0);
    const radius = 46;
    const circumference = 2 * Math.PI * radius;
    chart.appendChild(svg("circle", { cx: 60, cy: 60, r: radius, fill: "none", stroke: "#1d2742", "stroke-width": 16 }));
    let offset = 0;
    rows.forEach((row) => {
      const length = total ? (row.total / total) * circumference : 0;
      const arc = svg("circle", {
        cx: 60,
        cy: 60,
        r: radius,
        fill: "none",
        stroke: PROTOCOL_COLORS[row.protocol] || "#94a3b8",
        "stroke-width": 16,
        "stroke-dasharray": `${Math.max(length - 1.2, 0)} ${circumference}`,
        "stroke-dashoffset": -offset,
        transform: "rotate(-90 60 60)",
      });
      const title = svg("title");
      title.textContent = `${row.protocol}: ${row.total}`;
      arc.appendChild(title);
      chart.appendChild(arc);
      offset += length;

      const item = el("li");
      const dot = el("span", "dot");
      dot.style.background = PROTOCOL_COLORS[row.protocol] || "#94a3b8";
      item.append(dot, el("span", null, row.protocol), el("span", "count", `${fmtNumber(row.working)} / ${fmtNumber(row.total)}`));
      legend.appendChild(item);
    });
    const label = svg("text", { x: 60, y: 60, "text-anchor": "middle", class: "donut-label" });
    label.textContent = fmtNumber(total);
    const sub = svg("text", { x: 60, y: 72, "text-anchor": "middle", class: "donut-sub" });
    sub.textContent = "configs";
    chart.append(label, sub);
    if (!rows.length) legend.appendChild(el("li", "count", "No configurations yet"));
  }

  function renderQuality(stats) {
    const container = $("quality-bars");
    container.replaceChildren();
    const quality = stats.quality || {};
    const max = Math.max(1, ...QUALITY.map((key) => quality[key] || 0));
    QUALITY.forEach((key) => {
      const row = el("div", "bar-row");
      const track = el("div", "bar-track");
      const fill = el("div", `bar-fill q-${key}`);
      track.appendChild(fill);
      row.append(el("span", null, key.charAt(0).toUpperCase() + key.slice(1)), track, el("span", "bar-count", fmtNumber(quality[key] || 0)));
      container.appendChild(row);
      requestAnimationFrame(() => { fill.style.width = `${((quality[key] || 0) / max) * 100}%`; });
    });
  }

  function renderTelegram(stats) {
    const telegram = stats.telegram || {};
    const mtproto = telegram.mtproto || {};
    const socks = telegram.socks5 || {};
    $("tg-mtproto").textContent = `${fmtNumber(mtproto.working || 0)} / ${fmtNumber(mtproto.total || 0)}`;
    $("tg-mtproto-latency").textContent = mtproto.average_latency_ms != null ? `avg ${fmtMs(mtproto.average_latency_ms)}` : "no working proxies";
    $("tg-socks").textContent = `${fmtNumber(socks.working || 0)} / ${fmtNumber(socks.total || 0)}`;
    $("tg-socks-latency").textContent = socks.average_latency_ms != null ? `avg ${fmtMs(socks.average_latency_ms)}` : "no working proxies";
    const ratio = telegram.total ? (telegram.working || 0) / telegram.total : 0;
    $("tg-progress").style.width = `${ratio * 100}%`;
    $("tg-summary").textContent = telegram.total
      ? `${fmtPercent(ratio)} of discovered Telegram proxies are working` + (telegram.average_latency_ms != null ? ` · avg ${fmtMs(telegram.average_latency_ms)}` : "")
      : "No Telegram proxies discovered yet";
  }

  function renderHistory(stats) {
    const chart = $("history-chart");
    chart.replaceChildren();
    const history = (stats.history || []).slice(-60);
    // Use the real rendered size so text and strokes are never distorted.
    const width = Math.max(320, Math.round(chart.getBoundingClientRect().width || 640));
    const height = 240;
    chart.setAttribute("viewBox", `0 0 ${width} ${height}`);
    const pad = { left: 44, right: 52, top: 14, bottom: 28 };
    const innerW = width - pad.left - pad.right;
    const innerH = height - pad.top - pad.bottom;
    for (let i = 0; i <= 4; i += 1) {
      const y = pad.top + (innerH * i) / 4;
      chart.appendChild(svg("line", { x1: pad.left, x2: width - pad.right, y1: y, y2: y, class: "grid-line" }));
      const label = svg("text", { x: pad.left - 8, y: y + 4, "text-anchor": "end", class: "axis-label" });
      label.textContent = `${100 - i * 25}%`;
      chart.appendChild(label);
    }
    if (!history.length) {
      const empty = svg("text", { x: width / 2, y: height / 2, "text-anchor": "middle", class: "empty-label" });
      empty.textContent = "No test history yet";
      chart.appendChild(empty);
      return;
    }
    const step = history.length > 1 ? innerW / (history.length - 1) : 0;
    const x = (i) => pad.left + (history.length > 1 ? i * step : innerW / 2);
    const ySuccess = (v) => pad.top + innerH * (1 - v);
    const latencies = history.map((d) => d.average_latency_ms).filter((v) => v != null);
    const maxLatency = Math.max(1, ...latencies);
    const yLatency = (v) => pad.top + innerH * (1 - v / maxLatency);

    const successPoints = history.map((d, i) => `${x(i)},${ySuccess(d.success_rate || 0)}`);
    const area = `M${x(0)},${pad.top + innerH} L${successPoints.join(" L")} L${x(history.length - 1)},${pad.top + innerH} Z`;
    chart.appendChild(svg("path", { d: area, class: "area-success" }));
    chart.appendChild(svg("polyline", { points: successPoints.join(" "), class: "line-success" }));

    const latencyPoints = history
      .map((d, i) => (d.average_latency_ms != null ? `${x(i)},${yLatency(d.average_latency_ms)}` : null))
      .filter(Boolean);
    if (latencyPoints.length) chart.appendChild(svg("polyline", { points: latencyPoints.join(" "), class: "line-latency" }));

    history.forEach((d, i) => {
      const summary = `${d.date}: ${fmtPercent(d.success_rate)} of ${fmtNumber(d.tests)} tests, avg ${fmtMs(d.average_latency_ms)}`;
      if (d.average_latency_ms != null) {
        const latencyDot = svg("circle", { cx: x(i), cy: yLatency(d.average_latency_ms), r: 3, class: "dot-latency" });
        const latencyTitle = svg("title");
        latencyTitle.textContent = summary;
        latencyDot.appendChild(latencyTitle);
        chart.appendChild(latencyDot);
      }
      const dot = svg("circle", { cx: x(i), cy: ySuccess(d.success_rate || 0), r: 3, class: "dot-success" });
      const title = svg("title");
      title.textContent = summary;
      dot.appendChild(title);
      chart.appendChild(dot);
    });
    if (history.length === 1) {
      // A single day draws no lines: state the values instead of leaving an almost empty chart.
      const only = history[0];
      const note = svg("text", { x: width / 2, y: pad.top + innerH * 0.4, "text-anchor": "middle", class: "empty-label" });
      note.textContent = `First day of history: ${fmtPercent(only.success_rate)} of ${fmtNumber(only.tests)} tests succeeded, average latency ${fmtMs(only.average_latency_ms)}`;
      chart.appendChild(note);
    }
    const labelEvery = Math.max(1, Math.ceil(history.length / 8));
    history.forEach((d, i) => {
      if (i % labelEvery !== 0 && i !== history.length - 1) return;
      const label = svg("text", { x: x(i), y: height - 8, "text-anchor": "middle", class: "axis-label" });
      label.textContent = String(d.date).slice(5);
      chart.appendChild(label);
    });
    const maxLabel = svg("text", { x: width - pad.right + 8, y: pad.top + 4, class: "axis-label" });
    maxLabel.textContent = `${Math.round(maxLatency)}ms`;
    chart.appendChild(maxLabel);
  }

  function renderSources(stats) {
    const body = $("sources-table").querySelector("tbody");
    body.replaceChildren();
    const sources = stats.sources || [];
    const failing = sources.filter((s) => s.consecutive_failures > 0).length;
    $("sources-hint").textContent = `${sources.length} sources · ${failing} currently failing`;
    if (!sources.length) {
      const row = el("tr");
      const cell = el("td", null, "No sources recorded yet");
      cell.colSpan = 9;
      row.appendChild(cell);
      body.appendChild(row);
      return;
    }
    sources
      .slice()
      .sort(
        (a, b) =>
          Number(Boolean(b.enabled)) - Number(Boolean(a.enabled)) ||
          (b.working || 0) - (a.working || 0) ||
          (b.configs || 0) - (a.configs || 0) ||
          String(a.name).localeCompare(String(b.name)),
      )
      .forEach((source) => {
        const row = el("tr");
        const nameCell = el("td");
        nameCell.appendChild(el("span", "source-name", source.name));
        if (source.location) {
          const location = el("span", "location", source.location);
          location.title = source.location;
          nameCell.appendChild(location);
        }
        const reliability = el("td");
        const wrap = el("div", "rel");
        const track = el("div", "bar-track");
        const fill = el("div", "bar-fill q-good");
        fill.style.width = `${Math.round((source.reliability || 0) * 100)}%`;
        track.appendChild(fill);
        wrap.append(track, el("span", "bar-count", fmtPercent(source.reliability)));
        reliability.appendChild(wrap);

        const status = el("td");
        let badge;
        if (!source.enabled) badge = el("span", "badge badge-idle", "disabled");
        else if (source.cooldown_until) {
          badge = el("span", "badge badge-fail", `paused ×${source.consecutive_failures}`);
          badge.title = `Failed ${source.consecutive_failures} times in a row; next attempt after ${source.cooldown_until}`;
        } else if (source.consecutive_failures > 0) {
          badge = el("span", "badge badge-fail", `failing ×${source.consecutive_failures}`);
          if (source.last_error) badge.title = source.last_error;
        } else if (source.last_fetch_at) badge = el("span", "badge badge-ok", "ok");
        else badge = el("span", "badge badge-idle", "pending");
        status.appendChild(badge);

        const configsCell = el("td", "num", fmtNumber(source.configs));
        const rejected = Object.entries(source.last_rejected || {}).sort((a, b) => b[1] - a[1]);
        if (rejected.length) {
          configsCell.title = `Last fetch rejected ${fmtNumber(source.last_invalid_count)} invalid links: ${rejected
            .map(([category, count]) => `${category} ${fmtNumber(count)}`)
            .join(", ")}`;
        }
        row.append(
          nameCell,
          el("td", null, source.type),
          el("td", `trust-${source.trust}`, source.trust),
          configsCell,
          el("td", "num", fmtNumber(source.working)),
          reliability,
          el("td", "num", fmtPercent(source.fetch_success_rate)),
          el("td", null, relativeTime(source.last_fetch_at)),
          status,
        );
        body.appendChild(row);
      });
  }

  function renderMeta(stats) {
    $("last-collection").textContent = relativeTime(stats.last_collection_at);
    $("last-collection").title = stats.last_collection_at || "";
    $("last-test").textContent = relativeTime(stats.last_test_at);
    $("last-test").title = stats.last_test_at || "";
    $("footer-version").textContent = `ProxyHunter ${stats.version || ""}`.trim();
    $("data-source").textContent = `data: ${activeSource} · generated ${relativeTime(stats.generated_at)}`;
    const pill = $("status-pill");
    const working = (stats.totals || {}).working || 0;
    pill.className = "pill " + (working > 0 ? "ok" : (stats.totals || {}).discovered ? "warn" : "bad");
    pill.textContent = working > 0 ? `${fmtNumber(working)} working` : "no working configs";
    if (activeSource && !activeSource.includes("api/v1")) $("docs-link").classList.add("hidden");
  }


  // ------------------------------------------------------------------ v2 panels

  const FAILURE_LABELS = {
    timeout: "Timeout",
    unreachable: "Unreachable",
    dns: "DNS failure",
    tls: "TLS error",
    certificate: "Certificate",
    handshake: "Handshake rejected",
    tunnel: "No traffic through proxy",
    unstable: "Unstable",
    invalid: "Invalid",
    blocked: "Blocked by policy",
    expired: "Expired",
    unsupported: "Unsupported transport",
    error: "Other error",
  };

  function safeClass(value) {
    return String(value || "").toLowerCase().replace(/[^a-z]/g, "");
  }

  function barRow(label, value, max, fillClass, display) {
    const row = el("div", "bar-row");
    const track = el("div", "bar-track");
    const fill = el("div", `bar-fill ${fillClass}`);
    track.appendChild(fill);
    row.append(el("span", null, label), track, el("span", "bar-count", display));
    requestAnimationFrame(() => { fill.style.width = `${max ? (value / max) * 100 : 0}%`; });
    return row;
  }

  function renderFailures(stats) {
    const container = $("failure-bars");
    container.replaceChildren();
    const totals = (stats.failures || {}).total || {};
    const rows = Object.entries(totals)
      .filter(([, count]) => Number(count) > 0)
      .sort((a, b) => b[1] - a[1]);
    if (!rows.length) {
      container.appendChild(el("p", "hint", "No failed tests recorded yet"));
      return;
    }
    const max = Math.max(...rows.map(([, count]) => Number(count)));
    rows.forEach(([kind, count]) => {
      container.appendChild(barRow(FAILURE_LABELS[kind] || kind, Number(count), max, `f-${safeClass(kind)}`, fmtNumber(count)));
    });
  }

  function renderLatency(stats) {
    const container = $("latency-bars");
    container.replaceChildren();
    const rows = (stats.protocols || [])
      .filter((row) => row.average_latency_ms !== null && row.average_latency_ms !== undefined)
      .sort((a, b) => a.average_latency_ms - b.average_latency_ms);
    if (!rows.length) {
      container.appendChild(el("p", "hint", "No working configurations yet"));
      return;
    }
    const max = Math.max(...rows.map((row) => row.average_latency_ms));
    rows.forEach((row) => {
      container.appendChild(barRow(row.protocol, row.average_latency_ms, max, "latency", fmtMs(row.average_latency_ms)));
    });
  }

  // Proxy table. Live mode uses the API (server-side filters); static mode (GitHub Pages)
  // reads results/working-configs.json and filters in the browser. Share links in the
  // data are never read or displayed.
  const proxyState = { page: 1, pageSize: 25, protocol: "", status: "working", sort: "score", search: "" };
  const staticCache = { url: null, items: null };
  let proxyTicket = 0;

  function apiBase() {
    if (!activeSource || !activeSource.includes("api/v1")) return null;
    return activeSource.replace(/stats(\?.*)?$/, "");
  }

  function staticConfigsUrl() {
    if (aggregateView) return null;
    if (!activeSource || !/statistics\.json(\?.*)?$/.test(activeSource)) return null;
    return activeSource.replace(/statistics\.json(\?.*)?$/, "working-configs.json");
  }

  async function fetchJson(url) {
    const response = await fetch(url, { cache: "no-store", headers: { Accept: "application/json" } });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return response.json();
  }

  function sortItems(items, sort) {
    const latency = (item) => (item.latency_ms === null || item.latency_ms === undefined ? Infinity : item.latency_ms);
    const copy = items.slice();
    if (sort === "latency") copy.sort((a, b) => latency(a) - latency(b));
    else if (sort === "last_checked") copy.sort((a, b) => String(b.last_checked_at || "").localeCompare(String(a.last_checked_at || "")));
    else copy.sort((a, b) => (b.quality_score || 0) - (a.quality_score || 0) || latency(a) - latency(b));
    return copy;
  }

  async function loadProxyPage() {
    const base = apiBase();
    if (base) {
      const params = new URLSearchParams({
        page: String(proxyState.page),
        page_size: String(proxyState.pageSize),
        sort: proxyState.sort,
        order: proxyState.sort === "latency" ? "asc" : "desc",
        status: proxyState.status,
      });
      if (proxyState.protocol) params.append("protocol", proxyState.protocol);
      if (proxyState.search) params.set("q", proxyState.search);
      const page = await fetchJson(`${base}configs?${params.toString()}`);
      return { items: page.items || [], total: page.total || 0, page: page.page || 1, pages: page.pages || 0, mode: "api" };
    }
    const url = staticConfigsUrl();
    if (!url) return { items: [], total: 0, page: 1, pages: 0, mode: "unavailable" };
    if (staticCache.url !== url || !staticCache.items) {
      const data = await fetchJson(url);
      staticCache.items = Array.isArray(data.configs) ? data.configs : [];
      staticCache.url = url;
    }
    const needle = proxyState.search.toLowerCase();
    const filtered = staticCache.items.filter(
      (item) =>
        (!proxyState.protocol || item.protocol === proxyState.protocol) &&
        (!needle || String(item.host || "").toLowerCase().includes(needle)),
    );
    const items = sortItems(filtered, proxyState.sort);
    const pages = items.length ? Math.ceil(items.length / proxyState.pageSize) : 0;
    const page = Math.min(proxyState.page, Math.max(pages, 1));
    const start = (page - 1) * proxyState.pageSize;
    return { items: items.slice(start, start + proxyState.pageSize), total: items.length, page, pages, mode: "static" };
  }

  function endpointLabel(item) {
    const host = String(item.host || "");
    return host.includes(":") ? `[${host}]:${item.port}` : `${host}:${item.port}`;
  }

  function transportLabel(item) {
    const parts = [item.network, item.security].filter((value) => value && value !== "none");
    return parts.join(" / ") || "tcp";
  }

  function renderProxyRows(page) {
    const body = $("proxies-table").querySelector("tbody");
    body.replaceChildren();
    if (!page.items.length) {
      const row = el("tr");
      const message = page.mode === "unavailable" ? "Proxy list not available for this data source" : "No matching configurations";
      const cell = el("td", null, message);
      cell.colSpan = 8;
      row.appendChild(cell);
      body.appendChild(row);
    }
    page.items.forEach((item) => {
      const row = el("tr");
      const protocolCell = el("td");
      const wrap = el("span", "proto");
      const dot = el("span", "dot");
      dot.style.background = PROTOCOL_COLORS[item.protocol] || "#94a3b8";
      wrap.append(dot, el("span", null, item.protocol));
      protocolCell.appendChild(wrap);
      const scoreCell = el("td", "num");
      if (item.status === "working") {
        scoreCell.append(
          el("span", null, `${Number(item.quality_score || 0).toFixed(1)} `),
          el("span", `badge badge-${safeClass(item.quality_category)}`, item.quality_category),
        );
      } else {
        scoreCell.textContent = "untested";
      }
      const confidence = item.confidence || null;
      row.append(
        protocolCell,
        el("td", "endpoint", endpointLabel(item)),
        el("td", null, transportLabel(item)),
        scoreCell,
        el("td", confidence ? `confidence-${safeClass(confidence)}` : null, confidence || "–"),
        el("td", "num", fmtMs(item.latency_ms)),
        el("td", null, relativeTime(item.last_checked_at)),
        el("td", null, (item.sources || []).join(", ") || "–"),
      );
      body.appendChild(row);
    });
    proxyState.page = page.page || 1;
    $("proxy-page").textContent = page.total
      ? `page ${page.page} of ${page.pages} · ${fmtNumber(page.total)} configs`
      : "0 configs";
    $("proxy-prev").disabled = page.page <= 1;
    $("proxy-next").disabled = !page.pages || page.page >= page.pages;
    $("proxy-status").disabled = page.mode !== "api";
    const hints = { api: "live data from the API", static: "published working configurations (static data)" };
    $("proxies-hint").textContent = hints[page.mode] || "";
  }

  async function refreshProxies() {
    const ticket = ++proxyTicket;
    try {
      const page = await loadProxyPage();
      if (ticket === proxyTicket) renderProxyRows(page);
    } catch (error) {
      if (ticket !== proxyTicket) return;
      renderProxyRows({ items: [], total: 0, page: 1, pages: 0, mode: "unavailable" });
      $("proxies-hint").textContent = `could not load proxies: ${error.message}`;
    }
  }

  function bindProxyControls() {
    let searchTimer = null;
    $("proxy-filters").addEventListener("submit", (event) => event.preventDefault());
    $("proxy-search").addEventListener("input", (event) => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        proxyState.search = String(event.target.value || "").trim().slice(0, 64);
        proxyState.page = 1;
        refreshProxies();
      }, 300);
    });
    ["proxy-protocol", "proxy-status", "proxy-sort"].forEach((id) => {
      $(id).addEventListener("change", () => {
        proxyState.protocol = $("proxy-protocol").value;
        proxyState.status = $("proxy-status").value;
        proxyState.sort = $("proxy-sort").value;
        proxyState.page = 1;
        refreshProxies();
      });
    });
    $("proxy-prev").addEventListener("click", () => {
      if (proxyState.page > 1) {
        proxyState.page -= 1;
        refreshProxies();
      }
    });
    $("proxy-next").addEventListener("click", () => {
      proxyState.page += 1;
      refreshProxies();
    });
  }

  let lastStats = null;

  async function refresh() {
    const banner = $("error-banner");
    try {
      const stats = await loadStats();
      lastStats = stats;
      banner.classList.add("hidden");
      renderKpis(stats);
      renderProtocols(stats);
      renderQuality(stats);
      renderTelegram(stats);
      renderHistory(stats);
      renderSources(stats);
      renderFailures(stats);
      renderLatency(stats);
      renderMeta(stats);
      staticCache.items = null; // pick up freshly published files on every refresh
      refreshProxies();
    } catch (error) {
      banner.textContent = `Could not load statistics: ${error.message}`;
      banner.classList.remove("hidden");
      const pill = $("status-pill");
      pill.className = "pill bad";
      pill.textContent = "offline";
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("refresh-button").addEventListener("click", refresh);
    bindProxyControls();
    let resizeTimer = null;
    window.addEventListener("resize", () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => { if (lastStats) renderHistory(lastStats); }, 150);
    });
    refresh();
    setInterval(refresh, REFRESH_MS);
  });
})();
