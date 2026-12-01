/* WifiScope UI. Text only (Kit.el); canvases for charts. */
(() => {
  "use strict";
  const { $, el, clear, toast, api, post, num, ago, initTheme, confirmDialog, chart, css } = window.Kit;
  initTheme($("#theme"));
  const S = { view: "networks", status: null, nets: [], connBssid: "", band: "", q: "", openOnly: false, sort: { key: "signal", dir: -1 }, scans: -1, channels: null, sig: null, minutes: 5, timer: null };

  const unit = () => (S.status && S.status.settings.units === "dbm" ? "dbm" : "percent");
  const sigText = (pct, dbm) => (unit() === "dbm" ? dbm + " dBm" : pct + "%");
  const sigClass = (p) => (p >= 65 ? "good" : p >= 40 ? "ok" : "poor");
  const hue = (s) => { let h = 0; for (const c of s || "?") h = (h * 31 + c.charCodeAt(0)) % 360; return h; };

  const TITLES = { networks: "Networks", channels: "Channels", signal: "Signal graph", capture: "Packet capture", viewer: "Packet viewer", settings: "Settings & about" };
  function show(v) {
    S.view = v;
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === v));
    $("#view-title").textContent = TITLES[v];
    for (const k of Object.keys(TITLES)) $("#v-" + k).hidden = k !== v;
    if (v === "channels") loadChannels(); else if (v === "signal") loadSignal(); else if (v === "capture") loadCapture(true); else if (v === "settings") renderSettings();
  }
  document.querySelectorAll(".nav-btn").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));

  // ------------------------------------------------------------------ polling
  async function tick() {
    try {
      S.status = await api("/api/status");
      renderStatus();
      if (S.status.scans !== S.scans) { S.scans = S.status.scans; await loadNetworks(); if (S.view === "channels") await loadChannels(); }
      if (S.view === "signal") await loadSignal();
      if (S.view === "capture") await loadCapture(false);
    } catch (e) { $("#status").textContent = "Cannot reach WifiScope: " + e.message; $("#status").className = "status error"; }
    clearTimeout(S.timer); S.timer = setTimeout(tick, document.hidden ? 8000 : S.view === "capture" && S.cap && S.cap.state !== "idle" ? 1000 : 2000);
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) tick(); });
  async function loadNetworks() { const r = await api("/api/networks"); S.nets = r.networks; S.connBssid = r.connected_bssid; renderNets(); }

  // ------------------------------------------------------------------ status, banners, cards
  function renderStatus() {
    const st = S.status;
    $("#status").className = "status";
    $("#status").textContent = st.scanning ? "Scanning…" : st.last_scan ? "Last scan " + ago(st.last_scan) : "Starting…";
    $("#side-text").textContent = st.state === "ok" ? (st.connected ? "Connected to " + st.connected.ssid : "Not connected") + " · " + st.aps + " access points" : st.state === "location" ? "Needs location access" : st.state === "no_adapter" ? "No Wi-Fi adapter" : st.state === "starting" ? "Starting…" : st.message || "Problem";
    $("#n-aps").textContent = st.aps ? String(st.aps) : "";
    $("#btn-scan").disabled = st.scanning;
    const box = clear($("#banners"));
    if (st.state === "location") {
      const open = el("button", { type: "button", className: "primary", text: "Open location settings" });
      open.addEventListener("click", async () => { try { const r = await post("/api/open-location", {}); if (!r.ok) toast(r.error, true); } catch (e) { toast(e.message, true); } });
      box.appendChild(el("div", { className: "notice warn" }, el("b", { text: "Windows is hiding nearby Wi-Fi networks from apps. " }), el("span", { text: "Turn on Settings → Privacy & security → Location → “Location services” and “Let desktop apps access your location”, then press Scan now. WifiScope only needs this permission to read the list of networks; it does not use your location." }), el("div", { className: "actions" }, open)));
    } else if (st.state === "no_adapter" || st.state === "service" || st.state === "error") {
      box.appendChild(el("div", { className: "notice danger" }, el("b", { text: st.message + " " }), st.state === "no_adapter" ? el("span", { text: "Check that the PC has a Wi-Fi adapter and that Wi-Fi / Airplane mode is off. Wired-only desktops have nothing to scan." }) : null, st.detail ? el("div", { className: "small muted", text: "Windows said: " + st.detail }) : null));
    } else if (st.state === "empty") {
      box.appendChild(el("p", { className: "notice", text: st.message }));
    }
    renderCards();
  }
  function renderCards() {
    const st = S.status, c = clear($("#cards"));
    const card = (l, v, sub, cls) => el("div", { className: "card" + (cls ? " " + cls : "") }, el("div", { className: "label", text: l }), el("div", { className: "value", text: v }), el("div", { className: "sub", text: sub || "" }));
    c.appendChild(card("Access points", num(st.aps), num(st.ssids) + " named network" + (st.ssids === 1 ? "" : "s") + (st.hidden ? ", " + st.hidden + " hidden" : "")));
    c.appendChild(card("Open networks", num(st.open), st.open ? "no password: be careful" : "none nearby"));
    const k = st.connected;
    c.appendChild(card("Connected", k ? k.ssid || "(hidden)" : "No", k ? sigText(k.signal, k.rssi) + " · ch " + k.channel + " · " + (k.band || "?") + " GHz" : "not on Wi-Fi"));
    const rec = S.channels && S.channels.bands ? S.channels.bands.filter((b) => b.recommended).map((b) => b.label.replace(" GHz", "") + ": ch " + b.recommended.ch).join("  ·  ") : "";
    c.appendChild(card("Best channels", rec || "see Channels", "least crowded per band", "compact"));
  }

  // ------------------------------------------------------------------ networks table
  document.querySelectorAll(".chips [data-band]").forEach((b) => b.addEventListener("click", () => { document.querySelectorAll(".chips [data-band]").forEach((x) => x.classList.toggle("on", x === b)); S.band = b.dataset.band; renderNets(); }));
  $("#q").addEventListener("input", () => { S.q = $("#q").value.trim().toLowerCase(); renderNets(); });
  $("#f-open").addEventListener("change", () => { S.openOnly = $("#f-open").checked; renderNets(); });
  document.querySelectorAll("button.th").forEach((b) => b.addEventListener("click", () => {
    const k = b.dataset.sort; S.sort = { key: k, dir: S.sort.key === k ? -S.sort.dir : (k === "signal" ? -1 : 1) }; renderNets();
  }));
  function renderNets() {
    document.querySelectorAll("button.th").forEach((b) => { const on = b.dataset.sort === S.sort.key; b.className = "th" + (on ? " sorted" + (S.sort.dir > 0 ? " asc" : "") : ""); });
    let rows = S.nets.filter((n) => (!S.band || n.band === S.band) && (!S.openOnly || n.open) && (!S.q || (n.ssid || "(hidden)").toLowerCase().includes(S.q) || n.bssid.includes(S.q)));
    const k = S.sort.key, d = S.sort.dir;
    rows.sort((a, b) => { const x = a[k], y = b[k]; const c = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true }); return (c || b.signal - a.signal) * d; });
    const tb = clear($("#rows"));
    for (const n of rows) {
      const name = el("td", { className: "ssid", title: n.ssid || "(hidden network)" }, n.ssid || "(hidden)");
      if (n.hidden) name.classList.add("muted");
      if (n.bssid === S.connBssid) name.appendChild(el("span", { className: "badge you", text: "YOU" }));
      if (n.open) name.appendChild(el("span", { className: "badge open", text: "OPEN" }));
      const fill = el("span", { className: sigClass(n.signal) }); fill.style.width = n.signal + "%";
      const sig = el("td", {}, el("span", { className: "sig" }, el("span", { className: "bar" }, fill), el("span", { text: sigText(n.signal, n.dbm) })));
      tb.appendChild(el("tr", { className: n.bssid === S.connBssid ? "me" : "" }, name, el("td", { className: "mono", text: n.bssid }), sig, el("td", { text: String(n.channel) }), el("td", { text: n.band + " GHz" }),
        el("td", { className: n.open ? "sec-open" : "", text: n.security }), el("td", { text: n.gen || n.radio || "" })));
    }
    const none = !rows.length, st = S.status;
    $("#empty").hidden = !none;
    $("#empty").textContent = !S.nets.length ? (st && st.state === "ok" ? "No networks." : st && st.state !== "starting" ? "No networks to show. See the message above." : "Scanning…") : "No networks match the filter.";
  }

  // ------------------------------------------------------------------ channels
  async function loadChannels() { try { S.channels = await api("/api/channels"); renderBands(); renderCards(); } catch (e) { toast(e.message, true); } }
  function renderBands() {
    const box = clear($("#bands"));
    if (!S.channels) return;
    for (const b of S.channels.bands) {
      const p = el("div", { className: "panel band-panel" });
      p.appendChild(el("h2", {}, b.label, el("span", { className: "small muted", text: b.seen ? num(b.ap_count) + " access point" + (b.ap_count === 1 ? "" : "s") : "" })));
      if (!b.seen) { p.appendChild(el("p", { className: "muted", text: "No networks seen on " + b.label + (b.band === "6" ? " (needs a Wi-Fi 6E/7 adapter and router)." : ". Your adapter may not support this band, or nothing nearby uses it.") })); box.appendChild(p); continue; }
      if (b.recommended) {
        const r = b.recommended;
        p.appendChild(el("p", { className: "rec" }, el("b", { text: "Recommended: channel " + r.ch }), " — " + r.reason, r.alternatives.length ? el("span", { className: "alts", text: "  Next best: " + r.alternatives.map((a) => "ch " + a.ch).join(", ") + "." }) : null));
      }
      const cv = el("canvas", { className: "arcs", height: "230", "aria-label": b.label + " channel chart" });
      p.appendChild(cv); box.appendChild(p);
      drawBand(cv, b);
    }
  }
  function drawBand(canvas, b) {
    const dpr = window.devicePixelRatio || 1, w = canvas.clientWidth || 800, h = canvas.clientHeight || 230;
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    const g = canvas.getContext("2d"); g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, w, h);
    const chans = b.channels.map((r) => r.ch), n = chans.length, padL = 36, padR = 14, padT = 18, padB = 24, pw = w - padL - padR, ph = h - padT - padB;
    const wide = b.band === "2.4", half = wide ? 2 : 0.55, margin = wide ? 2.2 : 0.8;
    const X = (i) => padL + ((i + margin) / (n - 1 + 2 * margin)) * pw, Y = (pct) => padT + ph - (pct / 100) * ph;
    const idx = new Map(chans.map((c, i) => [c, i]));
    g.font = "11px Segoe UI, system-ui, sans-serif"; g.strokeStyle = css("--grid"); g.fillStyle = css("--muted"); g.lineWidth = 1; g.textAlign = "right";
    for (const v of [0, 25, 50, 75, 100]) { const y = Math.round(Y(v)) + 0.5; g.beginPath(); g.moveTo(padL, y); g.lineTo(w - padR, y); g.stroke(); const dbm = Math.round(v / 2 - 100); g.fillText(unit() === "dbm" ? String(dbm) : v + "%", padL - 5, y + 3); }
    g.textAlign = "center";
    chans.forEach((c, i) => { if (n <= 32 || i % 4 === 0 || (b.recommended && c === b.recommended.ch) || (b.current && c === b.current.ch)) g.fillText(String(c), X(i), h - 8); });
    if (b.recommended && idx.has(b.recommended.ch)) {
      const i = idx.get(b.recommended.ch), x0 = X(i - half), x1 = X(i + half);
      g.fillStyle = css("--ok"); g.globalAlpha = 0.14; g.fillRect(x0, padT, x1 - x0, ph); g.globalAlpha = 1;
      g.fillStyle = css("--ok"); g.fillText("best", X(i), padT - 5);
    }
    if (b.current && idx.has(b.current.ch)) {
      const x = X(idx.get(b.current.ch)); g.strokeStyle = css("--accent-2"); g.setLineDash([5, 4]); g.beginPath(); g.moveTo(x, padT); g.lineTo(x, padT + ph); g.stroke(); g.setLineDash([]);
      g.fillStyle = css("--accent-2"); g.fillText("you", x, padT + ph + 0); 
    }
    const aps = b.aps.slice().sort((a, c) => a.signal - c.signal);
    for (const a of aps) {
      if (!idx.has(a.channel)) continue;
      const i = idx.get(a.channel), cx = X(i), x0 = X(i - half), x1 = X(i + half), top = Y(a.signal), base = Y(0), color = "hsl(" + hue(a.ssid) + " 70% 58%)";
      const mine = S.connBssid === a.bssid;
      g.beginPath(); g.moveTo(x0, base); g.bezierCurveTo(x0 + (cx - x0) * 0.35, base, cx - (cx - x0) * 0.4, top, cx, top); g.bezierCurveTo(cx + (x1 - cx) * 0.4, top, x1 - (x1 - cx) * 0.35, base, x1, base);
      g.globalAlpha = 0.28; g.fillStyle = color; g.fill(); g.globalAlpha = 1; g.strokeStyle = color; g.lineWidth = mine ? 3 : 1.6; g.stroke();
      g.fillStyle = css("--text"); g.textAlign = "center"; g.font = (mine ? "bold " : "") + "11px Segoe UI, system-ui, sans-serif";
      const label = (a.ssid || "(hidden)").slice(0, 18); g.fillText(label, cx, Math.max(padT + 8, top - 4));
    }
  }

  // ------------------------------------------------------------------ signal graph
  document.querySelectorAll(".chips [data-min]").forEach((b) => b.addEventListener("click", () => { document.querySelectorAll(".chips [data-min]").forEach((x) => x.classList.toggle("on", x === b)); S.minutes = Number(b.dataset.min); loadSignal(); }));
  async function loadSignal() {
    try { S.sig = await api("/api/signal?minutes=" + S.minutes); } catch (e) { return; }
    renderSignal();
  }
  function renderSignal() {
    const r = S.sig, c = r.connected, card = clear($("#conn-card"));
    if (!c) {
      card.appendChild(el("h2", { text: "Not connected to Wi-Fi" })); card.appendChild(el("p", { className: "muted", text: r.state === "ok" || r.state === "empty" ? "Connect to a network to see its live signal here." : "Wi-Fi is not available right now. See the Networks page for details." }));
    } else {
      card.appendChild(el("h2", { text: c.ssid || "(hidden network)" }));
      const kv = (k, v) => el("div", {}, el("div", { className: "k", text: k }), el("div", { className: "v", text: v == null || v === "" ? "—" : String(v) }));
      card.appendChild(el("div", { className: "conn-grid" }, kv("Signal now", sigText(c.signal, c.rssi)), kv("Channel", c.channel + (c.band ? " (" + c.band + " GHz)" : "")), kv("Access point", c.bssid), kv("Wi-Fi", (c.gen || c.radio) + (c.radio && c.gen ? " · " + c.radio : "")),
        kv("Link speed", c.rx != null ? num(c.rx, 1) + " Mbps down / " + num(c.tx, 1) + " up" : null), kv("Security", c.security), kv("Adapter", c.description || c.name)));
    }
    const pts = r.points, dbm = unit() === "dbm", val = (p) => (p.signal == null ? null : dbm ? (p.rssi != null ? p.rssi : Math.round(p.signal / 2 - 100)) : p.signal);
    const marks = []; let prev = null;
    for (const p of pts) { if (p.bssid && prev && p.bssid !== prev) marks.push([p.t, css("--warn")]); if (p.bssid) prev = p.bssid; }
    const cv = $("#sig-chart");
    chart(cv, [{ name: "Signal", color: css("--accent-2"), points: pts.filter((p) => p.signal != null).map((p) => [p.t, val(p)]) }],
      { yMin: dbm ? -100 : 0, yMax: dbm ? -30 : 100, tMin: pts.length ? Math.min(pts[0].t, Date.now() / 1000 - r.minutes * 60) : Date.now() / 1000 - r.minutes * 60, tMax: Date.now() / 1000, marks, maxGap: 8, fmtY: (v) => Math.round(v) + (dbm ? " dBm" : "%"),
        hline: dbm ? { v: -80, label: "weak", color: css("--danger") } : { v: 40, label: "weak below 40%", color: css("--danger") }, empty: "No signal samples yet" });
    const vals = pts.map(val).filter((v) => v != null);
    $("#sig-stats").textContent = vals.length ? "Min " + Math.min(...vals) + (dbm ? " dBm" : "%") + " · Average " + Math.round(vals.reduce((a, b) => a + b, 0) / vals.length) + (dbm ? " dBm" : "%") + " · Max " + Math.max(...vals) + (dbm ? " dBm" : "%") + " · " + vals.length + (vals.length === 1 ? " sample · " : " samples · ") + marks.length + " roam" + (marks.length === 1 ? "" : "s") : "";
  }

  // ------------------------------------------------------------------ settings, scan, quit
  function renderSettings() { const st = S.status; if (!st) return; $("#o-interval").value = String(st.settings.interval); $("#o-units").value = st.settings.units; }
  async function save(body) { try { await post("/api/settings", body); toast("Saved"); await tick(); renderNets(); if (S.view === "channels") renderBands(); } catch (e) { toast(e.message, true); } }
  $("#o-interval").addEventListener("change", () => save({ interval: Number($("#o-interval").value) }));
  $("#o-units").addEventListener("change", () => save({ units: $("#o-units").value }));
  $("#btn-scan").addEventListener("click", async () => {
    try { const r = await post("/api/scan", {}); if (!r.started) toast("A scan just ran. Give it a few seconds."); } catch (e) { toast(e.message, true); }
    setTimeout(tick, 300);
  });
  $("#btn-quit").addEventListener("click", async () => {
    if (await confirmDialog("Quit WifiScope?", "Scanning stops and this window closes.", "Quit", true)) { try { await post("/api/quit", {}); } catch { /* going away */ } document.body.textContent = "WifiScope has quit. You can close this window."; }
  });

  // ------------------------------------------------------------------ packet capture
  const bytes = window.Kit.bytes, dur = window.Kit.dur;
  const CAPFIELDS = ["c-adapter", "c-pktsize", "c-seconds", "c-packets", "c-ip", "c-port", "c-proto", "c-maxmb"];
  let capFolderTouched = false, capBusy = false, capAdapterTouched = false, capFiles = [], capPrevState = "idle", capAuto = "";
  async function loadCapture(force) {
    try {
      const c = await api("/api/capture" + (force ? "?refresh=1" : ""));
      try { const f = await api("/api/captures"); capFiles = f.files || []; c.files = capFiles; } catch (e) { c.files = capFiles; }
      S.cap = c; renderCapture(c);
    } catch (e) { toast(e.message, true); }
  }
  function renderCapture(c) {
    $("#cap-honest").textContent = c.honesty;
    $("#n-cap").textContent = c.state === "running" ? "●" : "";
    const box = clear($("#cap-banners")), live = c.state !== "idle", usable = c.pktmon && c.admin;
    if (!c.pktmon) {
      box.appendChild(el("div", { className: "notice danger" }, el("b", { text: "Packet Monitor (pktmon) was not found. " }), el("span", { text: "Windows 10 version 1809 or newer includes it. Packet capture is unavailable on this PC." })));
    } else if (!c.admin) {
      const b = el("button", { type: "button", className: "primary", text: "Restart as administrator" });
      b.addEventListener("click", elevate);
      box.appendChild(el("div", { className: "notice warn" }, el("b", { text: "Run as administrator to capture. " }), el("span", { text: "Windows only lets administrators use Packet Monitor. WifiScope can restart itself with a Windows permission prompt (UAC); you can also right-click WifiScope.exe and choose “Run as administrator”." }), el("div", { className: "actions" }, b)));
    }
    if (c.notice) box.appendChild(el("div", { className: "notice" }, el("span", { text: c.notice })));
    if (c.message) box.appendChild(el("div", { className: "notice danger" }, el("span", { text: c.message })));
    if (c.adapters_error) box.appendChild(el("div", { className: "notice warn" }, el("span", { text: c.adapters_error })));
    // adapter list (only rebuilt when it changes, so the user's choice is kept)
    const sel = $("#c-adapter"), key = JSON.stringify((c.adapters || []).map((a) => a.id + a.name));
    if (sel.dataset.key !== key) {
      const keep = sel.value; clear(sel);
      sel.appendChild(el("option", { value: "nics", text: "All network adapters" }));
      for (const a of c.adapters || []) sel.appendChild(el("option", { value: String(a.id), text: a.name + (a.medium ? " (" + a.medium + ")" : "") }));
      sel.value = capAdapterTouched && [...sel.options].some((o) => o.value === keep) ? keep : (c.adapters && c.adapters[0] && c.adapters[0].medium === "Wi-Fi" ? String(c.adapters[0].id) : "nics");
      sel.dataset.key = key;
    }
    if (!capFolderTouched && document.activeElement !== $("#c-folder")) $("#c-folder").value = c.folder || "";
    for (const id of CAPFIELDS.concat(["c-folder", "c-browse"])) $("#" + id).disabled = live;
    $("#cap-start").disabled = live || !usable || capBusy;
    $("#cap-start-hint").textContent = !c.pktmon ? "" : !c.admin ? "Needs administrator rights." : "";
    $("#cap-live-panel").hidden = !c.run;
    if (c.run) renderLive(c.run);
    const last = c.last;
    $("#cap-result").hidden = !last;
    if (last) renderLast(c, last);
    renderCapFiles(c.files || capFiles);
    if (capPrevState !== "idle" && c.state === "idle" && last && last.valid && last.file && capAuto !== last.file) {
      capAuto = last.file;
      openViewer(last.file);
    }
    capPrevState = c.state;
  }
  function renderLive(r) {
    const card = (l, v, sub) => el("div", { className: "card" }, el("div", { className: "label", text: l }), el("div", { className: "value", text: v }), el("div", { className: "sub", text: sub || "" }));
    $("#cap-live-title").textContent = r.finishing ? "Stopping and saving…" : "Capturing on " + r.adapter;
    $("#cap-stop").disabled = r.finishing;
    const c = clear($("#cap-live"));
    c.appendChild(card("Packets", r.counters_ok ? num(r.packets) : "—", r.packet_limit ? "stops at " + num(r.packet_limit) : "no packet limit"));
    c.appendChild(card("Traffic captured", r.counters_ok ? bytes(r.bytes) : "—", "log file " + bytes(r.file_bytes)));
    c.appendChild(card("Elapsed", dur(r.elapsed), r.seconds ? "stops at " + dur(r.seconds) : "until you stop it"));
    $("#cap-live-note").textContent = "Filter: " + r.filter + ". Saving to " + r.folder + ". Closing WifiScope also stops and saves the capture.";
  }
  function renderLast(c, l) {
    const b = clear($("#cap-result-body"));
    if (l.valid) {
      b.appendChild(el("div", { className: "notice ok" }, el("b", { text: num(l.packets) + (l.packets === 1 ? " packet" : " packets") + ", " + bytes(l.bytes) + ". " }), el("span", { text: "Saved after " + dur(l.seconds) + " (" + l.reason + ")." + (l.packets === 0 ? " Nothing matched, so the file is empty. Check the adapter and filter." : "") })));
      b.appendChild(el("div", { className: "mono small", text: l.file }));
    } else {
      b.appendChild(el("div", { className: "notice danger" }, el("span", { text: l.error || "The capture was not saved." })));
      if (l.etl) b.appendChild(el("div", { className: "mono small", text: "Raw log kept at " + l.etl }));
    }
    b.appendChild(el("div", { className: "small muted", text: "Adapter: " + l.adapter + ". Filter: " + l.filter + "." }));
    const LT = { 1: "Ethernet frames", 105: "802.11 Wi-Fi frames", 101: "raw IP packets" };
    if (l.valid && l.interfaces && l.interfaces.length) b.appendChild(el("div", { className: "small muted", text: "In the file: " + l.interfaces.map((i) => i.name + " (" + (LT[i.linktype] || "link type " + i.linktype) + ", " + num(i.packets) + ")").join("; ") + "." }));
    $("#cap-open-ws").disabled = !(l.valid && c.wireshark);
    $("#cap-view").disabled = !l.valid;
    $("#cap-ws-hint").textContent = c.wireshark ? "" : "Wireshark is not installed (wireshark.org). You can still view the file in this app.";
  }
  function capBody() {
    const n = (id) => { const v = $("#" + id).value.trim(); return v === "" ? null : Number(v); };
    const a = $("#c-adapter").value;
    return { adapter: a === "nics" ? "nics" : Number(a), seconds: n("c-seconds"), packets: n("c-packets"), pkt_size: Number($("#c-pktsize").value), max_mb: n("c-maxmb"),
             ip: $("#c-ip").value.trim(), port: n("c-port"), proto: $("#c-proto").value, folder: $("#c-folder").value.trim() };
  }
  async function capAction(fn) { capBusy = true; try { await fn(); } catch (e) { toast(e.message, true); } finally { capBusy = false; await loadCapture(false); } }
  $("#cap-start").addEventListener("click", () => capAction(async () => { await post("/api/capture/start", capBody()); capFolderTouched = false; toast("Capture started"); }));
  $("#cap-stop").addEventListener("click", () => capAction(async () => { await post("/api/capture/stop", {}); }));
  $("#c-adapter").addEventListener("change", () => { capAdapterTouched = true; });
  $("#c-folder").addEventListener("input", () => { capFolderTouched = true; });
  $("#c-browse").addEventListener("click", () => capAction(async () => {
    const r = await post("/api/capture/browse", {});
    if (!r.ok) { toast(r.error, true); return; }
    if (r.picked) { $("#c-folder").value = r.folder; capFolderTouched = false; }
  }));
  $("#cap-open-folder").addEventListener("click", async () => { try { const r = await post("/api/capture/open-folder", {}); if (!r.ok) toast(r.error, true); } catch (e) { toast(e.message, true); } });
  $("#cap-open-ws").addEventListener("click", async () => { try { const r = await post("/api/capture/open-wireshark", {}); if (!r.ok) toast(r.error, true); } catch (e) { toast(e.message, true); } });
  async function elevate() {
    try {
      const r = await post("/api/capture/elevate", {});
      if (!r.ok) { toast(r.error, true); return; }
      document.body.textContent = "Restarting WifiScope as administrator… approve the Windows prompt. A new WifiScope window opens in a moment; you can close this one.";
    } catch (e) { toast(e.message, true); }
  }

  function renderCapFiles(files) {
    const box = clear($("#cap-file-list"));
    $("#cap-files-empty").hidden = !!(files && files.length);
    for (const f of files || []) {
      const when = f.mtime ? new Date(f.mtime * 1000).toLocaleString() : "";
      const open = el("button", { type: "button", className: "small", text: "Open" });
      open.addEventListener("click", () => openViewer(f.path));
      box.appendChild(el("div", { className: "cap-file" },
        el("div", { className: "grow" }, el("div", { className: "name", text: f.name }), el("div", { className: "small muted", text: window.Kit.bytes(f.size) + (when ? " · " + when : "") })),
        open));
    }
  }

  const ROW = 28;
  const PV = { id: "", meta: null, matched: 0, rows: [], selected: 0, q: "", proto: "", ip: "", port: "", seq: 0, timer: null };

  async function openViewer(path) {
    try {
      const r = await post("/api/viewer/open", { path });
      if (!r.ok) { toast(r.error || "Could not open that capture", true); return; }
      startViewer(r.capture);
    } catch (e) { toast(e.message, true); }
  }
  function startViewer(meta) {
    PV.id = meta.id; PV.meta = meta; PV.matched = meta.count || 0; PV.rows = []; PV.selected = 0;
    PV.q = ""; PV.proto = ""; PV.ip = ""; PV.port = "";
    $("#pv-q").value = ""; $("#pv-ip").value = ""; $("#pv-port").value = "";
    document.querySelectorAll("#pv-protos .chip").forEach((b) => b.classList.toggle("on", b.dataset.proto === ""));
    const warn = $("#pv-warn");
    warn.hidden = !meta.warning;
    warn.className = meta.warning ? "notice warn" : "";
    warn.textContent = meta.warning || "";
    const n = window.Kit.num(meta.count) + (meta.count === 1 ? " packet" : " packets");
    $("#pv-title").textContent = meta.name + "  ·  " + n + "  ·  " + window.Kit.bytes(meta.size);
    show("viewer");
    $("#pv-scroll").scrollTop = 0;
    clear($("#pv-tree")).appendChild(el("div", { className: "muted small", text: "Click a packet to see a decode tree and a hex dump." }));
    $("#pv-hex").textContent = "";
    pvEnsure(true);
  }
  function pvQuery() {
    const p = new URLSearchParams({ id: PV.id, q: PV.q, proto: PV.proto, ip: PV.ip, port: PV.port });
    return p;
  }
  async function pvEnsure(reset) {
    if (!PV.id) return;
    const seq = ++PV.seq;
    if (reset) PV.rows = [];
    const elScroll = $("#pv-scroll");
    const start = Math.max(0, Math.floor((elScroll.scrollTop || 0) / ROW) - 15);
    const limit = Math.ceil((elScroll.clientHeight || 360) / ROW) + 40;
    let need = !PV.rows.length || PV.rows.length !== PV.matched;
    if (!need) {
      for (let i = start; i < start + limit && i < PV.matched; i++) { if (!PV.rows[i]) { need = true; break; } }
    }
    if (need) {
      try {
        const r = await api("/api/viewer/packets?" + pvQuery().toString() + "&offset=" + start + "&limit=" + limit);
        if (seq !== PV.seq) return;
        PV.matched = r.matched;
        if (PV.rows.length !== r.matched) PV.rows = new Array(r.matched);
        r.packets.forEach((pkt, i) => { PV.rows[start + i] = pkt; });
      } catch (e) { if (seq === PV.seq) toast(e.message, true); return; }
    }
    if (seq !== PV.seq) return;
    pvPaint();
  }
  function pvPaint() {
    const total = PV.matched;
    $("#pv-sizer").style.height = Math.max(total * ROW, ROW) + "px";
    const filt = PV.q || PV.proto || PV.ip || PV.port;
    $("#pv-meta").textContent = filt
      ? window.Kit.num(total) + " of " + window.Kit.num((PV.meta && PV.meta.count) || 0) + " packets match the filter."
      : (total ? window.Kit.num(total) + " packets. Click a row for details." : "This file has no packets.");
    const elScroll = $("#pv-scroll");
    const start = Math.max(0, Math.floor((elScroll.scrollTop || 0) / ROW));
    const n = Math.ceil((elScroll.clientHeight || 360) / ROW) + 8;
    $("#pv-bodytbl").style.transform = "translateY(" + (start * ROW) + "px)";
    const body = clear($("#pv-rows"));
    if (!total) {
      body.appendChild(el("tr", {}, el("td", { colspan: "7", className: "muted", text: filt ? "No packets match this filter." : "No packets in this file." })));
      return;
    }
    for (let i = start; i < start + n && i < total; i++) {
      const pkt = PV.rows[i];
      if (!pkt) continue;
      const tr = el("tr", { className: pkt.n === PV.selected ? "on" : "", "data-n": String(pkt.n) },
        el("td", { className: "c-n mono", text: String(pkt.n) }),
        el("td", { className: "c-t mono", text: pkt.t }),
        el("td", { className: "c-a mono", text: pkt.src || "" }),
        el("td", { className: "c-a mono", text: pkt.dst || "" }),
        el("td", { className: "c-p", text: pkt.proto || "" }),
        el("td", { className: "c-l mono", text: String(pkt.len) }),
        el("td", { className: "c-i", text: pkt.info || "", title: pkt.info || "" })
      );
      tr.addEventListener("click", () => selectPacket(pkt.n));
      body.appendChild(tr);
    }
  }
  function renderTree(nodes, parent) {
    for (const n of nodes || []) {
      parent.appendChild(el("div", { className: "tree-row" },
        el("div", { className: "tree-name", text: n.name || "" }),
        n.detail ? el("div", { className: "tree-det", text: n.detail }) : null));
      if (n.kids && n.kids.length) {
        const sub = el("div", { className: "tree-kids" });
        renderTree(n.kids, sub);
        parent.appendChild(sub);
      }
    }
  }
  async function selectPacket(n) {
    PV.selected = n;
    pvPaint();
    try {
      const r = await api("/api/viewer/packet?id=" + encodeURIComponent(PV.id) + "&n=" + n);
      const tree = clear($("#pv-tree"));
      renderTree(r.tree || [], tree);
      $("#pv-hex").textContent = r.hex || "";
    } catch (e) { toast(e.message, true); }
  }
  function pvFilterChange() {
    PV.q = $("#pv-q").value;
    PV.ip = $("#pv-ip").value.trim();
    PV.port = $("#pv-port").value.trim();
    clearTimeout(PV.timer);
    PV.timer = setTimeout(() => { $("#pv-scroll").scrollTop = 0; pvEnsure(true); }, 150);
  }
  $("#pv-q").addEventListener("input", pvFilterChange);
  $("#pv-ip").addEventListener("input", pvFilterChange);
  $("#pv-port").addEventListener("input", pvFilterChange);
  document.querySelectorAll("#pv-protos .chip").forEach((b) => b.addEventListener("click", () => {
    PV.proto = b.dataset.proto || "";
    document.querySelectorAll("#pv-protos .chip").forEach((x) => x.classList.toggle("on", x === b));
    $("#pv-scroll").scrollTop = 0;
    pvEnsure(true);
  }));
  $("#pv-scroll").addEventListener("scroll", () => pvEnsure(false));
  $("#pv-back").addEventListener("click", () => show("capture"));
  $("#cap-view").addEventListener("click", () => { const f = S.cap && S.cap.last && S.cap.last.file; if (f) openViewer(f); });
  $("#cap-open-file").addEventListener("click", async () => {
    try {
      const r = await post("/api/viewer/browse", {});
      if (!r.ok) { toast(r.error, true); return; }
      if (r.picked) startViewer(r.capture);
    } catch (e) { toast(e.message, true); }
  });
  $("#pv-scroll").addEventListener("keydown", (e) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const dir = e.key === "ArrowDown" ? 1 : -1;
    let idx = PV.rows.findIndex((p) => p && p.n === PV.selected);
    if (idx < 0) idx = Math.max(0, Math.floor($("#pv-scroll").scrollTop / ROW));
    const next = Math.max(0, Math.min(PV.matched - 1, idx + dir));
    const pkt = PV.rows[next];
    if (pkt) {
      const top = next * ROW, elScroll = $("#pv-scroll");
      if (top < elScroll.scrollTop) elScroll.scrollTop = top;
      if (top + ROW > elScroll.scrollTop + elScroll.clientHeight) elScroll.scrollTop = top + ROW - elScroll.clientHeight;
      selectPacket(pkt.n);
    }
  });

  if (location.hash === "#capture") show("capture");
  window.addEventListener("resize", () => { if (S.view === "channels") renderBands(); else if (S.view === "signal" && S.sig) renderSignal(); else if (S.view === "viewer") pvPaint(); });
  tick();
})();
