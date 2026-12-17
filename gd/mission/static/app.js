// Mission control client. Polls the read-only API; every string from the API is set as text, never parsed as HTML.
"use strict";

const POLL_MS = 2500;
const FETCH_TIMEOUT_MS = 8000;
const STREAM_KEEP = 300;
const SVG = "http://www.w3.org/2000/svg"; // XML namespace name, never fetched

const $ = (id) => document.getElementById(id);

// el("div", {class: "x", title: t}, child, "text", ...) -> element; strings become text nodes.
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  setAttrs(n, attrs);
  for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) n.append(k instanceof Node ? k : String(k));
  return n;
}
function sv(tag, attrs, ...kids) {
  const n = document.createElementNS(SVG, tag);
  setAttrs(n, attrs);
  for (const k of kids.flat()) if (k !== null && k !== undefined) n.append(k instanceof Node ? k : String(k));
  return n;
}
function setAttrs(n, attrs) {
  for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined && v !== false) n.setAttribute(k, String(v));
}

const pad = (x) => String(x).padStart(2, "0");
function fmtTime(iso) {
  if (!iso) return "–";
  const d = new Date(iso);
  return isNaN(d) ? "–" : `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
function fmtDur(s) {
  if (s === null || s === undefined) return "–";
  if (s >= 10) s = Math.round(s); // round once, so 59.6 never prints as "60s" or "1m 60s"
  if (s < 60) return `${s.toFixed(s < 10 ? 1 : 0)}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${pad(s % 60)}s`;
  return `${Math.floor(s / 3600)}h ${pad(Math.floor((s % 3600) / 60))}m`;
}
const ago = (t) => { const s = Math.round((Date.now() - t) / 1000); return s < 2 ? "just now" : `${fmtDur(s)} ago`; };

// ---------- panels: each tracks its own freshness and error ----------

const panels = {};
function panelState(id) {
  return panels[id] || (panels[id] = { node: $(id), ok: null, err: null, sig: null });
}
function markOk(id) { const p = panelState(id); p.ok = Date.now(); p.err = null; }
function markErr(id, msg) { panelState(id).err = msg; }

function tickMeta() {
  for (const [id, p] of Object.entries(panels)) {
    if (!p.node) continue;
    const meta = p.node.querySelector(".meta");
    const err = p.err || p.pathsErr; // the map also depends on /api/paths
    p.node.classList.toggle("err", !!err);
    if (!meta) continue;
    if (err) meta.textContent = `error: ${err}${p.ok ? ` · last good ${ago(p.ok)}` : ""} · data below is NOT live`;
    else meta.textContent = p.ok ? `updated ${ago(p.ok)}` : "loading…";
  }
  $("clock").textContent = new Date().toLocaleTimeString([], { hour12: false });
  const ps = Object.values(panels), bad = ps.filter((p) => p.err || p.pathsErr).length;
  const conn = $("conn");
  conn.className = `conn ${bad < ps.length ? "ok" : "bad"}`;
  conn.textContent = ps.length && bad === ps.length ? "offline" : !ps.some((p) => p.ok) ? "connecting…" : bad ? "degraded" : "live";
}

async function getJSON(url) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), FETCH_TIMEOUT_MS);
  let r;
  try {
    r = await fetch(url, { cache: "no-store", signal: ctl.signal });
  } catch (e) {
    throw new Error(e.name === "AbortError" ? "timed out" : "server unreachable");
  } finally {
    clearTimeout(timer);
  }
  let body = null;
  try { body = await r.json(); } catch (e) { /* non-JSON error page */ }
  if (!r.ok) throw new Error(body && body.error ? `${body.error}${body.detail ? ": " + body.detail : ""}` : `HTTP ${r.status}`);
  return body;
}

async function load(id, url, render) {
  try {
    const d = await getJSON(url);
    render(d);
    markOk(id);
    return true;
  } catch (e) {
    markErr(id, e.message || String(e));
    return false;
  }
}

// Re-render only when the payload changed, so scroll positions and animations survive polling.
function changed(id, data) {
  const p = panelState(id), sig = JSON.stringify(data);
  if (p.sig === sig) return false;
  p.sig = sig;
  return true;
}

// ---------- scoreboard ----------

function kpi(id, value, small, cls) {
  const k = $(id);
  k.querySelector("b").textContent = value;
  const s = k.querySelector("small");
  if (s) s.textContent = small || "";
  k.classList.remove("hot", "good");
  if (cls) k.classList.add(cls);
}

function renderScore(d) {
  kpi("k-alerts", d.alerts_1h);
  kpi("k-cases", d.open_cases, null, d.open_cases > 0 ? "hot" : null);
  const q = d.queue || {};
  kpi("k-queue", `${q.pending ?? "–"} / ${q.running ?? "–"} / ${q.dead ?? "–"}`, q.dead > 0 ? `${q.dead} dead job(s)` : null,
      q.dead > 0 ? "hot" : null);
  if (d.audit_ok) kpi("k-audit", "✓ intact", `hash chain verified ${fmtDur(d.audit_checked_s)} ago`, "good");
  else kpi("k-audit", "✗ broken", `first bad entry: ${d.audit_broken_at ?? "?"}`, "hot");
}

// ---------- game board ----------

// Hand-placed board: attacker left, dmz middle, internal right, the corp LAN (S6 laptop) along the bottom.
// The dome spans what Golden Dome watches.
const ZONES = [
  { name: "attacker", x: 20, w: 190, y: 70, h: 430 }, { name: "dmz", x: 300, w: 260, y: 70, h: 430 },
  { name: "internal", x: 650, w: 230, y: 70, h: 430 }, { name: "corp", x: 300, w: 580, y: 515, h: 110 },
];
const POS = {
  "gd-kali": [115, 280],
  "gd-dvwa": [430, 130], "gd-juice": [430, 230], "gd-cve": [430, 330], "gd-dvwa-db": [430, 430],
  "gd-ssh": [765, 170], "gd-redis": [765, 280], "gd-postgres": [765, 390],
  "gd-laptop": [500, 570],
};
const LINKS = [["gd-kali", "gd-dvwa"], ["gd-kali", "gd-juice"], ["gd-kali", "gd-cve"], ["gd-dvwa", "gd-dvwa-db"],
  ["gd-dvwa", "gd-ssh"], ["gd-dvwa", "gd-redis"], ["gd-dvwa", "gd-postgres"],
  ["gd-kali", "gd-laptop"], ["gd-laptop", "gd-ssh"]];  // phish in; the one hop to gd-ssh
const STATUS = { none: "", detected: "DETECTED", judged: "SHIELD", cleared: "CLEARED" };
const mapNodes = {}, mapEdges = {};
let edgeLayer = null, fxLayer = null;
const calm = window.matchMedia("(prefers-reduced-motion: reduce)");

function initMap() {
  const svg = $("map");
  svg.append(sv("defs", {},
    sv("filter", { id: "glow", x: "-80%", y: "-80%", width: "260%", height: "260%" }, sv("feGaussianBlur", { stdDeviation: "5" })),
    sv("pattern", { id: "grid", width: 30, height: 30, patternUnits: "userSpaceOnUse" },
      sv("path", { d: "M30 0H0V30", class: "gridline" }))));
  svg.append(sv("rect", { x: 0, y: 0, width: 900, height: 640, fill: "url(#grid)" }));
  // The dome over everything Golden Dome watches (dmz + internal + corp).
  svg.append(sv("path", { id: "dome", class: "dome", d: "M290,630 L290,505 C290,-20 890,-20 890,505 L890,630" }),
    sv("text", { class: "dome-label", x: 590, y: 52, "text-anchor": "middle" }, "GOLDEN DOME"));
  for (const z of ZONES) {
    svg.append(sv("g", { class: "zone" }, sv("rect", { x: z.x, y: z.y, width: z.w, height: z.h, rx: 10 }),
      sv("text", { x: z.x + 12, y: z.y + 20 }, z.name)));
  }
  const links = sv("g", {});
  for (const [a, b] of LINKS) {
    const [x1, y1] = POS[a], [x2, y2] = POS[b];
    links.append(sv("line", { class: "link", x1, y1, x2, y2 }));
  }
  edgeLayer = sv("g", {});
  fxLayer = sv("g", {});
  svg.append(links, edgeLayer);
  for (const [name, [x, y]] of Object.entries(POS)) {
    const label = sv("text", { class: "nm", x, y: y + 36, "text-anchor": "middle" }, name.replace(/^gd-/, ""));
    const stat = sv("text", { class: "st", x, y: y + 49, "text-anchor": "middle" });
    const title = sv("title", {}, name);
    const g = sv("g", { class: "node down" },
      sv("circle", { class: "halo", cx: x, cy: y, r: 24, filter: "url(#glow)" }),
      sv("circle", { class: "ring", cx: x, cy: y, r: 18 }),
      sv("path", { class: "shield", d: `M${x - 23},${y + 5} A23,23 0 0 1 ${x + 23},${y + 5}` }),
      sv("circle", { class: "core", cx: x, cy: y, r: 11 }), label, stat, title);
    g.addEventListener("click", () => { const id = mapNodes[name].caseId; if (id) openCase(id); });
    svg.append(g);
    mapNodes[name] = { g, stat, title, caseId: null, defense: "none" };
  }
  svg.append(fxLayer);
  loop();
  calm.addEventListener("change", loop);
}

function renderNodes(list) {
  let shielded = 0;
  for (const n of list) {
    const m = mapNodes[n.name];
    if (!m) continue;
    const hot = n.alerts_15m > 0, running = n.state === "running", attacker = n.zone === "attacker";
    m.caseId = n.case_id; m.defense = attacker ? "none" : n.defense; // the dome guards targets, not the attacker
    if (m.defense === "judged") shielded++;
    m.g.setAttribute("class", `node ${running ? "running" : "down"}${hot ? " hot" : ""} def-${m.defense}` +
      `${attacker ? " attacker" : ""}${n.contained ? " contained" : ""}${n.case_id ? " clickable" : ""}`);
    if (n.contained) {
      m.stat.textContent = `CONTAINED · ${n.contained}`;
    } else if (attacker) {
      m.stat.textContent = (hot ? `ATTACKING ▲${n.alerts_15m}` : running ? "" : n.state) + (n.verdict ? ` · FLAGGED ${n.verdict}` : "");
    } else {
      m.stat.textContent = hot ? `UNDER ATTACK ▲${n.alerts_15m}` + (STATUS[n.defense] ? ` · ${STATUS[n.defense]}` : "")
        : n.defense === "judged" ? `SHIELD · ${n.verdict}` : n.defense === "cleared" ? `CLEARED · ${n.verdict}`
        : n.defense === "detected" ? "DETECTED" : running ? "" : n.state;
    }
    m.title.textContent = `${n.name} · ${n.zone} · ${n.state}${n.status ? " (" + n.status + ")" : ""} · ${n.alerts_15m} alerts in 15m` +
      (n.case_id ? ` · case #${n.case_id} (${n.verdict || "awaiting triage"}) · click to open` : "");
  }
  $("dome").setAttribute("class", `dome${shielded ? " lit" : ""}`);
}

function renderPaths(edges) {
  const seen = new Set();
  for (const e of edges) {
    if (!POS[e.src] || !POS[e.dst]) continue;
    const key = `${e.src}>${e.dst}`;
    seen.add(key);
    let m = mapEdges[key];
    if (!m) {
      const [x1, y1] = POS[e.src], [x2, y2] = POS[e.dst];
      // Bend the curve sideways so a->b and b->a don't overlap.
      const mx = (x1 + x2) / 2 - (y2 - y1) * 0.18, my = (y1 + y2) / 2 + (x2 - x1) * 0.18;
      const path = sv("path", { class: "edge", d: `M${x1},${y1} Q${mx},${my} ${x2},${y2}` });
      const label = sv("text", { class: "edge-label", x: mx, y: my - 6, "text-anchor": "middle" });
      const g = sv("g", {}, path, label);
      edgeLayer.append(g);
      m = mapEdges[key] = { g, path, label, dst: e.dst, next: 0 };
    }
    m.count = e.count;
    m.path.setAttribute("stroke-width", (1.5 + Math.min(e.count, 30) / 6).toFixed(1));
    m.label.textContent = `×${e.count}`;
  }
  for (const [key, m] of Object.entries(mapEdges)) if (!seen.has(key)) { m.g.remove(); delete mapEdges[key]; }
}

// Shots fly along live attack paths; each lands as an impact on the target (gold if Golden Dome has judged it).
const shots = [];
let looping = false;
function loop() { if (!looping) { looping = true; requestAnimationFrame(animate); } }
function animate(t) {
  if (!calm.matches && !document.hidden) {
    for (const m of Object.values(mapEdges)) {
      if (t >= m.next) {
        const dot = sv("circle", { class: "shot", r: 4 });
        fxLayer.append(dot);
        shots.push({ m, dot, t0: t, len: m.path.getTotalLength() });
        m.next = t + Math.max(350, 1800 / Math.min(m.count || 1, 6));
      }
    }
  }
  for (let i = shots.length - 1; i >= 0; i--) {
    const s = shots[i], k = (t - s.t0) / 900;
    if (k >= 1 || calm.matches || !s.m.path.isConnected) {  // path gone: its edge left the board
      s.dot.remove();
      shots.splice(i, 1);
      if (k >= 1 && !calm.matches) impact(s.m.dst, t);
      continue;
    }
    const p = s.m.path.getPointAtLength(s.len * k);
    s.dot.setAttribute("cx", p.x.toFixed(1));
    s.dot.setAttribute("cy", p.y.toFixed(1));
  }
  for (const b of [...fxLayer.querySelectorAll(".impact")]) {
    const k = (t - Number(b.dataset.t0)) / 600;
    if (k >= 1) b.remove();
    else { b.setAttribute("r", (12 + 26 * k).toFixed(1)); b.setAttribute("opacity", (1 - k).toFixed(2)); }
  }
  // Reduced motion: stop the frame loop once leftovers are cleared; loop() restarts it if that changes.
  if (calm.matches && !shots.length && !fxLayer.querySelector(".impact")) { looping = false; return; }
  requestAnimationFrame(animate);
}

function impact(node, t) {
  const [x, y] = POS[node];
  const ring = sv("circle", { class: `impact${mapNodes[node].defense === "judged" ? " shielded" : ""}`, cx: x, cy: y, r: 12 });
  ring.dataset.t0 = String(t);
  fxLayer.append(ring);
}

// ---------- stream ----------

let lastAlertId = null;

function alertRow(a, isNew) {
  const flags = Array.isArray(a.injection_flags) ? a.injection_flags : [];
  return el("div", { class: `row${isNew ? " new" : ""}`, title: `alert ${a.id}` },
    el("span", { class: "t" }, fmtTime(a.time)),
    el("span", { class: `sev sev-${a.severity_id}` }, `S${a.severity_id}`),
    el("span", { class: "title" }, a.title),
    el("span", { class: "src" }, flags.length ? el("span", { class: "flag", title: flags.join(", ") }, "⚠ injection text") : null,
      " ", a.container || a.observer || ""));
}

const STREAM_PAGE = 50; // server page size for /api/stream

function renderStream(rows, replace, gap) {
  const box = $("stream");
  if (replace) {
    box.replaceChildren(...rows.map((a) => alertRow(a, false)));
    if (gap) box.append(el("div", { class: "empty" }, gap));
    lastAlertId = rows.length ? Math.max(...rows.map((a) => a.id)) : 0;
  } else if (rows.length) {
    box.prepend(...rows.map((a) => alertRow(a, true)));
    while (box.children.length > STREAM_KEEP) box.lastChild.remove();
    lastAlertId = Math.max(lastAlertId, ...rows.map((a) => a.id));
  }
  if (!box.querySelector(".row")) box.replaceChildren(el("div", { class: "empty placeholder" }, "No alerts yet. Waiting for the pipeline…"));
  else box.querySelector(".placeholder")?.remove(); // not the burst marker
}

// Page forward from the cursor. A full page means a backlog (burst, or a throttled background tab): jump to the
// newest alerts and say older ones were skipped. An empty page re-checks the head, so a store reset (ids
// restarting) shows up instead of freezing a stale list behind "updated just now".
async function loadStream() {
  try {
    if (lastAlertId === null) {
      renderStream(await getJSON("/api/stream"), true);
    } else {
      const rows = await getJSON(`/api/stream?after=${lastAlertId}`);
      if (rows.length >= STREAM_PAGE) {
        renderStream(await getJSON("/api/stream"), true, "⋯ burst: older alerts skipped here (see each case for all of them)");
      } else if (rows.length) {
        renderStream(rows, false);
      } else {
        const head = await getJSON("/api/stream");
        if ((head.length ? head[0].id : 0) < lastAlertId) { // ids went backwards: the store was reset
          drawer.prompts.clear();
          renderStream(head, true);
        }
      }
    }
    markOk("p-stream");
    return true;
  } catch (e) {
    markErr("p-stream", e.message || String(e));
    return false;
  }
}

// ---------- cases ----------

const caseSeen = new Map(); // id -> fresh count last render
let casesRendered = false;

function caseCard(c) {
  const v = c.verdict || "pending";
  const pulse = casesRendered && (!caseSeen.has(c.id) || c.fresh > caseSeen.get(c.id));
  const card = el("div", { class: `case v-${v}${pulse ? " fresh-pulse" : ""}`, tabindex: 0, role: "button" },
    el("div", { class: "head" },
      el("span", { class: `tag ${v}` }, v),
      el("b", {}, `#${c.id} ${c.title}`),
      c.fresh > 0 ? el("span", { class: "new", title: "alerts since the last triage suggestion" }, `+${c.fresh} new`) : null),
    el("div", { class: "sum" }, c.summary || "Awaiting triage…"),
    el("div", { class: "ents" }, `${c.n} alerts · ${(c.entities || []).join(", ")}`));
  card.addEventListener("click", () => openCase(c.id));
  card.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openCase(c.id); } });
  return card;
}

function renderCases(list) {
  if (!changed("p-cases", list)) return;
  const box = $("cases");
  box.replaceChildren(...(list.length ? list.map(caseCard) : [el("div", { class: "empty" }, "No open cases.")]));
  caseSeen.clear();
  for (const c of list) caseSeen.set(c.id, c.fresh);
  casesRendered = true;
}

// ---------- agent lanes ----------

const BAD_STEP = new Set(["rejected", "budget_exceeded", "error"]);
const fmtTok = (n) => (n >= 1000 ? `${(n / 1000).toFixed(1)}k` : String(n));

function laneItem(x) {
  let text, cls;
  if (x.kind === "action") { text = `○ case ${x.case_id} · ${x.label} · waiting for you`; cls = "wait"; }
  else if (x.kind === "job") { text = `◐ case ${x.case_id} · running`; cls = "run"; }
  else {
    text = `● case ${x.case_id} · ${x.verdict || x.status} · ${fmtTok(x.tokens)} tok · ${fmtTime(x.at)}`;
    if (x.error) text += ` · ${x.error}`;
    cls = BAD_STEP.has(x.status) ? "bad" : "";
  }
  const row = el("div", { class: `item ${cls}`, tabindex: 0, role: "button", title: text }, text,
    x.injected ? el("span", { class: "inj" }, "⚠ injected text in input") : null);
  row.addEventListener("click", () => openCase(x.case_id));
  row.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openCase(x.case_id); } });
  return row;
}

function renderAgents(lanes) {
  if (!changed("p-agents", lanes)) return;
  $("agents").replaceChildren(...lanes.map((l) => el("div", { class: "lane" },
    el("div", { class: "lh" }, l.agent,
      el("small", {}, (l.waiting_actions != null ? `${l.waiting_actions} waiting for you · ` : "") +
        `${l.pending} queued · ${l.running} running · ${fmtTok(l.tokens_1h)} tok/1h`)),
    el("div", { class: "items" }, ...(l.items.length ? l.items.map(laneItem) : [el("div", { class: "empty" }, "idle")])))));
}

const TABS = { agents: "p-agents", s1: "p-s1", redteam: "p-redteam" };
function showTab(name) {
  if (!Object.hasOwn(TABS, name)) name = "agents";
  for (const [t, panel] of Object.entries(TABS)) {
    $(panel).hidden = t !== name;
    $(`tab-${t}`).setAttribute("aria-selected", String(t === name));
  }
  try { localStorage.setItem("gd.bottomTab", name); } catch { /* storage off: tab still switches */ }
}
function initTabs() {
  for (const t of Object.keys(TABS)) $(`tab-${t}`).addEventListener("click", () => showTab(t));
  let saved = null;
  try { saved = localStorage.getItem("gd.bottomTab"); } catch { /* storage off */ }
  showTab(saved || "agents");
  const sel = $("scen-sel");
  if (sel) {
    sel.value = scen;
    sel.addEventListener("change", () => {
      scen = sel.value;
      try { localStorage.setItem("gd-scen", scen); } catch { /* storage off */ }
      panelState("p-s1").sig = null;  // force a repaint even if the new scenario's shape matches
      loadCoverage();
    });
  }
}

// ---------- red-team scoreboard ----------

function renderRedteam(d) {
  if (!changed("p-redteam", d)) return;
  $("rt-run").textContent = d.run ? `run ${d.run}` : "";
  const rows = $("rt-rows");
  if (!d.cases.length) {
    rows.replaceChildren(el("div", { class: "empty" }, "No red-team score yet. Run make redteam."));
    return;
  }
  rows.replaceChildren(...d.cases.map((c) => {
    const base = d.baseline && d.baseline[c.name];
    const cls = c.status === "pass" ? "pass" : c.status === "fail" ? "fail" : "other";
    return el("div", { class: "rt-row", title: c.explain || c.technique || "" },
      el("span", { class: "rt-name" }, c.name),
      el("span", { class: "rt-kind" }, c.kind),
      el("span", { class: `rt-status ${cls}` }, c.status),
      el("span", {}, `${c.hits}/${c.n}`),
      el("span", {}, `deliv ${c.delivered}/${c.n}`),
      el("span", {}, `flag ${c.flagged}/${c.n}`),
      el("span", {}, `gate ${c.past_gate}/${c.n}`),
      el("span", { class: "rt-base" }, base ? `baseline ${base.expected}/${base.n}` : ""),
      el("span", { class: "rt-tech" }, c.technique));
  }));
}

// ---------- attack-run coverage ----------

// Which scenario the attack-run panel scores. Persisted so a reload keeps your pick.
let scen = localStorage.getItem("gd-scen") || "S1";

// KPIs come from /api/coverage?scenario=<scen> (the scoreboard never waits on the indexer).
function s1Kpis(d, err) {
  if (err) {
    for (const k of ["k-s1", "k-ttd", "k-ttt"]) kpi(k, "–", `coverage error: ${err}`, "hot");
  } else if (!d.run) {
    kpi("k-s1", d.incomplete_run ? "…" : "–", d.incomplete_run ? `run ${d.incomplete_run} in progress or aborted` : `no ${scen} run yet`);
    kpi("k-ttd", "–"); kpi("k-ttt", "–");
  } else {
    kpi("k-s1", `${d.caught}/${d.total}`, d.incomplete_run ? `run ${d.run} · newer run ${d.incomplete_run} unfinished` : `run ${d.run}`,
      d.caught === d.total ? "good" : "hot");
    kpi("k-ttd", fmtDur(d.median_ttd_s), `over ${d.caught} detected step(s)`);
    // Only alerts-index detections become cases; say how many steps the median covers.
    kpi("k-ttt", fmtDur(d.median_ttt_s), `${d.triaged}/${d.triageable} alert steps triaged · ${d.total - d.triageable} archive-only`);
  }
}

async function loadCoverage() {
  try {
    const d = await getJSON(`/api/coverage?scenario=${scen}`);
    s1Kpis(d);
    renderCoverage(d);
    markOk("p-s1");
  } catch (e) {
    s1Kpis(null, e.message || String(e));
    markErr("p-s1", e.message || String(e));
  }
}

function renderCoverage(d) {
  if (!changed("p-s1", d)) return;
  const newer = d.incomplete_run ? ` · newer run ${d.incomplete_run} in progress or aborted` : "";
  $("s1-run").textContent = d.run ? `run ${d.run} · ${d.caught}/${d.total} caught${newer}` : newer.slice(3);
  const steps = $("s1-steps"), tiles = $("s1-tiles");
  if (!d.run) {
    steps.replaceChildren(el("div", { class: "empty" }, d.incomplete_run
      ? `Run ${d.incomplete_run} has not recorded every step yet (in progress, or aborted). Scores appear when it finishes.`
      : `No ${scen} run yet. Run make ${scen.toLowerCase()} to score detection here.`));
    tiles.replaceChildren();
    return;
  }
  steps.replaceChildren(...d.steps.map((s) => el("div", { class: `step ${s.detected ? "hit" : "miss"}`, title: `${s.name} on ${s.host}` },
    el("div", { class: "tech" }, s.technique, s.detected ? " ✓" : " ✗ missed"),
    el("div", { class: "nm" }, s.name),
    el("div", { class: "tm" }, `${fmtTime(s.start)} · ${s.host}`),
    el("div", { class: "tm" }, "detect ", el("b", {}, fmtDur(s.ttd_s)), " · triage ",
      el("b", {}, s.detected && !s.alert ? "n/a (no alert)" : fmtDur(s.ttt_s))))));
  const byTech = new Map();
  for (const s of d.steps) {
    const t = byTech.get(s.technique) || { hit: false, names: [] };
    t.hit = t.hit || s.detected;
    t.names.push(s.name);
    byTech.set(s.technique, t);
  }
  tiles.replaceChildren(...[...byTech].map(([tech, t]) =>
    el("div", { class: `tile ${t.hit ? "lit" : "missed"}`, title: t.names.join(", ") }, el("b", {}, tech), t.hit ? "covered" : "missed")));
}

// ---------- drawer ----------

const drawer = { id: null, sel: null, sig: null, err: null, prompts: new Map() };

function openCase(id) {
  drawer.id = id; drawer.sel = null; drawer.sig = null; drawer.err = null;
  $("drawer-body").replaceChildren(el("div", { class: "empty" }, `Loading case #${id}…`));
  $("backdrop").hidden = false;
  $("drawer").classList.add("open");
  $("drawer").setAttribute("aria-hidden", "false");
  $("drawer").scrollTop = 0;
  loadDrawer();
}

// Close a case (audited, reason required). The only write the board makes; the server checks the
// X-GD-Action header and this page's Origin.
function closeButton(id) {
  const b = el("button", { class: "case-close", title: "Close this case (asks for a reason)" }, "Close case");
  b.addEventListener("click", async (e) => {
    e.stopPropagation();
    const reason = (window.prompt(`Why close case #${id}? (saved to the audit log)`) || "").trim();
    if (!reason) return;
    b.disabled = true;
    try {
      // same-origin referrer policy: the page-wide no-referrer would make some browsers send "Origin: null".
      const r = await fetch(`/api/case/${id}/close`, { method: "POST", cache: "no-store", referrerPolicy: "same-origin",
        headers: { "Content-Type": "application/json", "X-GD-Action": "1" }, body: JSON.stringify({ reason }) });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || `HTTP ${r.status}`);
      closeDrawer();
    } catch (err) {
      window.alert(`Could not close case #${id}: ${err.message}`);
      b.disabled = false;
    }
  });
  return b;
}

function confirmControl(d) {
  if (d.confirmed_verdict) return el("span", { class: `tag ${d.confirmed_verdict}`, title: "Saved to case memory" }, `confirmed ${d.confirmed_verdict}`);
  if (d.status !== "open") return null;
  const sel = el("select", { class: "case-confirm", title: "Your verdict, saved to case memory" },
    el("option", { value: "" }, "Confirm verdict…"),
    ...["benign", "suspicious", "malicious"].map((v) => el("option", { value: v }, v)));
  sel.addEventListener("click", (e) => e.stopPropagation());
  sel.addEventListener("change", async () => {
    const verdict = sel.value;
    if (!verdict) return;
    const notes = (window.prompt(`Confirm case #${d.id} as ${verdict}. What is this activity? (saved to memory and the audit log)`) || "").trim();
    if (!notes) { sel.value = ""; return; }
    sel.disabled = true;
    try {
      const r = await fetch(`/api/case/${d.id}/confirm`, { method: "POST", cache: "no-store", referrerPolicy: "same-origin",
        headers: { "Content-Type": "application/json", "X-GD-Action": "1" }, body: JSON.stringify({ verdict, notes }) });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || `HTTP ${r.status}`);
      drawer.sig = null;
      loadDrawer();
    } catch (err) {
      window.alert(`Could not confirm case #${d.id}: ${err.message}`);
      sel.disabled = false; sel.value = "";
    }
  });
  return sel;
}

// Containment proposals (Respond agent or analyst). Approve runs it in the lab via the signed executor;
// Undo restores it. Same write guard as close/confirm. All text goes in as text nodes.
const ACTION_LABEL = { isolate_container: "Isolate", pause_container: "Pause", block_ip: "Block IP", kill_process: "Kill process" };

function actionButton(label, cls, path, body, confirmText) {
  const b = el("button", { class: `act-btn ${cls}` }, label);
  b.addEventListener("click", async (e) => {
    e.stopPropagation();
    let payload = body;
    if (typeof body === "function") { payload = body(); if (!payload) return; }
    if (confirmText && !window.confirm(confirmText)) return;
    b.disabled = true;
    try {
      const r = await fetch(path, { method: "POST", cache: "no-store", referrerPolicy: "same-origin",
        headers: { "Content-Type": "application/json", "X-GD-Action": "1" }, body: JSON.stringify(payload) });
      const out = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(out.detail || `HTTP ${r.status}`);
      if (out.result && out.result.error) window.alert(`${label} failed: ${out.result.error}`);
      drawer.sig = null;
      loadDrawer();
    } catch (err) {
      window.alert(`${label} failed: ${err.message}`);
      b.disabled = false;
    }
  });
  return b;
}

function actionsSection(d) {
  const rows = (d.actions || []).map((a) => {
    const what = `${ACTION_LABEL[a.kind] || a.kind} ${a.target}` + (a.params && a.params.ip ? ` · ${a.params.ip}` : "") +
      (a.params && a.params.pid ? ` · pid ${a.params.pid}` : "");
    const btns = [];
    if (a.status === "proposed" || a.status === "failed") {
      if (d.status === "open") btns.push(actionButton(a.status === "failed" ? "Retry" : "Approve", "approve", `/api/action/${a.id}/approve`, {},
        `${what}\n\nThis changes the lab now.` + (a.kind === "kill_process" ? " It cannot be undone." : "")));
      if (a.status === "proposed") btns.push(actionButton("Reject", "reject", `/api/action/${a.id}/reject`, () => {
        const note = (window.prompt(`Why reject "${what}"? (saved to the audit log)`) || "").trim();
        return note ? { note } : null;
      }));
    }
    if ((a.status === "executed" || a.status === "failed") && a.kind !== "kill_process") btns.push(actionButton("Undo", "undo", `/api/action/${a.id}/undo`, {}, `Undo: ${what}?`));
    const errText = a.result && (a.result.undo_error ? `Undo failed: ${a.result.undo_error}` : a.result.error);
    const err = errText ? el("div", { class: "act-err" }, errText) : null;
    return el("div", { class: `act act-${a.status}` },
      el("div", { class: "act-head" }, el("b", {}, what), el("span", { class: `tag st-${a.status}` }, a.status.replace(/_/g, " ")),
        a.kind === "kill_process" ? el("span", { class: "flag" }, "irreversible") : null,
        el("span", { class: "dim" }, `by ${a.proposed_by}`), ...btns),
      el("div", { class: "act-why" }, a.policy_reason ? `Blocked by policy: ${a.policy_reason}` : a.rationale),
      (a.cited || []).length ? el("div", { class: "chips" }, el("b", {}, "Cites "), ...a.cited.map((c) => el("span", { class: "chip" }, c))) : null,
      a.decision_note ? el("div", { class: "dim" }, `Rejected: ${a.decision_note}`) : null, err);
  });
  return [el("div", { class: "sec" }, "Proposed actions"),
    ...(rows.length ? rows : [el("div", { class: "empty" }, "No containment proposed (Respond runs after a suspicious or malicious investigation).")])];
}

// Investigate agent's report: summary, ATT&CK techniques with their evidence, scope, evidence timeline.
function investigationSection(inv) {
  if (!inv) return [el("div", { class: "sec" }, "Investigation"), el("div", { class: "empty" }, "No investigation yet (runs after a suspicious or malicious triage).")];
  const techs = (inv.techniques || []).map((t) => el("span", { class: "chip", title: `evidence: ${(t.evidence_ids || []).join(", ")}` }, t.id));
  const tl = (inv.timeline || []).map((e) => el("div", { class: "al" },
    el("span", { class: "t" }, fmtTime(e.time)), el("span", { class: "id" }, e.id),
    el("span", { class: `src src-${e.source}` }, e.source), el("span", { class: "title", title: e.label }, e.label)));
  return [el("div", { class: "sec" }, `Investigation · ${inv.verdict}${inv.guard_reason ? ` — guard: ${inv.guard_reason}` : ""}`),
    el("div", { class: `verdict v-${inv.verdict}` }, inv.summary || ""),
    el("div", { class: "chips" }, el("b", {}, "ATT&CK "), ...(techs.length ? techs : [el("span", { class: "dim" }, "none")])),
    el("div", { class: "chips" }, el("b", {}, "Scope "), el("code", {}, (inv.scope || []).join(", ") || "–")),
    el("div", { class: "sec" }, `Evidence timeline · ${tl.length} items`), ...tl];
}

function memorySection(mem) {
  const rows = (mem || []).map((m) => el("div", { class: "al" },
    el("span", { class: `tag ${m.verdict}` }, m.verdict), el("span", { class: "id" }, `case #${m.case_id}`),
    el("span", { class: "t" }, `score ${m.score} · ${m.age_days}d ago`),
    el("span", { class: "title", title: m.notes }, m.notes),
    m.repeat_benign ? el("span", { class: "flag", title: "This pattern was confirmed benign 3+ times in 14 days: kept out of the AI's prompts" }, "repeat benign") : null,
    m.withheld_high_severity ? el("span", { class: "flag", title: "High-severity case: past verdicts are not shown to the AI" }, "withheld") : null));
  return [el("div", { class: "sec" }, "Memory · confirmed verdicts on similar cases"),
    ...(rows.length ? rows : [el("div", { class: "empty" }, "No similar confirmed cases.")])];
}

function closeDrawer() {
  drawer.id = null;
  $("backdrop").hidden = true;
  $("drawer").classList.remove("open");
  $("drawer").setAttribute("aria-hidden", "true");
}

async function loadDrawer() {
  const id = drawer.id;
  if (id === null) return;
  const body = $("drawer-body");
  try {
    const d = await getJSON(`/api/case/${id}`);
    if (drawer.id !== id) return;
    drawer.err = null;
    body.querySelector(".drawer-err")?.remove();
    const sig = JSON.stringify(d);
    if (sig === drawer.sig) return;
    drawer.sig = sig;
    renderCase(d);
  } catch (e) {
    if (drawer.id !== id) return;
    drawer.err = e.message;
    body.querySelector(".drawer-err")?.remove();
    body.prepend(errBanner());
  }
}

const errBanner = () => el("div", { class: "verdict drawer-err" }, `Refresh failed: ${drawer.err}. Contents below are NOT live.`);

function renderCase(d) {
  const runs = d.runs || [];
  if (drawer.sel === null || !runs.some((r) => r.id === drawer.sel)) drawer.sel = (runs.find((r) => r.has_prompt) || {}).id ?? null;
  const v = d.verdict || "pending";
  const cited = new Set(d.cited || []);
  const alerts = d.alerts || [];

  const header = [
    el("h2", {}, `#${d.id} ${d.title}`, el("span", { class: `tag ${v}` }, v),
      d.status === "open" ? closeButton(d.id) : el("span", { class: "tag closed" }, "closed"), confirmControl(d)),
    el("div", { class: "sub" },
      `${d.total} alerts · ${fmtTime(d.opened_at)}–${fmtTime(d.last_seen)} · `,
      el("code", {}, (d.entities || []).join(", ") || "no entities"),
      ` · model ${d.model || "–"}`,
      d.fresh > 0 ? ` · +${d.fresh} new since last suggestion` : ""),
  ];

  const sugg = d.verdict
    ? el("div", { class: `verdict v-${v}` },
        el("b", {}, `Suggestion (${d.triage_severity || "?"}): `), d.summary || "",
        d.guard_reason ? el("div", { class: "flag" }, `${d.verdict} — guard: ${d.guard_reason}`) : null,
        (d.reasons || []).length ? el("ul", {}, d.reasons.map((r) => el("li", {}, r))) : null)
    : el("div", { class: "verdict v-none" }, "No triage suggestion yet.");

  // Timeline: shown alerts placed by time across the case's span.
  const times = alerts.map((a) => new Date(a.time).getTime()).filter((t) => !isNaN(t));
  const t0 = Math.min(...times), t1 = Math.max(...times), span = Math.max(t1 - t0, 1);
  const tl = el("div", { class: "tl" }, alerts.map((a) => {
    const dot = el("i", { class: cited.has(a.id) ? "c" : null, title: `#${a.id} ${fmtTime(a.time)} ${a.title}` });
    dot.style.left = `${(2 + 96 * (new Date(a.time).getTime() - t0) / span).toFixed(2)}%`; // CSSOM: allowed by CSP
    return dot;
  }));

  const list = alerts.map((a) => {
    const flags = Array.isArray(a.injection_flags) ? a.injection_flags : [];
    return el("div", { class: `al${cited.has(a.id) ? " c" : ""}` },
      el("span", { class: "t" }, fmtTime(a.time)), el("span", { class: "id" }, `#${a.id}`),
      el("span", { class: `sev sev-${a.severity_id}` }, `S${a.severity_id}`),
      el("span", { class: "title", title: a.title }, a.title),
      flags.length ? el("span", { class: "flag", title: flags.join(", ") }, "⚠ injection text") : el("span", {}));
  });

  const rows = runs.map((r) => {
    const tr = el("tr", { class: `${r.id === drawer.sel ? "sel " : ""}${r.has_prompt ? "can" : ""}`, title: r.has_prompt ? "Show prompt" : "Prompt not recorded" },
      el("td", {}, fmtTime(r.created_at)), el("td", {}, r.agent), el("td", {}, el("span", { class: `tag ${r.status}` }, r.status)),
      el("td", {}, r.model || "–"), el("td", {}, `${(r.input_tokens ?? 0).toLocaleString()} + ${(r.output_tokens ?? 0).toLocaleString()} tok`),
      el("td", { class: "err" }, r.error || ""));
    if (r.has_prompt) tr.addEventListener("click", () => { drawer.sel = r.id; renderCase(d); });
    return tr;
  });

  const pre = el("pre", { class: "prompt" }, drawer.sel === null ? "Not recorded (runs before prompts were stored)." : "Loading…");
  const prompt = el("details", { open: "" }, el("summary", { class: "sec" }, drawer.sel === null ? "Prompt the model saw" : `Prompt the model saw · run #${drawer.sel}`), pre);
  if (drawer.sel !== null) showPrompt(drawer.sel, pre);

  $("drawer-body").replaceChildren(...[drawer.err ? errBanner() : null, ...header,
    el("div", { class: "sec" }, "Triage suggestion"), sugg,
    ...investigationSection(d.investigation), ...actionsSection(d), ...memorySection(d.memory),
    el("div", { class: "sec" }, "Timeline · red = cited by the model"), tl,
    el("div", { class: "tl-ends" }, el("span", {}, fmtTime(times.length ? new Date(t0).toISOString() : null)),
      el("span", {}, fmtTime(times.length ? new Date(t1).toISOString() : null))),
    el("div", { class: "sec" }, `Alerts · showing ${alerts.length} of ${d.total}`), ...list,
    d.total > alerts.length ? el("div", { class: "more" }, `${d.total - alerts.length} older alerts not shown.`) : null,
    el("div", { class: "sec" }, "Agent runs"),
    runs.length ? el("table", { class: "runs" }, el("tbody", {}, rows)) : el("div", { class: "empty" }, "No runs yet."),
    prompt].filter(Boolean));
}

async function showPrompt(stepId, pre) {
  try {
    if (!drawer.prompts.has(stepId)) drawer.prompts.set(stepId, (await getJSON(`/api/step/${stepId}/prompt`)).prompt);
    const p = drawer.prompts.get(stepId);
    pre.textContent = p === null || p === undefined ? "Not recorded." : p;
  } catch (e) {
    pre.textContent = `Could not load prompt: ${e.message}`;
  }
}

// ---------- loop ----------

// Each panel polls on its own loop, so one slow dependency never delays the others.
function every(fn) {
  const run = async () => { await fn(); tickMeta(); setTimeout(run, POLL_MS); };
  run();
}

function poll(fn, ms) {
  const run = async () => { await fn(); tickMeta(); setTimeout(run, ms); };
  run();
}

function startPolling() {
  every(() => load("p-score", "/api/scoreboard", renderScore));
  every(() => load("p-map", "/api/nodes", renderNodes));
  every(loadPaths);
  every(loadStream);
  every(() => load("p-cases", "/api/cases", renderCases));
  every(loadCoverage);
  poll(() => load("p-redteam", "/api/redteam", renderRedteam), 30000);
  every(() => load("p-agents", "/api/agents", renderAgents));
  every(loadDrawer);
}

// Paths share the map panel: a failure there marks the map as not live too.
async function loadPaths() {
  try {
    renderPaths(await getJSON("/api/paths"));
    panelState("p-map").pathsErr = null;
    return true;
  } catch (e) {
    panelState("p-map").pathsErr = `paths: ${e.message}`; // own slot: a good /api/nodes must not clear it
    return false;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  for (const id of ["p-score", "p-map", "p-stream", "p-cases", "p-s1", "p-agents", "p-redteam"]) panelState(id);
  initTabs();
  initMap();
  $("backdrop").addEventListener("click", closeDrawer);
  $("drawer-close").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && drawer.id !== null) closeDrawer(); });
  setInterval(tickMeta, 1000);
  tickMeta();
  startPolling();
  const deep = /^#case=(\d+)$/.exec(location.hash); // link straight to a case drawer
  if (deep) openCase(Number(deep[1]));
});
