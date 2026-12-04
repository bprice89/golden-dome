// Polls the local read-only backend; renders only what it returns.
const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const nodata = '<span class="nodata">no data</span>';
const get = p => fetch(p).then(r => { if (!r.ok) throw new Error(p + " " + r.status); return r.json(); });
const tile = (k, v, cls = "") => `<div class="tile ${cls}">${esc(k)}<b>${esc(v)}</b></div>`;

async function run(id, path, render) {
  try { const d = await get(path); $(id).innerHTML = render(d) || nodata; }
  catch (e) { $(id).innerHTML = `<span class="nodata">error: ${esc(e.message)}</span>`; }
}
function refresh() {
  run("score-body", "/api/scoreboard", d => d.total_alerts_1h === 0 ? "" :
    tile("alerts", d.total_alerts_1h) + tile("agents", d.agents.length + ": " + d.agents.join(", ")) +
    tile("techniques", d.distinct_techniques) + tile("max level", d.max_level));
  run("ticker-body", "/api/alerts", d => d.map(a =>
    `<div class="row"><span>${esc(a.time.replace("T", " ").slice(0, 19))}</span><span>${esc(a.agent)}</span>` +
    `<span class="${a.level >= 10 ? "lv-hi" : a.level >= 7 ? "lv-md" : ""}">${esc(a.level)}</span><span>${esc(a.description)}</span></div>`).join(""));
  run("heat-body", "/api/heatmap", d => d.techniques.map(t =>
    tile(t.technique, t.step, t.lit ? "lit" : "dim") ).join(""));
  run("tl-body", "/api/timeline", d => d.map((s, i) =>
    `<div class="step">${i + 1}. ${esc(s.step)} <small>(${esc(s.technique)} @ ${esc(s.host)})</small> - ` +
    (s.detected ? `<span style="color:#2ea043">detected</span> ${esc(s.last_seen.slice(11, 19))}` : '<span class="nodata">not detected</span>') + "</div>").join(""));
  run("nodes-body", "/api/nodes", d => d.map(n =>
    tile(n.name, n.state, n.recent_alerts_15m > 0 ? "bad" : n.state === "running" ? "ok" : "warn") +
    "").join("").replace(/<\/b><\/div>/g, "</b></div>"));
  $("upd").textContent = "updated " + new Date().toLocaleTimeString();
}
refresh(); setInterval(refresh, 5000);
