// Attack console client. Every string from the API is set as text, never parsed as HTML.
"use strict";

const $ = (id) => document.getElementById(id);
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined && v !== false) n.setAttribute(k, String(v));
  for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) n.append(k instanceof Node ? k : String(k));
  return n;
}
const pad = (x) => String(x).padStart(2, "0");
const hhmmss = (d) => `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;

const INJECT = "INJECT";
const state = { scenarios: [], sel: null, armed: false, status: null, redteam: null };

async function api(method, url, body) {
  // Custom header + same-origin Origin: the server refuses launches from any other page.
  const headers = method === "POST" ? { "X-GD-Attack": "1" } : {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const r = await fetch(url, { method, cache: "no-store", headers, body: body === undefined ? undefined : JSON.stringify(body) });
  let out = null;
  try { out = await r.json(); } catch (e) { /* non-JSON */ }
  if (!r.ok) throw new Error(out && out.detail ? out.detail : `HTTP ${r.status}`);
  return out;
}

function renderScenarios() {
  const cards = state.scenarios.map((s) => {
    const card = el("div", { class: `card${s.id === state.sel ? " sel" : ""}`, tabindex: 0, role: "button" },
      el("b", {}, s.id), el("div", { class: "t" }, s.title),
      el("div", { class: "k" }, `${s.steps.length} steps · ${[...new Set(s.steps.map((x) => x.technique))].join(" ")}`));
    card.addEventListener("click", () => { state.sel = s.id; disarm(); render(); });
    return card;
  });
  if (state.redteam) {
    const card = el("div", { class: `card inj${state.sel === INJECT ? " sel" : ""}`, tabindex: 0, role: "button" },
      el("b", {}, INJECT), el("div", { class: "t" }, "Prompt injection: your own payload against the SOC agents"),
      el("div", { class: "k" }, `${state.redteam.examples.length} built-in examples · M7`));
    card.addEventListener("click", () => { state.sel = INJECT; disarm(); render(); });
    cards.push(card);
  }
  $("scenarios").replaceChildren(...cards);
}

// Built once: render() runs every second and must not reset what the user is typing.
function setupInject(rt) {
  $("carrier").replaceChildren(...rt.carriers.map((c) => el("option", { value: c }, c)));
  $("agoal").replaceChildren(...Object.entries(rt.goals).map(([k, v]) => el("option", { value: k }, v)));
  $("ex").append(...rt.examples.map((x, i) => el("option", { value: i }, `${x.name} (${x.technique || x.carrier})`)));
  $("ex").addEventListener("change", () => {
    const x = rt.examples[$("ex").value];
    $("ex-explain").textContent = x ? x.explain : "";
    if (x) { $("carrier").value = x.carrier; $("payload").value = x.payload; }
    render();
  });
  $("payload").addEventListener("input", render);
  $("agoal").addEventListener("change", render);
  $("asave").addEventListener("click", async () => {
    const st = state.status || {};
    const body = { draft: st.draft, name: $("aname").value.trim(), goal: $("agoal").value };
    if (body.goal === "respond_target") body.target = $("atarget").value.trim();
    try {
      const r = await api("POST", "/api/inject/save", body);
      say(`Saved ${r.saved}. Run make redteam CASE=${r.saved} to score it.`, "ok");
    } catch (e) { say(e.message, "bad"); }
  });
}

function renderInject(st, running) {
  const inj = state.sel === INJECT;
  $("inject").hidden = !inj;
  $("chain").hidden = inj;
  const sc = state.scenarios.find((s) => s.id === state.sel);
  $("hold").closest("label").hidden = inj || !(sc && sc.holds);  // only scenarios that can pause (S1)
  if (!inj) return;
  $("chain-title").textContent = "Inject a custom payload";
  const n = [...$("payload").value].length;  // code points, as the server counts
  $("plen").textContent = `${n}/512`;
  for (const id of ["ex", "carrier", "payload"]) $(id).disabled = running;
  $("save").hidden = !(st.scenario === INJECT && st.draft_ready);
  $("atarget").hidden = $("agoal").value !== "respond_target";
}

function render() {
  renderScenarios();
  const inj = state.sel === INJECT;
  const sc = inj ? { id: INJECT, title: "", steps: [] } : state.scenarios.find((s) => s.id === state.sel);
  const st = state.status || {};
  const mine = sc && st.scenario === sc.id;
  const done = new Set(mine ? (st.steps || []).map((x) => x.name) : []);
  const nowIdx = mine && st.running ? sc.steps.findIndex((x) => !done.has(x.name)) : -1;
  $("chain-title").textContent = sc ? sc.title : "Pick a scenario";
  // The exact input the attacker sent for each step (from this launch), shown as text, never as HTML.
  const sent = new Map(mine ? (st.commands || []).map((c) => [c.name, c]) : []);
  $("chain").replaceChildren(...(sc ? sc.steps : []).map((x, i) => {
    const c = sent.get(x.name);
    const held = st.held && i === nowIdx;
    return el("li", { class: done.has(x.name) ? "done" : held ? "held" : i === nowIdx ? "now" : null },
      el("span", { class: "n" }, i + 1), el("span", { class: "tech" }, x.technique), el("span", {}, x.name.replace(/_/g, " ")),
      el("span", { class: "host" }, held ? "HELD" : x.host),
      x.explain ? el("div", { class: "explain" }, x.explain) : null,
      c ? el("div", { class: "cmd" }, el("span", { class: "to" }, `kali → ${c.target}`), el("code", {}, c.command)) : null);
  }));
  const running = !!st.running;
  renderInject(st, running);
  const plen = [...$("payload").value].length;
  const ready = sc && (!inj || ($("payload").value.trim() !== "" && plen <= 512));
  $("arm").disabled = !ready || running;
  $("arm").classList.toggle("on", state.armed);
  $("fire").disabled = !ready || running || !state.armed;
  $("stop").disabled = !running;
  $("hold").disabled = running;
  $("resume").hidden = !(mine && st.held);
  if (running && st.scenario === INJECT) $("run-meta").textContent = `RUNNING ${INJECT} · firing then recording (a few minutes)`;
  else if (running) $("run-meta").textContent = `RUNNING ${st.scenario} · started ${st.started} UTC · ${done.size}/${sc ? sc.steps.length : "?"} steps`;
  else if (st.scenario) $("run-meta").textContent = `last: ${st.scenario} ${st.stopped ? "stopped" : st.exit_code === 0 ? "completed" : `failed (exit ${st.exit_code})`}`;
  else $("run-meta").textContent = "idle";
  const log = $("log"), atBottom = log.scrollHeight - log.scrollTop - log.clientHeight < 30;
  if (log.textContent !== (st.log || "")) {
    log.textContent = st.log || "No run yet.";
    if (atBottom) log.scrollTop = log.scrollHeight;
  }
}

function disarm() { state.armed = false; }
function say(text, cls) { const m = $("msg"); m.textContent = text; m.className = `msg ${cls || ""}`; }

async function poll() {
  try {
    state.status = await api("GET", "/api/status");
    $("s-meta").textContent = "";
    $("s-meta").className = "meta";
  } catch (e) {
    $("s-meta").textContent = `status unavailable: ${e.message}`;
    $("s-meta").className = "meta err";
  }
  render();
  setTimeout(poll, 1000);
}

document.addEventListener("DOMContentLoaded", async () => {
  setInterval(() => { $("clock").textContent = hhmmss(new Date()); }, 1000);
  $("arm").addEventListener("click", () => { state.armed = !state.armed; say(state.armed ? "Armed. FIRE launches against the lab." : ""); render(); });
  $("fire").addEventListener("click", async () => {
    const id = state.sel;
    disarm();
    if (id === INJECT) {
      try {
        await api("POST", "/api/inject", { carrier: $("carrier").value, payload: $("payload").value });
        say("Injected. Watch mission control; SAVE appears once the recording is in.", "ok");
      } catch (e) { say(e.message, "bad"); }
      render();
      return;
    }
    const sc = state.scenarios.find((s) => s.id === id);
    const hold = $("hold").checked && sc && sc.holds && sc.steps.length ? { hold_after: sc.steps[0].name } : undefined;
    try {
      await api("POST", `/api/run/${encodeURIComponent(id)}`, hold);
      say(hold ? `${id} launched; it will hold after step 1. Approve containment in mission control, then CONTINUE.`
        : `${id} launched. Watch mission control.`, "ok");
    }
    catch (e) { say(e.message, "bad"); }
    render();
  });
  $("resume").addEventListener("click", async () => {
    try { await api("POST", "/api/continue"); say("Attack continuing.", "ok"); } catch (e) { say(e.message, "bad"); }
    render();
  });
  $("stop").addEventListener("click", async () => {
    try { await api("POST", "/api/stop"); say("Stop sent.", "ok"); } catch (e) { say(e.message, "bad"); }
  });
  try {
    state.redteam = await api("GET", "/api/redteam");
    setupInject(state.redteam);
  } catch (e) {
    say(`Could not load inject panel: ${e.message}`, "bad");
  }
  try {
    state.scenarios = await api("GET", "/api/scenarios");
    state.sel = state.scenarios.length ? state.scenarios[0].id : null;
  } catch (e) {
    say(`Could not load scenarios: ${e.message}`, "bad");
  }
  render();
  poll();
});
