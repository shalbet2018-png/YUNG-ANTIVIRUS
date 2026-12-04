/* YUNG//AV HUD. Talks to the Python engine through pywebview (desktop) or the
   local dev server (browser mode). Every game moment is short on purpose:
   protection never waits for an animation. */
"use strict";

// ------------------------------------------------------------------ bridge
const api = new Proxy({}, {
  get: (_, name) => (...args) => {
    if (window.pywebview && window.pywebview.api) return window.pywebview.api[name](...args);
    return fetch("/api/" + name, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-YungAV": "1" },
      body: JSON.stringify(args),
    }).then(r => r.json());
  },
});

const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let state = null;
const threats = new Map();
let scan = { running: false, kind: null, start: 0, files: 0, threats: 0 };
let soundOn = true;

// ------------------------------------------------------------------ sound
let actx = null;
function beep(freq = 880, dur = 0.06, type = "square", vol = 0.04) {
  if (!soundOn) return;
  try {
    actx = actx || new (window.AudioContext || window.webkitAudioContext)();
    const o = actx.createOscillator(), g = actx.createGain();
    o.type = type; o.frequency.value = freq; g.gain.value = vol;
    o.connect(g); g.connect(actx.destination);
    o.start(); g.gain.exponentialRampToValueAtTime(0.0001, actx.currentTime + dur);
    o.stop(actx.currentTime + dur);
  } catch (e) { /* audio not available */ }
}
const sfx = {
  threat: () => { beep(220, .12, "sawtooth", .05); setTimeout(() => beep(180, .14, "sawtooth", .05), 90); },
  kill: () => { beep(1200, .05); setTimeout(() => beep(1600, .05), 50); setTimeout(() => beep(2200, .08), 100); },
  start: () => { beep(600, .05); setTimeout(() => beep(900, .05), 60); },
  done: () => { [700, 900, 1200].forEach((f, i) => setTimeout(() => beep(f, .07, "triangle", .06), i * 80)); },
  alarm: () => { [0, 1, 2].forEach(i => setTimeout(() => beep(i % 2 ? 500 : 750, .12, "square", .06), i * 140)); },
  level: () => { [523, 659, 784, 1047].forEach((f, i) => setTimeout(() => beep(f, .12, "triangle", .07), i * 90)); },
};

// ------------------------------------------------------------------ radar
const radar = $("#radar"), rc = radar.getContext("2d");
let angle = 0;
const particles = [];
function blipPos(id) {
  let h = 0; for (const c of id) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  const a = (h % 360) * Math.PI / 180, r = 0.25 + ((h >> 9) % 60) / 100;
  return [a, r];
}
const SEV = { low: "#39ff88", medium: "#f5e663", high: "#ff9f1c", critical: "#ff2a6d" };
function drawRadar() {
  const W = radar.width, C = W / 2, R = C - 10;
  rc.clearRect(0, 0, W, W);
  rc.strokeStyle = "rgba(0,240,255,.22)"; rc.lineWidth = 1;
  for (let i = 1; i <= 4; i++) { rc.beginPath(); rc.arc(C, C, R * i / 4, 0, Math.PI * 2); rc.stroke(); }
  rc.beginPath(); rc.moveTo(C - R, C); rc.lineTo(C + R, C); rc.moveTo(C, C - R); rc.lineTo(C, C + R); rc.stroke();
  // sweep
  const speed = scan.running ? 0.07 : 0.02;
  angle = (angle + speed) % (Math.PI * 2);
  const grad = rc.createConicGradient ? rc.createConicGradient(angle - 0.9, C, C) : null;
  if (grad) {
    const col = threats.size ? "255,42,109" : "0,240,255";
    grad.addColorStop(0, `rgba(${col},0)`); grad.addColorStop(0.14, `rgba(${col},.35)`); grad.addColorStop(0.1401, "rgba(0,0,0,0)");
    rc.fillStyle = grad; rc.beginPath(); rc.arc(C, C, R, 0, Math.PI * 2); rc.fill();
  }
  // blips
  const t = performance.now() / 300;
  for (const th of threats.values()) {
    const [a, r] = blipPos(th.id), x = C + Math.cos(a) * r * R, y = C + Math.sin(a) * r * R;
    const s = 6 + Math.sin(t + r * 10) * 2;
    rc.fillStyle = SEV[th.severity]; rc.shadowColor = SEV[th.severity]; rc.shadowBlur = 18;
    rc.beginPath(); rc.moveTo(x, y - s); rc.lineTo(x + s, y); rc.lineTo(x, y + s); rc.lineTo(x - s, y); rc.fill();
    rc.shadowBlur = 0;
  }
  // explosions
  for (let i = particles.length - 1; i >= 0; i--) {
    const p = particles[i]; p.x += p.vx; p.y += p.vy; p.life -= 0.03;
    if (p.life <= 0) { particles.splice(i, 1); continue; }
    rc.fillStyle = `rgba(${p.c},${p.life})`; rc.fillRect(p.x, p.y, 3, 3);
  }
  // core
  rc.fillStyle = scan.running ? "#ff2a6d" : "#00f0ff"; rc.beginPath(); rc.arc(C, C, 4, 0, Math.PI * 2); rc.fill();
  requestAnimationFrame(drawRadar);
}
function explode(id) {
  const W = radar.width, C = W / 2, R = C - 10, [a, r] = blipPos(id);
  const x = C + Math.cos(a) * r * R, y = C + Math.sin(a) * r * R;
  for (let i = 0; i < 40; i++) {
    const v = Math.random() * 4, d = Math.random() * Math.PI * 2;
    particles.push({ x, y, vx: Math.cos(d) * v, vy: Math.sin(d) * v, life: 1, c: i % 2 ? "255,42,109" : "245,230,99" });
  }
}

// ------------------------------------------------------------------ toasts
function toast(msg, cls = "") {
  const el = document.createElement("div");
  el.className = "toast " + cls; el.textContent = msg;
  $("#toasts").appendChild(el); setTimeout(() => el.remove(), 2700);
}
function showReward(reward) {
  if (!reward) return;
  if (reward.xp_gained) toast(`+${reward.xp_gained} XP`, "xp");
  for (const a of reward.achievements || []) { toast(`★ ${a.title}`, "ach"); }
  if (reward.level_up) {
    sfx.level();
    $("#levelup-n").textContent = reward.level;
    const lu = $("#levelup"); lu.classList.remove("hidden");
    lu.style.animation = "none"; void lu.offsetWidth; lu.style.animation = "";
    setTimeout(() => lu.classList.add("hidden"), 1600);
  }
  refresh();
}

// ------------------------------------------------------------------ render
function renderProfile(p) {
  $("#rank").textContent = p.rank; $("#level").textContent = p.level;
  $("#xp").textContent = p.xp; $("#xpnext").textContent = p.next_level_xp; $("#streak").textContent = p.streak;
  $("#xpfill").style.width = Math.round(p.level_progress * 100) + "%";
  $("#levelup-rank").textContent = p.rank;
  $("#tab-achievements").innerHTML = `<div class="ach-grid">${p.achievement_list.map(a =>
    `<div class="ach ${a.unlocked ? "on" : ""}"><b>${a.unlocked ? "★" : "☆"} ${esc(a.title)}</b><small>${esc(a.desc)}</small></div>`).join("")}</div>`;
}

function renderPills(s) {
  const pill = (el, on, txt) => { el.className = "pill " + (on ? "on" : "off"); el.textContent = txt; };
  pill($("#pill-shield"), s.shield.running, s.shield.running ? "SHIELD ON" : "SHIELD OFF");
  const clam = $("#pill-clam");
  clam.className = "pill " + (s.clamav.available ? "on" : "");
  clam.textContent = s.clamav.available ? (s.clamav.daemon ? "CLAMAV LIVE" : "CLAMAV") : "CLAMAV N/A";
  clam.title = s.clamav.available ? "ClamAV signature engine found" : "Install ClamAV for millions of extra signatures (see README)";
  const y = $("#pill-yara"), yr = s.yara || {};
  y.className = "pill " + (yr.active ? "on" : "");
  y.textContent = yr.active ? "YARA" : "YARA N/A";
  y.title = yr.active ? `${yr.rules.toLocaleString()} YARA pattern rules loaded` :
    (yr.available ? "Click UPDATE THREAT INTEL to download YARA rules" : "yara-python not installed");
  const def = $("#pill-def"), d = s.defender;
  if (!d.available) { def.className = "pill"; def.textContent = "DEFENDER ?"; }
  else pill(def, d.enabled && d.realtime, d.enabled && d.realtime ? "DEFENDER ALLY" : "DEFENDER DOWN");
}

function threatCard(t) {
  const el = document.createElement("div");
  el.className = `threat sev-${t.severity}`; el.id = "t-" + t.id;
  el.innerHTML = `<div class="top"><span class="enemy">${esc(t.enemy).toUpperCase()} · ${esc(t.severity).toUpperCase()}</span><span class="xp">+${t.xp} XP</span></div>
    <div class="tname">${esc(t.name)}</div><div class="tpath">${esc(t.path)}</div>
    ${t.detail ? `<div class="detail">${esc(t.detail)}</div>` : ""}
    <div class="acts"><button class="btn-purge">PURGE</button><button class="btn-trust">TRUST</button></div>`;
  el.querySelector(".btn-purge").onclick = () => kill(t.id);
  el.querySelector(".btn-trust").onclick = () => trust(t.id);
  return el;
}

function renderThreats() {
  const list = $("#threat-list");
  for (const el of [...list.querySelectorAll(".threat:not(.dying)")]) if (!threats.has(el.id.slice(2))) el.remove();
  for (const t of threats.values()) if (!$("#t-" + t.id)) list.prepend(threatCard(t));
  list.querySelector(".empty")?.remove();
  if (!threats.size && !list.querySelector(".threat")) list.innerHTML = `<div class="empty">No hostiles detected.</div>`;
  $("#hostile-count").textContent = threats.size;
  $("#purge-all").classList.toggle("hidden", threats.size < 2);
  const lbl = $("#radar-label");
  lbl.classList.toggle("alert", threats.size > 0);
  lbl.textContent = threats.size ? `${threats.size} HOSTILE${threats.size > 1 ? "S" : ""} ON GRID` : (scan.running ? "SCANNING..." : "SYSTEM SECURE");
}

function renderVault(items) {
  const el = $("#tab-vault");
  if (!items.length) { el.innerHTML = `<div class="empty">Vault is empty. Quarantined threats land here, scrambled so they can't run.</div>`; return; }
  const days = state?.settings?.vault_retention_days;
  el.innerHTML = items.map(i => `<div class="vault-item sev-${esc(i.severity)}">
      <div class="vi-name">${esc(i.enemy || "")} ${esc(i.name)}</div>
      <div class="vi-acts"><button class="btn-restore" data-r="${esc(i.id)}">RESTORE</button><button class="btn-purge" data-d="${esc(i.id)}">DESTROY</button></div>
      <div class="vi-path">${esc(i.original_path)}</div>
      <div class="vi-meta">locked ${new Date(i.time * 1000).toLocaleString()}${days ? ` · auto-destroy after ${days} days` : ""}</div>
    </div>`).join("");
  el.querySelectorAll("[data-r]").forEach(b => b.onclick = async () => {
    const r = await api.vault_restore(b.dataset.r); toast(r.ok ? "RESTORED + TRUSTED" : r.error, r.ok ? "" : "bad"); refresh();
  });
  el.querySelectorAll("[data-d]").forEach(b => b.onclick = async () => {
    await api.vault_destroy(b.dataset.d); sfx.kill(); toast("DESTROYED"); refresh();
  });
}

function renderShield(s) {
  $("#tab-shield").innerHTML = `
    <div class="kv">Status: <b>${s.shield.running ? "ACTIVE: every new or changed file is checked about a second after it lands" : "OFFLINE"}</b></div>
    <div class="kv">Files checked by the shield this session: <b>${s.shield.files_checked}</b></div>
    <div class="kv">Malware fingerprints loaded: <b>${s.hashdb_size.toLocaleString()}</b> · ClamAV: <b>${s.clamav.available ? (s.clamav.daemon ? "live daemon" : "installed") : "not installed"}</b></div>
    <div class="kv">YARA pattern rules: <b>${s.yara?.active ? s.yara.rules.toLocaleString() + (s.settings.yara_enabled ? "" : " (switched off)") : (s.yara?.available ? "none yet: press UPDATE THREAT INTEL" : "yara-python not installed")}</b>${s.yara?.error ? ` · <span title="${esc(s.yara.error)}">custom rule problem</span>` : ""}</div>
    <div class="kv">Threat intel last updated: <b>${s.intel_updated ? new Date(s.intel_updated * 1000).toLocaleString() : "never"}</b>${s.settings.auto_update_intel ? " · auto-updates daily" : ""}</div>
    <div class="kv">Windows Defender: <b>${s.defender.available ? (s.defender.realtime ? "on, real-time protection active" : "OFF: turn it back on in Windows Security") : "unknown"}</b></div>
    <div class="kv">USB watcher: <b>${s.settings.usb_autoscan ? "auto-sweeps new drives" : "notify only"}</b></div>
    <div class="kv" style="margin-top:6px">Watching:</div>
    <div class="folder-list">${s.shield.folders.map(esc).join("<br>") || "nothing"}</div>`;
}

function renderSettings(s) {
  const st = s.settings;
  $("#tab-settings").innerHTML = `<div class="set-grid">
    <label>Real-time shield <input type="checkbox" data-k="realtime_enabled" ${st.realtime_enabled ? "checked" : ""}></label>
    <label>Auto-sweep USB drives <input type="checkbox" data-k="usb_autoscan" ${st.usb_autoscan ? "checked" : ""}></label>
    <label>Daily patrol <input type="checkbox" data-k="schedule_enabled" ${st.schedule_enabled ? "checked" : ""}></label>
    <label>Patrol time <input type="time" data-k="schedule_time" value="${esc(st.schedule_time)}"></label>
    <label>Intrusion auto-neutralize (sec) <input type="number" min="0" max="60" data-k="auto_neutralize_seconds" value="${st.auto_neutralize_seconds}"></label>
    <label>Vault keeps items (days) <input type="number" min="1" max="365" data-k="vault_retention_days" value="${st.vault_retention_days}"></label>
    <label>Deep-check files up to (MB) <input type="number" min="1" max="4000" data-k="max_file_mb" value="${st.max_file_mb}"></label>
    <label>Packed-program + shortcut checks <input type="checkbox" data-k="structure_checks" ${st.structure_checks ? "checked" : ""}></label>
    <label>YARA pattern rules <input type="checkbox" data-k="yara_enabled" ${st.yara_enabled ? "checked" : ""}></label>
    <label>Auto-update threat intel daily <input type="checkbox" data-k="auto_update_intel" ${st.auto_update_intel ? "checked" : ""}></label>
    <label>Sound effects <input type="checkbox" data-k="sound" ${st.sound ? "checked" : ""}></label>
    <label>Start with Windows <input type="checkbox" id="autostart"></label>
    <label class="wide">Trusted paths (one per line, never scanned)<textarea data-k="exclusions" data-list="1">${esc((st.exclusions || []).join("\n"))}</textarea></label>
  </div>`;
  $$("#tab-settings [data-k]").forEach(inp => inp.onchange = async () => {
    let v = inp.type === "checkbox" ? inp.checked : inp.type === "number" ? Number(inp.value) : inp.value;
    if (inp.dataset.list) v = inp.value.split("\n").map(x => x.trim()).filter(Boolean);
    await api.update_settings({ [inp.dataset.k]: v });
    toast("SAVED"); refresh();
  });
  $("#autostart").onchange = e => api.set_autostart(e.target.checked).then(() => toast("SAVED"));
}

async function refresh() {
  state = await api.get_state();
  soundOn = !!state.settings.sound;
  renderProfile(state.profile);
  renderPills(state);
  renderVault(state.vault);
  renderShield(state);
  if (!document.activeElement?.closest?.("#tab-settings")) renderSettings(state);
  $("#log").textContent = state.log.slice().reverse().join("\n");
  $("#s-shield").textContent = state.shield.files_checked;
  threats.clear(); for (const t of state.threats) threats.set(t.id, t);
  renderThreats();
  setScanning(state.scanning, state.scan_kind);
}

function setScanning(on, kind) {
  scan.running = on;
  $$(".mission").forEach(b => { b.disabled = on; b.classList.toggle("running", on && b.dataset.kind === kind); });
  $("#abort").classList.toggle("hidden", !on);
}

// ------------------------------------------------------------------ actions
async function launch(kind, target) {
  const r = await api.start_scan(kind, target || null);
  if (!r.ok) { toast(r.error, "bad"); return; }
  sfx.start();
  scan = { running: true, kind, start: performance.now(), files: 0, threats: 0 };
  setScanning(true, kind);
  $("#s-files").textContent = 0; $("#s-threats").textContent = 0;
}

async function kill(id, reaction) {
  const card = $("#t-" + id);
  const r = await api.neutralize(id, reaction ?? null);
  if (!r.ok) { toast(r.error, "bad"); return false; }
  return true;
}

async function trust(id) {
  await api.dismiss(id, true);
  threats.delete(id); renderThreats(); toast("TRUSTED");
}

function onNeutralized(d) {
  const card = $("#t-" + d.id);
  explode(d.id); sfx.kill();
  threats.delete(d.id);
  if (card) { card.classList.add("dying"); setTimeout(() => { card.remove(); renderThreats(); }, 550); }
  renderThreats();
  if (intrusionId === d.id) closeIntrusion();
  showReward(d.reward);
}

// ------------------------------------------------------------------ intrusion
let intrusionId = null, intrusionTimer = null, intrusionStart = 0;
function openIntrusion(t) {
  intrusionId = t.id; intrusionStart = performance.now();
  const box = $("#intrusion");
  box.className = `intrusion sev-${t.severity}`;
  $("#in-enemy").textContent = `${t.enemy.toUpperCase()} · ${t.severity.toUpperCase()} · +${t.xp} XP`;
  $("#in-name").textContent = t.name + (t.detail ? `: ${t.detail}` : "");
  $("#in-path").textContent = t.path;
  const total = t.countdown || 0;
  const ring = $("#in-ring");
  clearInterval(intrusionTimer);
  const tick = () => {
    const left = Math.max(0, total - (performance.now() - intrusionStart) / 1000);
    $("#in-secs").textContent = total ? Math.ceil(left) : "!";
    ring.style.strokeDashoffset = total ? 276.5 * (1 - left / total) : 0;
  };
  tick(); intrusionTimer = setInterval(tick, 100);
  sfx.alarm();
}
function closeIntrusion() {
  clearInterval(intrusionTimer); intrusionId = null; $("#intrusion").classList.add("hidden");
}
$("#in-kill").onclick = async () => {
  if (!intrusionId) return;
  const id = intrusionId, secs = (performance.now() - intrusionStart) / 1000;
  if (await kill(id, secs)) closeIntrusion();
};
$("#in-trust").onclick = async () => { if (intrusionId) { await trust(intrusionId); closeIntrusion(); } };

// ------------------------------------------------------------------ events
function handle(ev) {
  const d = ev.data;
  switch (ev.type) {
    case "scan_started": $("#ticker").textContent = "Mission launched..."; break;
    case "scan_progress":
      scan.files = d.files; $("#s-files").textContent = d.files.toLocaleString();
      $("#s-threats").textContent = d.threats; $("#ticker").textContent = d.current; break;
    case "threat":
      if (!threats.has(d.id)) { threats.set(d.id, d); sfx.threat(); renderThreats(); }
      $("#s-threats").textContent = threats.size; break;
    case "intrusion":
      threats.set(d.id, d); renderThreats(); openIntrusion(d); break;
    case "neutralized": onNeutralized(d); break;
    case "scan_finished":
      setScanning(false); scan.running = false; sfx.done();
      $("#s-files").textContent = d.files.toLocaleString(); $("#s-time").textContent = d.seconds + "s";
      $("#ticker").textContent = d.cancelled ? "Mission aborted." : `Mission complete: ${d.files.toLocaleString()} files, ${d.threats} hostile(s).`;
      toast(d.threats ? `${d.threats} HOSTILE(S) FOUND` : "MISSION CLEAR", d.threats ? "bad" : "");
      showReward(d.reward); break;
    case "usb": toast(`USB ${d.drive} DETECTED`); break;
    case "log": $("#log").textContent = d.msg + "\n" + $("#log").textContent; break;
    case "state": refresh(); break;
    case "reward": showReward(d); refresh(); break;
  }
}
async function pump() {
  try { (await api.poll_events()).forEach(handle); } catch (e) { /* engine busy */ }
  if (scan.running) $("#s-time").textContent = ((performance.now() - scan.start) / 1000).toFixed(1) + "s";
  setTimeout(pump, 250);
}

// ------------------------------------------------------------------ wiring
$$(".mission").forEach(b => b.onclick = async () => {
  const kind = b.dataset.kind;
  if (kind === "custom") {
    const picked = await api.pick_target(true);
    if (picked) return launch("custom", picked);
    $("#target-row").classList.toggle("hidden"); $("#target-input").focus(); return;
  }
  launch(kind);
});
$("#target-go").onclick = () => launch("custom", $("#target-input").value.trim());
$("#target-input").onkeydown = e => { if (e.key === "Enter") $("#target-go").click(); };
$("#abort").onclick = () => api.cancel_scan();
$("#purge-all").onclick = async () => { const r = await api.neutralize_all(); if (r.count) toast(`${r.count} PURGED`, "xp"); };
$("#pill-shield").onclick = async () => { await api.set_shield(!state.shield.running); refresh(); };
$("#intel").onclick = async () => { await api.update_signatures(); toast("DOWNLOADING THREAT INTEL"); $$(".tabs button")[4].click(); };
$$(".tabs button").forEach(b => b.onclick = () => {
  $$(".tabs button").forEach(x => x.classList.toggle("active", x === b));
  $$(".tab").forEach(t => t.classList.toggle("hidden", t.id !== "tab-" + b.dataset.tab));
});
document.addEventListener("keydown", e => { if (e.key === " " && intrusionId) $("#in-kill").click(); });

let booted = false;
function boot() { if (booted) return; booted = true; refresh().catch(() => {}); pump(); requestAnimationFrame(drawRadar); }
// Desktop window: pywebview injects its bridge and fires "pywebviewready".
// Browser mode: no bridge, so boot right away and talk to the local server.
window.addEventListener("pywebviewready", () => { boot(); refresh(); });
if (window.pywebview && window.pywebview.api) boot();
else setTimeout(boot, location.protocol === "file:" ? 1500 : 0);
