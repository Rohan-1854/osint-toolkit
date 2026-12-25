/* ==========================================================================
   OSINT Toolkit — client application
   Hash router · 4 themes · command palette · smart search · tool handlers.
   Security rule: every value that comes from the server or a scanned target
   is passed through esc() (or safeUrl() for links) before touching innerHTML.
   ========================================================================== */
(() => {
"use strict";

// ───────────────────────────────────────────────────────────── registry
const TOOLS = [
  { id: "osint",    name: "Domain footprint",    cat: "Reconnaissance", icon: "globe",  auth: true,  badge: "9 modules",  desc: "WHOIS, DNS, subdomains, emails, TLS, headers, JS secrets, ports and Shodan." },
  { id: "username", name: "Username hunt",       cat: "Reconnaissance", icon: "user",   auth: true,  badge: "27 sites",   desc: "Find where a handle is registered across 27 platforms." },
  { id: "image",    name: "Image forensics",     cat: "Forensics",      icon: "image",  auth: true,  badge: "3 analyses", desc: "EXIF/GPS metadata, steganography and perceptual hashes." },
  { id: "websec",   name: "TLS & headers audit", cat: "Web security",   icon: "shield", auth: true,  badge: "A–F grade",  desc: "Certificate health and security-header grading." },
  { id: "js",       name: "JS secrets scanner",  cat: "Web security",   icon: "code",   auth: true,  badge: "15 patterns",desc: "Find leaked keys and tokens in JavaScript bundles." },
  { id: "phishing", name: "Phishing detector",   cat: "Web security",   icon: "hook",   auth: false, badge: "Open",       desc: "Score a URL against 15 phishing heuristics." },
  { id: "ports",    name: "Port scanner",        cat: "Network",        icon: "radar",  auth: true,  badge: "20 ports",   desc: "TCP scan of common ports with risk flags." },
  { id: "geo",      name: "IP intelligence",     cat: "Network",        icon: "pin",    auth: true,  badge: "VPN detect", desc: "Location, ISP, ASN and proxy/datacenter detection." },
  { id: "cve",      name: "CVE lookup",          cat: "Network",        icon: "bug",    auth: true,  badge: "NVD",        desc: "Search known vulnerabilities with CVSS scores." },
  { id: "password", name: "Password analyzer",   cat: "Credentials",    icon: "key",    auth: false, badge: "Open",       desc: "Strength, crack time and breach exposure." },
  { id: "hash",     name: "Hash cracker",        cat: "Credentials",    icon: "hash",   auth: true,  badge: "4 algos",    desc: "Identify and crack MD5/SHA hashes with a word list." },
  { id: "qr",       name: "QR code studio",      cat: "Utilities",      icon: "qr",     auth: true,  badge: "Gen + decode", desc: "Create QR codes or safely decode them from images." },
];
if (document.documentElement.dataset.portScan === "off") {
  Object.assign(TOOLS.find((t) => t.id === "ports"), { badge: "Local only", desc: "Turned off on this public site." });
  Object.assign(TOOLS.find((t) => t.id === "osint"), { badge: "8 modules", desc: "WHOIS, DNS, subdomains, emails, TLS, headers, JS secrets and Shodan." });
}
const PAGES = [
  { id: "overview", name: "Overview", icon: "home" },
  { id: "history",  name: "Scan history", icon: "clock" },
  { id: "settings", name: "Settings", icon: "settings" },
  { id: "about",    name: "About",    icon: "info" },
];
const THEMES = [
  { id: "midnight", name: "Midnight", icon: "moon",     desc: "Calm indigo dark",       sw: ["#090b12", "#7c8cff", "#22d3ee", "#161a27"] },
  { id: "terminal", name: "Terminal", icon: "terminal", desc: "Phosphor CRT, monospace", sw: ["#020402", "#39ff88", "#b8ff3d", "#08120a"] },
  { id: "daylight", name: "Daylight", icon: "sun",      desc: "Crisp and light",         sw: ["#f4f5f9", "#4f46e5", "#0891b2", "#ffffff"] },
  { id: "aurora",   name: "Aurora",   icon: "sparkle",  desc: "Glass and gradients",     sw: ["#0b0616", "#e879f9", "#818cf8", "#2a1745"] },
];
const OSINT_MODULES = [
  ["whois", "WHOIS"], ["dns", "DNS"], ["subdomains", "Subdomains"], ["emails", "Emails"],
  ["ssl", "TLS"], ["headers", "Headers"], ["js", "JS secrets"], ["ports", "Ports"], ["shodan", "Shodan"],
];

// ───────────────────────────────────────────────────────────── utilities
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ESC[c]);
const safeUrl = (u) => { try { const x = new URL(u, location.href); return /^https?:$/.test(x.protocol) ? x.href : "#"; } catch { return "#"; } };
const icon = (name, cls = "i i-sm") => `<svg class="${cls}"><use href="#i-${name}"/></svg>`;
const chip = (text, kind = "muted") => `<span class="chip ${kind}">${esc(text)}</span>`;
const alertBox = (html, kind = "info") => {
  const ic = { ok: "check", warn: "alert", bad: "x-circle", info: "info" }[kind];
  return `<div class="alert ${kind}">${icon(ic)}<div>${html}</div></div>`;
};
const kv = (rows) => `<dl class="kv">${rows.filter(Boolean).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join("")}</dl>`;
const card = (title, body, { badge = "", open = true, collapsible = false } = {}) => collapsible
  ? `<details class="result"${open ? " open" : ""}><summary class="result-head">${icon("chevron", "i i-sm caret")}${esc(title)}<span class="spacer"></span>${badge}</summary><div class="result-body">${body}</div></details>`
  : `<div class="result"><div class="result-head">${esc(title)}<span class="spacer"></span>${badge}</div><div class="result-body">${body}</div></div>`;
const skeleton = () => `<div class="skeleton"><div></div><div></div><div></div></div>`;
const empty = (msg, ic = "info") => `<div class="empty">${icon(ic, "i")}<div>${esc(msg)}</div></div>`;
const ring = (value, max, color, label) => {
  const C = 2 * Math.PI * 36, off = C * (1 - Math.max(0, Math.min(1, value / max)));
  return `<div class="ring"><svg viewBox="0 0 84 84"><circle class="track" cx="42" cy="42" r="36"/><circle class="bar" cx="42" cy="42" r="36" stroke="var(--${color})" stroke-dasharray="${C}" stroke-dashoffset="${C}" data-off="${off}"/></svg><div class="val" style="color:var(--${color})">${esc(value)}<small>${esc(label)}</small></div></div>`;
};
const animateRings = (root) => requestAnimationFrame(() => $$(".ring .bar", root).forEach((b) => (b.style.strokeDashoffset = b.dataset.off)));
const sevKind = (s) => ({ critical: "bad", high: "bad", medium: "warn", warning: "warn", low: "info" }[String(s).toLowerCase()] || "muted");
const fmtTime = (t) => {
  const d = (Date.now() - new Date(t).getTime()) / 1000;
  if (isNaN(d)) return "";
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.floor(d / 60)}m ago`;
  if (d < 86400) return `${Math.floor(d / 3600)}h ago`;
  return `${Math.floor(d / 86400)}d ago`;
};

// ───────────────────────────────────────────────────────────── toasts
function toast(msg, kind = "info", ms = 4000) {
  const ic = { ok: "check", warn: "alert", bad: "x-circle", info: "info" }[kind];
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.innerHTML = `${icon(ic, "i")}<div>${esc(msg)}</div>`;
  $("#toasts").appendChild(el);
  setTimeout(() => { el.classList.add("out"); setTimeout(() => el.remove(), 220); }, ms);
}

// ───────────────────────────────────────────────────────────── auth + api
// Session lives in httpOnly cookies (invisible to JS). localStorage only keeps the
// non-secret profile so the UI can render instantly; the server stays the authority.
const getCookie = (n) => { const m = document.cookie.split("; ").find((r) => r.startsWith(n + "=")); return m ? decodeURIComponent(m.slice(n.length + 1)) : ""; };
const auth = {
  get user() { try { return JSON.parse(localStorage.getItem("user") || "null"); } catch { return null; } },
  set user(u) { u ? localStorage.setItem("user", JSON.stringify(u)) : localStorage.removeItem("user"); },
  get signedIn() { return !!this.user; },
  clear() { ["user", "access_token", "refresh_token"].forEach((k) => localStorage.removeItem(k)); },
  me: null,
};

class ApiError extends Error { constructor(msg, status, code) { super(msg); this.status = status; this.code = code; } }

let refreshing = null;
function refreshSession() {
  if (!refreshing) {
    refreshing = fetch("/api/auth/refresh", { method: "POST", credentials: "same-origin", headers: { "X-CSRF-TOKEN": getCookie("csrf_refresh_token") } })
      .then((r) => r.ok).catch(() => false)
      .finally(() => setTimeout(() => (refreshing = null), 0));
  }
  return refreshing;
}

async function api(url, { method = "GET", json, form, retry = true } = {}) {
  const headers = {};
  if (method !== "GET") { const csrf = getCookie("csrf_access_token"); if (csrf) headers["X-CSRF-TOKEN"] = csrf; }
  let body;
  if (json !== undefined) { headers["Content-Type"] = "application/json"; body = JSON.stringify(json); }
  if (form) body = form;
  let res;
  try { res = await fetch(url, { method, headers, body, credentials: "same-origin" }); }
  catch { throw new ApiError("Network error: is the server reachable?", 0); }
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON */ }
  if (res.status === 401) {
    // Access tokens are short-lived: try one silent refresh, then replay the request.
    if (retry && getCookie("csrf_refresh_token") && await refreshSession()) return api(url, { method, json, form, retry: false });
    if (auth.signedIn) { auth.clear(); renderAuth(); }
    throw new ApiError("Sign in to use this tool. Your session may have expired.", 401, data && data.code);
  }
  if (res.status === 429) throw new ApiError((data && data.error) || "Rate limit reached. Please wait a bit before trying again.", 429);
  if (res.status === 413) throw new ApiError("File too large (max 16 MB).", 413);
  if (!res.ok) throw new ApiError((data && (data.error || data.msg)) || `Request failed (${res.status})`, res.status, data && data.code);
  if (data && data.status === "error") throw new ApiError(data.error || "The module reported an error", 200);
  return data;
}

/** Queue a background scan, then follow its progress over SSE. */
async function streamScan(domain, modules, { onStart, onDone, onComplete, onError, onQueued }) {
  let job;
  try { job = await api("/api/osint/scan", { method: "POST", json: { domain, modules } }); }
  catch (err) { onError && onError(err.message); return null; }
  onQueued && onQueued(job);
  const es = new EventSource(`/api/osint/scan/${job.scan_id}/stream`);
  let finished = false;
  es.addEventListener("module_start", (e) => onStart && onStart(JSON.parse(e.data).module));
  es.addEventListener("module_done", (e) => { const d = JSON.parse(e.data); onDone && onDone(d.module, d.data); });
  es.addEventListener("complete", (e) => { finished = true; es.close(); onComplete && onComplete(JSON.parse(e.data)); });
  es.addEventListener("error", (e) => {
    if (finished) return;
    finished = true; es.close();
    let msg = "Lost connection to the progress stream. The scan keeps running; open it from Scan history.";
    if (e.data) { try { msg = JSON.parse(e.data).message || msg; } catch { /* ignore */ } }
    onError && onError(msg);
  });
  return es;
}

/** Run an async action while showing a busy state on a button. */
async function busy(btn, fn) {
  const html = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span>Working…`;
  try { return await fn(); } finally { btn.disabled = false; btn.innerHTML = html; }
}

// ───────────────────────────────────────────────────────────── results store + export
const lastResult = {};
function setExport(tool, target, data, scanId = null) {
  lastResult[tool] = { target, data, at: new Date().toISOString() };
  const bar = $(`.result-toolbar[data-for="${tool}"]`);
  if (!bar) return;
  bar.classList.remove("hidden");
  bar.innerHTML = `<span class="meta">${icon("clock")} ${esc(new Date().toLocaleTimeString())} · ${esc(target)}</span><span class="spacer"></span>
    <button class="btn btn-ghost btn-sm" data-act="copy">${icon("copy")}Copy JSON</button>
    <button class="btn btn-ghost btn-sm" data-act="download">${icon("download")}Download</button>
    ${scanId ? `<a class="btn btn-primary btn-sm" href="/api/scans/${Number(scanId)}/report.pdf">${icon("download")}PDF report</a>` : `<button class="btn btn-ghost btn-sm" data-act="print">Print</button>`}`;
  bar.onclick = async (e) => {
    const act = e.target.closest("[data-act]")?.dataset.act;
    const r = lastResult[tool];
    if (!act || !r) return;
    const text = JSON.stringify(r, null, 2);
    if (act === "copy") { await navigator.clipboard.writeText(text); toast("Copied results to clipboard", "ok", 2000); }
    if (act === "download") {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([text], { type: "application/json" }));
      a.download = `${tool}_${String(target).replace(/[^\w.-]+/g, "_")}_${Date.now()}.json`;
      a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    }
    if (act === "print") window.print();
  };
}
function clearExport(tool) { const bar = $(`.result-toolbar[data-for="${tool}"]`); if (bar) bar.classList.add("hidden"); }

// ───────────────────────────────────────────────────────────── activity log (local)
const activity = {
  key: "osint_activity",
  all() { try { return JSON.parse(localStorage.getItem(this.key) || "[]"); } catch { return []; } },
  add(tool, target, summary, kind = "muted") {
    const list = this.all().filter((a) => !(a.tool === tool && a.target === target));
    list.unshift({ tool, target, summary, kind, at: Date.now() });
    localStorage.setItem(this.key, JSON.stringify(list.slice(0, 25)));
    renderActivity();
  },
};

// ───────────────────────────────────────────────────────────── theme
function setTheme(id, announce = false) {
  if (!THEMES.some((t) => t.id === id)) id = "midnight";
  document.documentElement.dataset.theme = id;
  localStorage.setItem("theme", id);
  $$("[data-theme-id]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.themeId === id)));
  const meta = $('meta[name="theme-color"]');
  if (meta) meta.content = THEMES.find((t) => t.id === id).sw[0];
  if (announce) toast(`Theme: ${THEMES.find((t) => t.id === id).name}`, "info", 1500);
}
function renderThemes() {
  $("#themeSwitch").innerHTML = THEMES.map((t) =>
    `<button class="theme-dot" data-theme-id="${t.id}" title="${t.name} theme" aria-label="${t.name} theme">${icon(t.icon)}</button>`).join("");
  $("#themeCards").innerHTML = THEMES.map((t) => `
    <button class="theme-card" data-theme-id="${t.id}">
      <div class="sw" style="background:${t.sw[0]}">
        <i style="width:55%;background:${t.sw[1]}"></i><i style="width:80%;background:${t.sw[3]}"></i>
        <i style="width:40%;background:${t.sw[2]}"></i><i style="width:65%;background:${t.sw[3]}"></i>
      </div>
      <div class="nm">${t.name}</div><div class="ds">${t.desc}</div>
    </button>`).join("");
  document.addEventListener("click", (e) => { const b = e.target.closest("[data-theme-id]"); if (b) setTheme(b.dataset.themeId); });
  setTheme(document.documentElement.dataset.theme);
}

// ───────────────────────────────────────────────────────────── nav + router
function renderNav() {
  const groups = {};
  TOOLS.forEach((t) => (groups[t.cat] = groups[t.cat] || []).push(t));
  const link = (t) => `<a class="nav-link" href="#/${t.id}" data-nav="${t.id}">${icon(t.icon, "i")}<span>${esc(t.name)}</span>${t.auth ? `<span class="lock" data-lock>${icon("lock")}</span>` : ""}</a>`;
  $("#nav").innerHTML =
    `<div class="nav-group">${link(PAGES[0])}</div>` +
    Object.entries(groups).map(([cat, list]) => `<div class="nav-group"><div class="nav-label">${esc(cat)}</div>${list.map(link).join("")}</div>`).join("") +
    `<div class="nav-group"><div class="nav-label">Workspace</div>${PAGES.slice(1).map(link).join("")}</div>`;

  $("#toolGrid").innerHTML = TOOLS.map((t) => `
    <a class="tool-card" href="#/${t.id}" style="text-decoration:none">
      <span class="ic">${icon(t.icon, "i")}</span>
      <span class="t">${esc(t.name)}</span>
      <span class="d">${esc(t.desc)}</span>
      <span class="foot">${chip(t.badge, t.auth ? "accent" : "ok")}</span>
    </a>`).join("");
}

function route() {
  const id = (location.hash.replace(/^#\/?/, "").split("?")[0]) || "overview";
  const view = $(`#view-${id}`) ? id : "overview";
  $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${view}`));
  $$("[data-nav]").forEach((a) => {
    const on = a.dataset.nav === view;
    a.classList.toggle("active", on);
    on ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  });
  const item = [...TOOLS, ...PAGES].find((t) => t.id === view);
  document.title = `${item ? item.name : "Overview"} · OSINT Toolkit`;
  $("#sidebar").classList.remove("open");
  window.scrollTo({ top: 0 });
  const first = $(`#view-${view} input.input, #view-${view} textarea`);
  if (first && view !== "overview" && matchMedia("(pointer:fine)").matches) first.focus({ preventScroll: true });
  if (view === "settings") loadSettings();
  if (view === "history") loadHistory();
  if (view === "overview") { renderActivity(); loadServerHistory(); }
}

// ───────────────────────────────────────────────────────────── auth UI
function renderAuth() {
  const u = auth.user;
  const on = auth.signedIn;
  $("#loginBtn").classList.toggle("hidden", on);
  $("#userChip").classList.toggle("hidden", !on);
  if (on) { $("#userName").textContent = u.username; $("#userAvatar").textContent = (u.username || "?")[0].toUpperCase(); }
  const needVerify = on && auth.me && auth.me.email_verification_required && !u.email_verified;
  $$("[data-lock]").forEach((l) => l.classList.toggle("hidden", on));
  $$(".auth-slot").forEach((slot) => {
    slot.innerHTML = needVerify
      ? `<div class="banner">${icon("mail", "i")}<div><b>Verify your email to use server-side tools.</b> We sent a link to ${esc(u.email)}.</div><span class="spacer"></span><a class="btn btn-primary btn-sm" href="#/settings">Resend link</a></div>`
      : on ? "" : `<div class="banner">${icon("lock", "i")}<div><b>Sign in required.</b> This tool runs on our servers, so it needs a free account to prevent abuse.</div><span class="spacer"></span><a class="btn btn-primary btn-sm" href="/login">Sign in</a><a class="btn btn-ghost btn-sm" href="/register">Create account</a></div>`;
  });
}
async function logout() {
  try { await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin", headers: { "X-CSRF-TOKEN": getCookie("csrf_access_token") } }); } catch { /* ignore */ }
  auth.clear(); renderAuth(); toast("Signed out", "ok", 2000);
  location.hash = "#/";
}

// ───────────────────────────────────────────────────────────── smart search
const DETECTORS = [
  { tool: "geo",      label: "IP address", test: (s) => /^(\d{1,3}\.){3}\d{1,3}$/.test(s) || (/^[0-9a-f:]+$/i.test(s) && s.includes(":") && s.split(":").length > 2) },
  { tool: "hash",     label: "Hash",       test: (s) => /^[a-f0-9]+$/i.test(s) && [32, 40, 64, 128].includes(s.length) },
  { tool: "phishing", label: "URL",        test: (s) => /^https?:\/\//i.test(s) || (/^[\w-]+(\.[\w-]+)+\/.+/.test(s)) },
  { tool: "osint",    label: "Domain",     test: (s) => /^(?!-)[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})*\.[a-z]{2,}$/i.test(s) },
  { tool: "username", label: "Username",   test: (s) => /^[\w.-]{2,50}$/.test(s) },
];
const detect = (s) => DETECTORS.find((d) => d.test(s.trim()));
const TOOL_INPUT = { geo: "geoIp", hash: "hashInp", phishing: "phishUrl", osint: "osintDomain", username: "usernameInp" };
const TOOL_FORM  = { geo: "geoForm", hash: "hashForm", phishing: "phishForm", osint: "osintForm", username: "usernameForm" };

function launch(tool, value) {
  location.hash = `#/${tool}`;
  const inp = $(`#${TOOL_INPUT[tool]}`);
  if (!inp) return;
  inp.value = value;
  inp.dispatchEvent(new Event("input"));
  setTimeout(() => $(`#${TOOL_FORM[tool]}`).requestSubmit(), 60);
}

function initOmnibox() {
  const inp = $("#omniInput"), out = $("#omniDetect");
  inp.addEventListener("input", () => {
    const v = inp.value.trim();
    if (!v) { out.innerHTML = ""; return; }
    const d = detect(v);
    const t = d && TOOLS.find((x) => x.id === d.tool);
    out.innerHTML = d ? `Detected ${chip(d.label, "accent")} → will run <b>${esc(t.name)}</b>` : `${chip("Unrecognized", "warn")} Try a domain, IP, URL, hash or username.`;
  });
  $("#omniForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const v = inp.value.trim();
    const d = v && detect(v);
    if (!d) { toast("Couldn't recognize that input type", "warn"); return; }
    launch(d.tool, v);
  });
}

// ───────────────────────────────────────────────────────────── command palette
function openPalette() {
  if ($(".overlay")) return;
  const ov = document.createElement("div");
  ov.className = "overlay";
  ov.innerHTML = `<div class="palette" role="dialog" aria-modal="true" aria-label="Command palette">
    <div class="palette-input">${icon("search", "i")}<input placeholder="Type a tool, theme, or paste a target…" aria-label="Command" autocomplete="off" spellcheck="false"><kbd class="kbd">Esc</kbd></div>
    <div class="palette-list" role="listbox"></div>
    <div class="palette-foot"><span><kbd class="kbd">↑↓</kbd> navigate</span><span><kbd class="kbd">Enter</kbd> run</span><span><kbd class="kbd">Esc</kbd> close</span></div></div>`;
  document.body.appendChild(ov);
  const input = $("input", ov), list = $(".palette-list", ov);
  let items = [], sel = 0;

  const build = () => {
    const q = input.value.trim(), ql = q.toLowerCase();
    const cmds = [];
    const d = q && detect(q);
    if (d) cmds.push({ group: "Investigate", label: `Run ${TOOLS.find((t) => t.id === d.tool).name} on “${q}”`, sub: d.label, icon: "zap", run: () => launch(d.tool, q) });
    [...PAGES, ...TOOLS].forEach((t) => cmds.push({ group: "Go to", label: t.name, sub: t.cat || "", icon: t.icon, run: () => (location.hash = `#/${t.id}`) }));
    THEMES.forEach((t) => cmds.push({ group: "Theme", label: `Switch to ${t.name}`, sub: t.desc, icon: t.icon, run: () => setTheme(t.id, true) }));
    if (auth.signedIn) cmds.push({ group: "Account", label: "Sign out", icon: "logout", run: logout });
    else cmds.push({ group: "Account", label: "Sign in", icon: "login", run: () => (location.href = "/login") });
    cmds.push({ group: "Account", label: "Clear recent activity", icon: "trash", run: () => { localStorage.removeItem(activity.key); renderActivity(); toast("Activity cleared", "ok", 1500); } });
    items = d ? cmds.filter((c, i) => i === 0 || c.label.toLowerCase().includes(ql))
              : cmds.filter((c) => !ql || (c.label + " " + c.sub + " " + c.group).toLowerCase().includes(ql));
    sel = 0;
    let g = "";
    list.innerHTML = items.length ? items.map((c, i) => {
      const head = c.group !== g ? `<div class="palette-group">${esc((g = c.group))}</div>` : "";
      return `${head}<div class="palette-item" role="option" data-i="${i}" aria-selected="${i === 0}">${icon(c.icon, "i")}<span>${esc(c.label)}</span><span class="sub">${esc(c.sub || "")}</span></div>`;
    }).join("") : empty("No matches");
  };
  const highlight = () => $$(".palette-item", list).forEach((el) => {
    const on = +el.dataset.i === sel; el.setAttribute("aria-selected", on); if (on) el.scrollIntoView({ block: "nearest" });
  });
  const close = () => { ov.remove(); document.removeEventListener("keydown", onKey, true); };
  const run = (i) => { const c = items[i]; if (!c) return; close(); c.run(); };
  const onKey = (e) => {
    if (e.key === "Escape") { e.preventDefault(); close(); }
    else if (e.key === "ArrowDown") { e.preventDefault(); sel = Math.min(sel + 1, items.length - 1); highlight(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); sel = Math.max(sel - 1, 0); highlight(); }
    else if (e.key === "Enter") { e.preventDefault(); run(sel); }
  };
  input.addEventListener("input", build);
  list.addEventListener("click", (e) => { const it = e.target.closest(".palette-item"); if (it) run(+it.dataset.i); });
  ov.addEventListener("mousedown", (e) => { if (e.target === ov) close(); });
  document.addEventListener("keydown", onKey, true);
  build(); input.focus();
}

// ───────────────────────────────────────────────────────────── overview widgets
function renderActivity() {
  const el = $("#activity");
  const list = activity.all();
  $("#statScans").textContent = list.length;
  if (!list.length) { el.innerHTML = empty("No activity yet. Run a tool and it shows up here.", "clock"); return; }
  el.innerHTML = list.slice(0, 8).map((a, i) => {
    const t = TOOLS.find((x) => x.id === a.tool) || { name: a.tool, icon: "info" };
    return `<div class="activity-item" data-i="${i}" title="Open ${esc(t.name)}">${icon(t.icon, "i")}<span class="target">${esc(a.target)}</span>${chip(a.summary, a.kind)}<span class="meta">${esc(fmtTime(a.at))}</span></div>`;
  }).join("");
  el.onclick = (e) => {
    const it = e.target.closest(".activity-item"); if (!it) return;
    const a = list[+it.dataset.i];
    location.hash = `#/${a.tool}`;
    const inp = TOOL_INPUT[a.tool] && $(`#${TOOL_INPUT[a.tool]}`);
    if (inp) inp.value = a.target;
  };
}
async function loadServerHistory() {
  if (!auth.signedIn) { $("#statFindings").textContent = "—"; return; }
  try {
    const rows = await api("/api/scans");
    $("#statScans").textContent = rows.length + (rows.length === 25 ? "+" : "");
    $("#statFindings").textContent = rows.reduce((s, r) => s + (r.findings || 0), 0);
  } catch { $("#statFindings").textContent = "—"; }
}
function countUp() {
  $$("[data-count]").forEach((el) => {
    const target = +el.dataset.count, t0 = performance.now();
    const step = (now) => { const p = Math.min((now - t0) / 900, 1); el.textContent = Math.round(target * (1 - Math.pow(1 - p, 3))); if (p < 1) requestAnimationFrame(step); };
    requestAnimationFrame(step);
  });
}

// ═════════════════════════════════════════════════════════════ TOOLS

// ── Domain footprint (SSE) ─────────────────────────────────────────
const MOD_RENDER = {
  whois: (d) => card("WHOIS", kv([
    ["Registrar", esc(d.registrar || "—")], ["Organization", esc(d.org || "—")], ["Country", esc(d.country || "—")],
    ["Created", esc(d.creation_date || "—")], ["Expires", esc(d.expiration_date || "—")],
    d.name_servers?.length && ["Name servers", `<div class="chips">${d.name_servers.map((n) => chip(n)).join("")}</div>`],
  ]), { collapsible: true }),
  dns: (d) => card("DNS records", kv(Object.entries(d).map(([k, v]) => [k, `<div class="chips">${(v || []).map((r) => `<span class="chip muted mono">${esc(r)}</span>`).join("")}</div>`])),
    { badge: chip(`${Object.keys(d).length} types`, "info"), collapsible: true }),
  subdomains: (d) => {
    const bf = d.brute_force || [], ct = (d.crtsh || []).filter((s) => !bf.some((b) => b.subdomain === s));
    const body = bf.map((r) => `<div class="list-row"><span class="grow mono">${esc(r.subdomain)}</span>${chip(r.ip, "ok")}</div>`).join("") +
      ct.slice(0, 50).map((s) => `<div class="list-row"><span class="grow mono">${esc(s)}</span>${chip("crt.sh", "muted")}</div>`).join("");
    return card("Subdomains", body || empty("No subdomains found"), { badge: chip(`${d.total_unique || 0} found`, d.total_unique ? "accent" : "muted"), collapsible: true });
  },
  emails: (d) => {
    const all = [...(d.on_domain || []).map((e) => [e, "ok"]), ...(d.off_domain || []).map((e) => [e, "muted"])];
    return card("Email addresses", all.length ? `<div class="chips">${all.map(([e, k]) => `<span class="chip ${k} mono">${esc(e)}</span>`).join("")}</div>` : empty("No addresses found"),
      { badge: chip(`${d.total || 0} found`, d.total ? "accent" : "muted"), collapsible: true });
  },
  ssl: (d) => {
    const dl = d.days_left, k = dl > 60 ? "ok" : dl > 30 ? "warn" : "bad";
    return card("TLS certificate", kv([
      ["Status", d.valid ? chip("Valid", "ok") : chip("Invalid", "bad")], ["Protocol", chip(d.version || "—", "info")],
      ["Issuer", esc(d.issuer?.organizationName || "—")], ["Expires", `${esc(d.expires || "—")} ${dl != null ? chip(`${dl} days`, k) : ""}`],
    ]) + (d.warnings || []).map((w) => alertBox(esc(w), "warn")).join(""), { badge: d.valid ? chip("OK", "ok") : chip("Issue", "bad"), collapsible: true });
  },
  headers: (d) => {
    const g = String(d.grade || "F"), k = g.startsWith("A") ? "ok" : g === "B" ? "info" : g === "C" ? "warn" : "bad";
    const total = (d.score || 0) + (d.missing || []).length;
    const present = Object.keys(d.present || {});
    return card("Security headers",
      `<div class="score" style="margin-bottom:12px"><div class="grade" style="color:var(--${k})">${esc(g)}</div><div><div class="score-title">${esc(d.score)} / ${esc(total)} headers present</div><div class="meta">Graded against OWASP-recommended response headers</div></div></div>` +
      (d.missing || []).map((m) => `<div class="list-row"><span class="grow"><b>${esc(m.header)}</b><div class="meta">${esc(m.desc || "")}</div></span>${chip(m.severity, sevKind(m.severity))}</div>`).join("") +
      (present.length ? `<div class="chips" style="margin-top:10px">${present.map((h) => chip("✓ " + h, "ok")).join("")}</div>` : "") +
      (d.warnings || []).filter((w) => !/^Missing critical/.test(w)).map((w) => alertBox(esc(w), "warn")).join(""),
      { badge: chip(`Grade ${g}`, k), collapsible: true });
  },
  js: (d) => card("JavaScript secrets",
    (d.findings || []).length
      ? d.findings.map((f) => `<div class="list-row"><span class="grow"><b>${esc(f.type)}</b><div><code>${esc(String(f.match).slice(0, 90))}</code></div>${f.source ? `<div class="meta mono">${esc(f.source)}</div>` : ""}</span>${chip(f.severity || "high", sevKind(f.severity || "high"))}</div>`).join("")
      : alertBox(`No secrets found in ${esc(d.js_files_scanned || 0)} JavaScript files.`, "ok"),
    { badge: chip(`${(d.findings || []).length} findings`, (d.findings || []).length ? "bad" : "ok"), collapsible: true }),
  ports: (d) => card("Open ports",
    (d.open_ports || []).map((p) => `<div class="list-row">${chip(p.port, "info")}<span class="grow">${esc(p.service)}</span>${p.risky ? chip("Risky", "bad") : chip("Open", "ok")}</div>`).join("") || alertBox("No open ports among the common set.", "ok"),
    { badge: chip(`${d.total_open || 0} open`, d.total_open ? "warn" : "ok"), collapsible: true }),
};
MOD_RENDER.shodan = (d) => {
  const hosts = Object.entries(d);
  return card("Shodan host intel", hosts.map(([ip, h]) => h.error
    ? `<div class="list-row"><span class="grow mono">${esc(ip)}</span>${chip(h.error, "warn")}</div>`
    : `<div class="result" style="margin-bottom:8px"><div class="result-head"><span class="mono">${esc(ip)}</span><span class="spacer"></span>${chip(h.org || "?", "muted")}</div><div class="result-body">` +
      kv([["Location", esc([h.city, h.country].filter(Boolean).join(", "))], ["OS", esc(h.os || "—")],
          ["Ports", `<div class="chips">${(h.open_ports || []).map((p) => chip(p, "info")).join("")}</div>`],
          h.vulns?.length && ["Known CVEs", `<div class="chips">${h.vulns.slice(0, 40).map((v) => `<a class="chip bad mono" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v)}" target="_blank" rel="noopener noreferrer">${esc(v)}</a>`).join("")}</div>`]]) +
      `</div></div>`).join("") || empty("No hosts"), { badge: chip(`${hosts.length} hosts`, "info"), collapsible: true });
};
const renderModule = (m, r) => {
  if (r && r.status === "skipped") return card(m.toUpperCase(), alertBox(esc(r.reason || "Skipped"), "info"), { badge: chip("Skipped", "muted"), collapsible: true });
  if (r && r.status === "no_records") return card(m.toUpperCase(), alertBox("No records found for this domain.", "info"), { badge: chip("Empty", "muted"), collapsible: true });
  if (r && r.status === "success" && m === "dns" && r.resolver === "dns-over-https")
    return MOD_RENDER.dns(r.data || {}).replace('<div class="result-body">', `<div class="result-body">${alertBox("Port 53 looked blocked from the server, so these records came via DNS-over-HTTPS.", "info")}`);
  if (!r || r.status !== "success") return card(m.toUpperCase(), alertBox(esc(r?.error || "Module failed"), "bad"), { badge: chip("Error", "bad"), collapsible: true });
  return (MOD_RENDER[m] || ((d) => card(m, `<pre class="mono">${esc(JSON.stringify(d, null, 2))}</pre>`)))(r.data || {});
};

let osintStream = null;
function initOsint() {
  $("#osintForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const raw = $("#osintDomain").value.trim();
    const domain = raw.replace(/^https?:\/\//i, "").split(/[/?#]/)[0];
    if (!domain) { toast("Enter a domain to scan", "warn"); return; }
    if (osintStream) osintStream.close();
    const preset = $("#osintModules").value;
    const selected = preset === "all" ? OSINT_MODULES.map((m) => m[0]).filter((m) => m !== "ports" || document.documentElement.dataset.portScan !== "off") : preset.split(",");
    const btn = $("#osintBtn"), res = $("#osintResults"), collected = {};
    let done = 0;
    btn.disabled = true; btn.innerHTML = `<span class="spinner"></span>Scanning…`;
    res.innerHTML = ""; clearExport("osint");
    $("#osintProgress").classList.remove("hidden");
    $("#osintPipeline").innerHTML = OSINT_MODULES.map(([id, label]) =>
      `<div class="stage ${selected.includes(id) ? "" : "skip"}" id="st-${id}"><span class="dot"></span>${label}</div>`).join("");
    const setProg = (label) => {
      const pct = Math.round((done / selected.length) * 100);
      $("#osintBar").style.width = pct + "%"; $("#osintPct").textContent = pct + "%"; $("#osintStatus").textContent = label;
    };
    setProg(`Connecting to ${domain}…`);
    const reset = () => { btn.disabled = false; btn.innerHTML = `${icon("zap")}Launch scan`; osintStream = null; };
    streamScan(domain, preset, {
      onQueued: (job) => { setProg(`Queued as scan #${job.scan_id} · ${job.quota.scans_today}/${job.quota.daily_limit || "∞"} today`); },
      onStart: (m) => { $(`#st-${m}`)?.classList.add("run"); setProg(`Running ${m}…`); },
      onDone: (m, r) => {
        done++; collected[m] = r;
        const st = $(`#st-${m}`); if (st) { st.classList.remove("run"); st.classList.add(r.status === "success" ? "ok" : "err"); }
        res.insertAdjacentHTML("beforeend", renderModule(m, r));
        setProg(`${done} of ${selected.length} modules complete`);
      },
      onComplete: (c) => {
        reset(); setProg(`Scan complete · ${c.findings} findings`);
        $("#osintBar").style.width = "100%"; $("#osintPct").textContent = "100%";
        setExport("osint", domain, collected, c.scan_id);
        activity.add("osint", domain, `${c.findings} findings`, c.findings ? "warn" : "ok");
        toast(`Scan of ${domain} complete`, "ok");
      },
      onError: (msg) => {
        reset(); $("#osintStatus").textContent = msg;
        res.insertAdjacentHTML("afterbegin", alertBox(esc(msg), "bad"));
        toast(msg, "bad");
      },
    }).then((es) => { osintStream = es; });
  });
}

/** Render a saved scan (from history) into the Domain footprint view. */
async function openScan(id) {
  location.hash = "#/osint";
  const res = $("#osintResults");
  res.innerHTML = skeleton();
  try {
    const s = await api(`/api/scans/${id}`);
    $("#osintDomain").value = s.target;
    $("#osintProgress").classList.remove("hidden");
    const mods = (s.modules || "").split(",");
    $("#osintPipeline").innerHTML = OSINT_MODULES.map(([mid, label]) => {
      const r = s.results[mid];
      const cls = !mods.includes(mid) ? "skip" : !r ? "" : r.status === "success" || r.status === "skipped" ? "ok" : "err";
      return `<div class="stage ${cls}"><span class="dot"></span>${label}</div>`;
    }).join("");
    $("#osintBar").style.width = "100%"; $("#osintPct").textContent = s.status;
    $("#osintStatus").textContent = `Scan #${s.id} · ${new Date(s.created_at.replace(" ", "T") + "Z").toLocaleString()} · ${s.findings} findings`;
    res.innerHTML = (s.error ? alertBox(esc(s.error), "bad") : "") + mods.filter((m) => s.results[m]).map((m) => renderModule(m, s.results[m])).join("");
    setExport("osint", s.target, s.results, s.status === "done" ? s.id : null);
  } catch (err) { res.innerHTML = alertBox(esc(err.message), "bad"); }
}

// ── Username ───────────────────────────────────────────────────────
function initUsername() {
  $("#usernameForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const u = $("#usernameInp").value.trim();
    if (!u) { toast("Enter a username", "warn"); return; }
    const res = $("#usernameResults"), prog = $("#usernameProg"), bar = $("#usernamePBar");
    busy($("#usernameBtn"), async () => {
      res.innerHTML = ""; clearExport("username");
      prog.classList.remove("hidden"); bar.style.width = "0%"; $("#usernameStatus").textContent = "Checking 27 platforms…";
      let pct = 0; const iv = setInterval(() => { pct = Math.min(pct + 2, 90); bar.style.width = pct + "%"; }, 250);
      try {
        const { data: d } = await api("/api/username/search", { method: "POST", json: { username: u } });
        bar.style.width = "100%";
        $("#usernameStatus").textContent = `Checked ${d.total_checked} platforms`;
        const found = d.found.map((p) => `<a class="platform" href="${esc(safeUrl(p.url))}" target="_blank" rel="noopener noreferrer"><span class="dot"></span>${esc(p.platform)}${icon("external")}</a>`).join("");
        const miss = (d.not_found || []).map((p) => `<span class="platform miss"><span class="dot"></span>${esc(p.platform)}</span>`).join("");
        res.innerHTML = card(`Found on ${d.total_found} platforms`, found ? `<div class="platforms">${found}</div>` : empty("No accounts found for this handle"), { badge: chip(`${d.total_found}/${d.total_checked}`, d.total_found ? "ok" : "muted") }) +
          (miss ? card("Not found", `<div class="platforms">${miss}</div>`, { collapsible: true, open: false }) : "");
        setExport("username", u, d);
        activity.add("username", u, `${d.total_found} profiles`, d.total_found ? "accent" : "muted");
      } catch (err) { res.innerHTML = alertBox(esc(err.message), "bad"); }
      finally { clearInterval(iv); setTimeout(() => prog.classList.add("hidden"), 1200); }
    });
  });
}

// ── Image forensics ────────────────────────────────────────────────
let imgFile = null, imgTool = "exif";
const imgCache = {};
function renderImage(tool, d) {
  if (tool === "exif") {
    const basic = Object.entries(d.basic || {}).map(([k, v]) => [k, esc(v)]);
    const gps = d.gps ? alertBox(`<b>GPS coordinates embedded</b> · ${esc(d.gps.latitude)}, ${esc(d.gps.longitude)} · <a href="${esc(safeUrl(d.gps.maps_url))}" target="_blank" rel="noopener noreferrer">Open map</a>`, "warn") : alertBox("No GPS location embedded.", "ok");
    const exif = Object.entries(d.exif || {});
    return card("Metadata", kv(basic) + gps + (d.warnings || []).filter((w) => !/GPS/i.test(w)).map((w) => alertBox(esc(w), "warn")).join(""), { badge: chip(`${exif.length} EXIF tags`, "info") }) +
      (exif.length ? card("All EXIF tags", kv(exif.slice(0, 80).map(([k, v]) => [k, `<span class="mono">${esc(String(v).slice(0, 200))}</span>`])), { collapsible: true, open: false }) : "");
  }
  if (tool === "stego") {
    const s = d.risk_score ?? 0, k = s >= 5 ? "bad" : s >= 3 ? "warn" : "ok";
    return card("Steganography analysis",
      `<div class="score" style="margin-bottom:12px">${ring(s, 10, k, "/ 10")}<div><div class="score-title" style="color:var(--${k})">${esc(String(d.verdict || "").replace(/_/g, " ").toUpperCase())}</div><div class="meta">Hidden-payload risk</div></div></div>` +
      kv([["Entropy", esc(d.entropy?.overall)], ["LSB ones ratio", esc(d.lsb?.ones_ratio)]]) +
      (d.findings || []).map((f) => alertBox(esc(f), "warn")).join("") +
      (d.hidden_text ? alertBox(`<b>Extracted text:</b> <code>${esc(d.hidden_text)}</code>`, "bad") : ""));
  }
  const vt = d.virustotal || {};
  const vtHtml = vt.status === "skipped" ? alertBox(esc(vt.reason || "VirusTotal skipped. Add an API key in Settings."), "info")
    : vt.malicious > 0 ? alertBox(`VirusTotal: <b>${esc(vt.malicious)}/${esc(vt.total)}</b> engines flagged this file`, "bad") : alertBox("VirusTotal: no engines flagged this file", "ok");
  return card("Fingerprints", kv([
    ["MD5", `<code>${esc(d.hashes?.md5)}</code>`], ["SHA-256", `<code>${esc(d.hashes?.sha256)}</code>`],
    ["pHash", `<code>${esc(d.perceptual_hashes?.phash)}</code>`], ["dHash", `<code>${esc(d.perceptual_hashes?.dhash)}</code>`],
  ]) + vtHtml + `<div class="chips" style="margin-top:12px"><a class="btn btn-ghost btn-sm" href="https://lens.google.com/" target="_blank" rel="noopener">Google Lens ${icon("external")}</a><a class="btn btn-ghost btn-sm" href="https://tineye.com" target="_blank" rel="noopener">TinEye ${icon("external")}</a><a class="btn btn-ghost btn-sm" href="https://yandex.com/images/" target="_blank" rel="noopener">Yandex ${icon("external")}</a></div>`);
}
async function runImage() {
  if (!imgFile) return;
  const res = $("#imgResults");
  $("#imgEmpty").classList.add("hidden");
  if (imgCache[imgTool]) { res.innerHTML = renderImage(imgTool, imgCache[imgTool]); animateRings(res); setExport("image", imgFile.name, imgCache[imgTool]); return; }
  res.innerHTML = skeleton(); clearExport("image");
  const fd = new FormData(); fd.append("file", imgFile); fd.append("tool", imgTool);
  try {
    const { data } = await api("/api/image/upload", { method: "POST", form: fd });
    imgCache[imgTool] = data;
    res.innerHTML = renderImage(imgTool, data); animateRings(res);
    setExport("image", imgFile.name, data);
    activity.add("image", imgFile.name, imgTool, "info");
  } catch (err) { res.innerHTML = alertBox(esc(err.message), "bad"); }
}
function initImage() {
  const setFile = (f) => {
    if (!f) return;
    if (!/^image\//.test(f.type)) { toast("Please choose an image file", "warn"); return; }
    imgFile = f; Object.keys(imgCache).forEach((k) => delete imgCache[k]);
    const url = URL.createObjectURL(f);
    $("#imgPreview").innerHTML = `<img class="preview-img" alt="Selected image preview"><div class="meta" style="text-align:center;margin-top:6px">${esc(f.name)} · ${(f.size / 1024).toFixed(0)} KB</div>`;
    $("#imgPreview img").src = url;
    runImage();
  };
  wireDrop($("#imgDrop"), $("#imgFile"), setFile);
  $("#imgTabs").addEventListener("click", (e) => {
    const t = e.target.closest(".tab"); if (!t) return;
    $$("#imgTabs .tab").forEach((x) => x.setAttribute("aria-selected", String(x === t)));
    imgTool = t.dataset.tool;
    runImage();
  });
}
function wireDrop(zone, input, cb) {
  zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("drag"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("drag"));
  zone.addEventListener("drop", (e) => { e.preventDefault(); zone.classList.remove("drag"); cb(e.dataTransfer.files[0]); });
  zone.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } });
  input.addEventListener("change", () => { cb(input.files[0]); input.value = ""; });
}

// ── SSE-backed single-purpose audits (TLS/headers, JS) ───────────
function initStreamTool(formId, inputId, btnId, resId, tool, modules, summarize) {
  $(formId).addEventListener("submit", (e) => {
    e.preventDefault();
    const domain = $(inputId).value.trim().replace(/^https?:\/\//i, "").split(/[/?#]/)[0];
    if (!domain) { toast("Enter a domain", "warn"); return; }
    const btn = $(btnId), res = $(resId), collected = {};
    btn.disabled = true; const html = btn.innerHTML; btn.innerHTML = `<span class="spinner"></span>Working…`;
    res.innerHTML = skeleton(); clearExport(tool);
    let first = true;
    const reset = () => { btn.disabled = false; btn.innerHTML = html; };
    streamScan(domain, modules, {
      onDone: (m, r) => { if (first) { res.innerHTML = ""; first = false; } collected[m] = r; res.insertAdjacentHTML("beforeend", renderModule(m, r)); },
      onComplete: (c) => { reset(); setExport(tool, domain, collected, c.scan_id); const [s, k] = summarize(collected); activity.add(tool, domain, s, k); },
      onError: (msg) => { reset(); res.innerHTML = alertBox(esc(msg), "bad"); },
    });
  });
}

// ── Phishing ───────────────────────────────────────────────────────
function initPhishing() {
  $("#phishForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const url = $("#phishUrl").value.trim();
    if (!url) { toast("Enter a URL", "warn"); return; }
    const res = $("#phishResults");
    busy($("#phishBtn"), async () => {
      res.innerHTML = skeleton(); clearExport("phishing");
      try {
        const { data: d } = await api("/api/phishing/check", { method: "POST", json: { url } });
        const k = { critical: "bad", warning: "warn", low: "info" }[d.severity] || "ok";
        res.innerHTML = card("Verdict",
          `<div class="score" style="margin-bottom:12px">${ring(d.score, 100, k, "risk")}<div><div class="score-title" style="color:var(--${k})">${esc(d.verdict)}</div><div class="meta mono">${esc(d.features?.domain || url)}</div></div></div>` +
          ((d.reasons || []).map((r) => alertBox(esc(r), "warn")).join("") || alertBox("No suspicious indicators found.", "ok")),
          { badge: chip(d.severity || "safe", k) }) +
          (d.features ? card("Signals evaluated", kv(Object.entries(d.features).map(([a, b]) => [a.replace(/_/g, " "), typeof b === "boolean" ? chip(b ? "yes" : "no", b ? "warn" : "muted") : `<span class="mono">${esc(b)}</span>`])), { collapsible: true, open: false }) : "");
        animateRings(res);
        setExport("phishing", url, d);
        activity.add("phishing", url, `risk ${d.score}`, k);
      } catch (err) { res.innerHTML = alertBox(esc(err.message), "bad"); }
    });
  });
}

// ── Ports ──────────────────────────────────────────────────────────
function initPorts() {
  $("#portForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const host = $("#portHost").value.trim();
    if (!host) { toast("Enter a host", "warn"); return; }
    const res = $("#portResults");
    busy($("#portBtn"), async () => {
      res.innerHTML = skeleton(); clearExport("ports");
      try {
        const { data: d } = await api("/api/ports/scan", { method: "POST", json: { host } });
        res.innerHTML = MOD_RENDER.ports(d) + (d.warnings || []).map((w) => alertBox(esc(w), "warn")).join("");
        setExport("ports", host, d);
        activity.add("ports", host, `${d.total_open} open`, d.total_open ? "warn" : "ok");
      } catch (err) { res.innerHTML = alertBox(esc(err.message), "bad"); }
    });
  });
}

// ── Geo ────────────────────────────────────────────────────────────
function initGeo() {
  $("#geoForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const ip = $("#geoIp").value.trim();
    if (!ip) { toast("Enter an IP address", "warn"); return; }
    const res = $("#geoResults");
    busy($("#geoBtn"), async () => {
      res.innerHTML = skeleton(); clearExport("geo");
      try {
        const { data: d } = await api("/api/ip/geolocate", { method: "POST", json: { ip } });
        res.innerHTML = card(ip, kv([
          ["Location", esc([d.city, d.region, d.country].filter(Boolean).join(", ") || "—")],
          ["ISP", esc(d.isp || "—")], ["ASN", `<span class="mono">${esc(d.asn || "—")}</span>`],
          ["Proxy / VPN", d.is_proxy ? chip("Yes", "bad") : chip("No", "ok")],
          ["Datacenter", d.is_hosting ? chip("Yes", "warn") : chip("No", "ok")],
          d.latitude != null && ["Coordinates", `<span class="mono">${esc(d.latitude)}, ${esc(d.longitude)}</span>`],
        ]) + (d.warnings || []).map((w) => alertBox(esc(w), "warn")).join("") +
          (d.maps_url ? `<a class="btn btn-ghost btn-sm" style="margin-top:12px" href="${esc(safeUrl(d.maps_url))}" target="_blank" rel="noopener noreferrer">${icon("pin")}Open in Maps</a>` : ""),
          { badge: chip(d.country || "Unknown", "info") });
        setExport("geo", ip, d);
        activity.add("geo", ip, d.country || "located", "info");
      } catch (err) { res.innerHTML = alertBox(esc(err.message), "bad"); }
    });
  });
}

// ── CVE ────────────────────────────────────────────────────────────
function initCve() {
  $("#cveForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const kw = $("#cveQuery").value.trim();
    if (!kw) { toast("Enter a product or keyword", "warn"); return; }
    const res = $("#cveResults");
    busy($("#cveBtn"), async () => {
      res.innerHTML = skeleton(); clearExport("cve");
      try {
        const { data: d } = await api("/api/cve/lookup", { method: "POST", json: { keyword: kw, limit: +$("#cveLimit").value } });
        const rows = (d.cves || []).map((c) => `<tr>
          <td><a class="mono" href="${esc(safeUrl(c.url))}" target="_blank" rel="noopener noreferrer">${esc(c.id)}</a></td>
          <td>${chip(c.severity || "N/A", sevKind(c.severity))}</td>
          <td class="mono">${esc(c.score ?? "—")}</td>
          <td style="color:var(--text-2)">${esc(String(c.description || "").slice(0, 220))}${String(c.description || "").length > 220 ? "…" : ""}</td></tr>`).join("");
        res.innerHTML = card(`${d.total_found} CVEs match “${kw}”`,
          rows ? `<div class="table-wrap"><table><thead><tr><th>ID</th><th>Severity</th><th>CVSS</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table></div>` : empty("No CVEs found"),
          { badge: `<span class="chips">${chip(`${d.critical || 0} critical`, "bad")}${chip(`${d.high || 0} high`, "warn")}</span>` });
        setExport("cve", kw, d);
        activity.add("cve", kw, `${d.total_found} CVEs`, d.critical ? "bad" : "info");
      } catch (err) { res.innerHTML = alertBox(esc(err.message), "bad"); }
    });
  });
}

// ── Password ───────────────────────────────────────────────────────
function initPassword() {
  const inp = $("#pwdInp");
  inp.addEventListener("input", () => {
    const p = inp.value, wrap = $("#pwdMeterWrap");
    if (!p) { wrap.classList.add("hidden"); return; }
    wrap.classList.remove("hidden");
    const score = Math.min(4, [p.length >= 8, /[A-Z]/.test(p) && /[a-z]/.test(p), /\d/.test(p), /[^a-zA-Z0-9]/.test(p), p.length >= 14].filter(Boolean).length);
    const colors = ["bad", "bad", "warn", "ok", "ok"], labels = ["Very weak", "Weak", "Fair", "Strong", "Very strong"];
    $("#pwdFill").style.width = ((score + 1) / 5) * 100 + "%";
    $("#pwdFill").style.background = `var(--${colors[score]})`;
    $("#pwdLabel").textContent = `${labels[score]} · ${p.length} characters (quick local estimate)`;
  });
  $("#pwdForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const pwd = inp.value;
    if (!pwd) { toast("Enter a password to analyze", "warn"); return; }
    const res = $("#pwdResults");
    busy($("#pwdBtn"), async () => {
      res.innerHTML = skeleton();
      try {
        const { data: d } = await api("/api/password/check", { method: "POST", json: { password: pwd } });
        const s = d.strength || {}, b = d.breach || {};
        const k = { red: "bad", yellow: "warn", green: "ok" }[s.color] || "info";
        const breach = b.breached === true ? alertBox(`<b>Found in ${Number(b.count).toLocaleString()} breaches.</b> Never use this password.`, "bad")
          : b.breached === false ? alertBox("Not found in known breach corpora.", "ok") : alertBox("Breach status could not be checked right now.", "info");
        res.innerHTML = card("Analysis",
          `<div class="score" style="margin-bottom:12px">${ring(s.score ?? 0, s.score > 4 ? 5 : 4, k, s.score > 4 ? "/ 5" : "/ 4")}<div><div class="score-title" style="color:var(--${k})">${esc(s.label || "—")}</div><div class="meta">${esc(d.length)} characters</div></div></div>` +
          breach + (d.patterns || []).map((p) => alertBox(esc(p), "warn")).join("") +
          (s.crack_online ? kv([["Online attack", esc(s.crack_online)], ["Offline attack", esc(s.crack_offline || "—")]]) : "") +
          ((s.feedback?.suggestions || []).length ? `<div style="margin-top:10px">${s.feedback.suggestions.map((x) => `<div class="list-row"><span class="grow">→ ${esc(x)}</span></div>`).join("")}</div>` : ""));
        animateRings(res);
        activity.add("password", "•".repeat(Math.min(pwd.length, 12)), s.label || "checked", k);
      } catch (err) { res.innerHTML = alertBox(esc(err.message), "bad"); }
    });
  });
}

// ── Hash ───────────────────────────────────────────────────────────
function initHash() {
  let t;
  const inp = $("#hashInp");
  inp.addEventListener("input", () => {
    clearTimeout(t);
    const h = inp.value.trim();
    if (!h) { $("#hashTypeLabel").textContent = "Type is detected automatically as you paste."; return; }
    t = setTimeout(async () => {
      try {
        const d = await api("/api/hash/detect", { method: "POST", json: { hash: h } });
        $("#hashTypeLabel").innerHTML = `Detected ${chip(d.type, "accent")} · ${esc(h.length)} characters`;
      } catch { /* ignore */ }
    }, 250);
  });
  $("#hashForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const h = inp.value.trim();
    if (!h) { toast("Paste a hash first", "warn"); return; }
    const res = $("#hashResults");
    busy($("#hashBtn"), async () => {
      res.innerHTML = `<div class="result"><div class="result-body"><div class="progress indeterminate"><span></span></div><div class="meta" style="margin-top:8px">Trying word list with mutations…</div></div></div>`;
      try {
        const { data: d } = await api("/api/hash/crack", { method: "POST", json: { hash: h } });
        res.innerHTML = d.cracked
          ? card("Cracked", `<div style="text-align:center;padding:10px 0">${icon("unlock", "i i-lg")}<div style="margin:10px 0"><code style="font-size:18px;padding:6px 12px">${esc(d.plaintext)}</code></div><div class="meta">${esc(d.hash_type)} · ${esc(d.attempts)} attempts</div></div>`, { badge: chip("Weak", "bad") })
          : card("Not cracked", `<div style="text-align:center;padding:10px 0">${icon("lock", "i i-lg")}<div class="meta" style="margin-top:8px">Tried ${esc(d.wordlist_size)} candidates. Not in the word list.</div></div>`, { badge: chip("Resisted", "ok") });
        activity.add("hash", h.slice(0, 16) + "…", d.cracked ? "cracked" : "not cracked", d.cracked ? "bad" : "ok");
      } catch (err) { res.innerHTML = alertBox(esc(err.message), "bad"); }
    });
  });
}

// ── QR ─────────────────────────────────────────────────────────────
function initQr() {
  $("#qrForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const text = $("#qrText").value.trim();
    if (!text) { toast("Enter text to encode", "warn"); return; }
    const out = $("#qrGenResult");
    busy($("#qrBtn"), async () => {
      out.innerHTML = skeleton();
      try {
        const { data } = await api("/api/qr/generate", { method: "POST", json: { text } });
        const b64 = String(data.image_b64).replace(/[^A-Za-z0-9+/=]/g, "");
        out.innerHTML = `<img src="data:image/png;base64,${b64}" alt="Generated QR code" style="width:180px;border-radius:var(--radius-sm);background:#fff;padding:8px">
          <div style="margin-top:10px"><a class="btn btn-ghost btn-sm" download="qrcode.png" href="data:image/png;base64,${b64}">${icon("download")}Download PNG</a></div>`;
      } catch (err) { out.innerHTML = alertBox(esc(err.message), "bad"); }
    });
  });
  wireDrop($("#qrDrop"), $("#qrDecodeFile"), async (file) => {
    if (!file) return;
    const out = $("#qrDecodeResult");
    out.innerHTML = skeleton();
    const fd = new FormData(); fd.append("file", file);
    try {
      const { data } = await api("/api/qr/decode", { method: "POST", form: fd });
      const dec = data.decoded || [];
      out.innerHTML = dec.length ? dec.map((d) => {
        const isUrl = /^https?:\/\//i.test(d.text);
        return alertBox(`${chip(d.type, "info")} <code>${esc(d.text)}</code>${isUrl ? `<div class="meta" style="margin-top:6px">Contains a link. <a href="#/phishing" data-phish="${esc(d.text)}">Check it with the phishing detector first.</a></div>` : ""}`, isUrl ? "warn" : "ok");
      }).join("") : alertBox(esc(data.note || "No QR code found in this image."), "warn");
      $$("[data-phish]", out).forEach((a) => a.addEventListener("click", (ev) => { ev.preventDefault(); launch("phishing", a.dataset.phish); }));
    } catch (err) { out.innerHTML = alertBox(esc(err.message), "bad"); }
  });
}

// ── Scan history ──────────────────────────────────────────────────
async function loadHistory() {
  const el = $("#historyBody");
  if (!auth.signedIn) { el.innerHTML = empty("Sign in to see your saved scans.", "lock"); return; }
  el.innerHTML = skeleton();
  try {
    const rows = await api("/api/scans");
    if (!rows.length) { el.innerHTML = empty("No scans yet. Run a domain footprint and it's saved here automatically.", "clock"); return; }
    const st = { done: "ok", running: "info", queued: "muted", error: "bad" };
    el.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Target</th><th>Modules</th><th>Status</th><th>Findings</th><th>When</th><th></th></tr></thead><tbody>${rows.map((r) => `
      <tr data-id="${Number(r.id)}">
        <td><button class="btn btn-ghost btn-sm mono" data-h="open" title="Open results">${esc(r.target)}</button></td>
        <td class="meta">${esc((r.modules || "").split(",").length)} modules</td>
        <td>${chip(r.status, st[r.status] || "muted")}</td>
        <td>${chip(r.findings ?? 0, r.findings ? "warn" : "ok")}</td>
        <td class="meta">${esc(fmtTime(String(r.created_at).replace(" ", "T") + "Z"))}</td>
        <td style="text-align:right;white-space:nowrap">
          ${r.status === "done" ? `<a class="btn btn-ghost btn-sm" href="/api/scans/${Number(r.id)}/report.pdf" title="Download PDF">${icon("download")}PDF</a>` : ""}
          <button class="btn btn-ghost btn-sm" data-h="del" title="Delete scan">${icon("trash")}</button>
        </td></tr>`).join("")}</tbody></table></div>`;
  } catch (err) { el.innerHTML = alertBox(esc(err.message), "bad"); }
}
function initHistory() {
  $("#historyBody").addEventListener("click", async (e) => {
    const b = e.target.closest("[data-h]"); if (!b) return;
    const id = +b.closest("tr").dataset.id;
    if (b.dataset.h === "open") return openScan(id);
    // Two-step delete instead of a blocking confirm() dialog.
    if (!b.dataset.armed) { b.dataset.armed = "1"; b.classList.add("btn-danger"); b.innerHTML = `${icon("trash")}Confirm`; setTimeout(() => { if (b.isConnected) { delete b.dataset.armed; b.classList.remove("btn-danger"); b.innerHTML = icon("trash"); } }, 3000); return; }
    try { await api(`/api/scans/${id}`, { method: "DELETE" }); toast("Scan deleted", "ok", 1500); loadHistory(); }
    catch (err) { toast(err.message, "bad"); }
  });
  $("#historyRefresh").addEventListener("click", loadHistory);
}

// ── Settings ───────────────────────────────────────────────────────
async function loadSettings() {
  const params = new URLSearchParams(location.hash.split("?")[1] || "");
  if (params.get("verified") === "1") { toast("Email verified. Thanks!", "ok"); history.replaceState(null, "", "#/settings"); }
  if (params.get("verified") === "invalid") { toast("That verification link is invalid or expired", "bad"); history.replaceState(null, "", "#/settings"); }
  $("#securityPanel").classList.toggle("hidden", !auth.signedIn);
  if (!auth.signedIn) { $("#accountBody").innerHTML = `<div class="meta">Sign in to manage your account and API keys.</div>`; return; }
  try {
    const me = await syncMe();
    const q = me.quota || {};
    const pct = q.daily_limit ? Math.min(100, Math.round((q.scans_today / q.daily_limit) * 100)) : 0;
    $("#accountBody").innerHTML = kv([
      ["Username", esc(me.username)],
      ["Email", `${esc(me.email)} ${me.email_verified ? chip("Verified", "ok") : `${chip("Unverified", "warn")} <button class="btn btn-ghost btn-sm" id="resendVerify">Resend link</button>`}`],
      ["Member since", esc(String(me.created_at).slice(0, 10))],
      ["Scans (24h)", q.daily_limit ? `${esc(q.scans_today)} / ${esc(q.daily_limit)}<div class="meter" style="max-width:260px"><span style="width:${pct}%;background:var(--${pct > 85 ? "bad" : "accent"})"></span></div>` : esc(q.scans_today)],
    ]) + `<button class="btn btn-danger btn-sm" style="margin-top:12px" id="settingsLogout">${icon("logout")}Sign out</button>`;
    $("#settingsLogout").onclick = logout;
    const rv = $("#resendVerify");
    if (rv) rv.onclick = () => busy(rv, async () => { try { const r = await api("/api/auth/resend-verification", { method: "POST" }); toast(r.message, "ok"); } catch (err) { toast(err.message, "bad"); } });
    const keys = await api("/api/settings/keys");
    ["shodan", "virustotal", "hibp"].forEach((k) => ($(`#key-${k}`).placeholder = keys[k] || "Not set"));
  } catch (err) { $("#accountBody").innerHTML = alertBox(esc(err.message), "bad"); }
}
function initSettings() {
  $("#keysForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const body = {};
    ["shodan", "virustotal", "hibp"].forEach((k) => { const v = $(`#key-${k}`).value.trim(); if (v) body[k] = v; });
    if (!Object.keys(body).length) { toast("Nothing to save", "info"); return; }
    busy($("#keysBtn"), async () => {
      try {
        await api("/api/settings/keys", { method: "POST", json: body });
        ["shodan", "virustotal", "hibp"].forEach((k) => ($(`#key-${k}`).value = ""));
        toast("API keys saved", "ok"); loadSettings();
      } catch (err) { toast(err.message, "bad"); }
    });
  });
  $("#pwChangeForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const cur = $("#pwCurrent").value, nw = $("#pwNew").value;
    if (!cur || !nw) { toast("Fill in both password fields", "warn"); return; }
    busy($("#pwChangeBtn"), async () => {
      try {
        const r = await api("/api/auth/change-password", { method: "POST", json: { current_password: cur, new_password: nw } });
        $("#pwCurrent").value = ""; $("#pwNew").value = "";
        toast(r.message, "ok");
      } catch (err) { toast(err.message, "bad"); }
    });
  });
}

/** Confirm the session with the server and refresh the cached profile. */
async function syncMe() {
  const me = await api("/api/auth/me");
  auth.me = me;
  auth.user = { id: me.id, username: me.username, email: me.email, email_verified: me.email_verified };
  renderAuth();
  return me;
}

// ───────────────────────────────────────────────────────────── boot
function init() {
  renderNav(); renderThemes(); renderAuth();
  initOmnibox(); initOsint(); initUsername(); initImage(); initPhishing(); initPorts(); initGeo(); initCve(); initPassword(); initHash(); initQr(); initSettings(); initHistory();
  initStreamTool("#sslForm", "#sslDomain", "#sslBtn", "#sslResults", "websec", "ssl,headers", (c) => {
    const g = c.headers?.data?.grade; return [g ? `grade ${g}` : "audited", g && g.startsWith("A") ? "ok" : "warn"];
  });
  initStreamTool("#jsForm", "#jsDomain", "#jsBtn", "#jsResults", "js", "js", (c) => {
    const n = c.js?.data?.findings?.length || 0; return [`${n} secrets`, n ? "bad" : "ok"];
  });

  document.addEventListener("click", (e) => {
    const f = e.target.closest("[data-fill]");
    if (f) { const inp = $(`#${f.dataset.fill}`); inp.value = f.dataset.value; inp.dispatchEvent(new Event("input")); inp.focus(); }
    const r = e.target.closest("[data-reveal]");
    if (r) { const inp = $(`#${r.dataset.reveal}`); inp.type = inp.type === "password" ? "text" : "password"; }
  });
  $("#paletteBtn").addEventListener("click", openPalette);
  $("#logoutBtn").addEventListener("click", logout);
  $("#menuBtn").addEventListener("click", () => $("#sidebar").classList.toggle("open"));
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); }
    else if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { e.preventDefault(); location.hash = "#/"; setTimeout(() => $("#omniInput").focus(), 50); }
  });
  window.addEventListener("hashchange", route);
  window.addEventListener("storage", (e) => { if (e.key === "user") renderAuth(); });
  route(); countUp();
  if (auth.signedIn) syncMe().catch(() => { /* api() already cleared a dead session */ });
  // Browsers sometimes autofill these; they should start empty.
  setTimeout(() => { $("#usernameInp").value = ""; $("#pwdInp").value = ""; }, 120);
}
document.addEventListener("DOMContentLoaded", init);
})();
