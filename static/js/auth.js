/* Sign-in, sign-up, forgot-password and reset-password pages.
   Sessions are httpOnly cookies set by the server; only the public profile is kept in localStorage. */
(() => {
"use strict";
const $ = (s) => document.querySelector(s);
const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ESC[c]);
const form = $("form[data-mode]");
const mode = form.dataset.mode;
const alertEl = $("#formAlert");

const showAlert = (msg, kind = "bad") => {
  const ic = kind === "ok" ? "check" : "x-circle";
  alertEl.innerHTML = `<div class="alert ${kind}" style="margin-bottom:14px"><svg class="i i-sm"><use href="#i-${ic}"/></svg><div>${esc(msg)}</div></div>`;
};

// Old builds kept tokens in localStorage; remove them.
localStorage.removeItem("access_token"); localStorage.removeItem("refresh_token");
if ((mode === "login" || mode === "register") && localStorage.getItem("user")) {
  fetch("/api/auth/me", { credentials: "same-origin" }).then((r) => { if (r.ok) location.replace("/"); else localStorage.removeItem("user"); });
}

document.addEventListener("click", (e) => {
  const r = e.target.closest("[data-reveal]");
  if (r) { const i = document.getElementById(r.dataset.reveal); i.type = i.type === "password" ? "text" : "password"; }
});

const rules = { len: (p) => p.length >= 8, upper: (p) => /[A-Z]/.test(p), num: (p) => /\d/.test(p), sym: (p) => /[^A-Za-z0-9]/.test(p) };
const pw = $("#password");
if (pw && $("#pwdRules")) {
  pw.addEventListener("input", () => document.querySelectorAll("#pwdRules [data-rule]").forEach((el) => el.classList.toggle("met", rules[el.dataset.rule](pw.value))));
}

const val = (id) => ($(id) ? $(id).value.trim() : "");

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  alertEl.innerHTML = "";
  let url, body;
  if (mode === "login") {
    if (!val("#username") || !pw.value) return showAlert("Enter your username and password.");
    url = "/api/auth/login"; body = { username: val("#username"), password: pw.value };
  } else if (mode === "register") {
    if (!val("#username") || !val("#email") || !pw.value) return showAlert("All fields are required.");
    if (!/^[A-Za-z0-9_]{3,30}$/.test(val("#username"))) return showAlert("Username must be 3–30 letters, numbers or underscores.");
    if (pw.value !== $("#confirm").value) return showAlert("Passwords don't match.");
    url = "/api/auth/register"; body = { username: val("#username"), email: val("#email"), password: pw.value };
  } else if (mode === "forgot") {
    if (!val("#email")) return showAlert("Enter the email you signed up with.");
    url = "/api/auth/forgot"; body = { email: val("#email") };
  } else if (mode === "reset") {
    const token = new URLSearchParams(location.search).get("token") || "";
    if (!token) return showAlert("This reset link is incomplete. Request a new one.");
    if (pw.value !== $("#confirm").value) return showAlert("Passwords don't match.");
    url = "/api/auth/reset"; body = { token, password: pw.value };
  }
  const btn = $("#submitBtn"), html = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span>Please wait…`;
  try {
    const r = await fetch(url, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || (r.status === 429 ? "Too many attempts. Try again later." : "Request failed"));
    if (mode === "login" || mode === "register") {
      localStorage.setItem("user", JSON.stringify(data.user));
      showAlert(data.message || "Success. Redirecting…", "ok");
      setTimeout(() => location.replace("/"), mode === "register" ? 1200 : 400);
    } else if (mode === "forgot") {
      showAlert(data.message, "ok"); btn.disabled = false; btn.innerHTML = html;
    } else {
      localStorage.removeItem("user");
      showAlert(data.message, "ok");
      setTimeout(() => location.replace("/login"), 1500);
    }
  } catch (err) {
    showAlert(err.message === "Failed to fetch" ? "Network error: is the server reachable?" : err.message);
    btn.disabled = false; btn.innerHTML = html;
  }
});
})();
