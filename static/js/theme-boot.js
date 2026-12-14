// Loaded synchronously in <head> so the saved theme applies before first paint (no flash).
// Kept as a file rather than inline so the Content-Security-Policy can forbid inline scripts.
try {
  var q = new URLSearchParams(location.search).get("theme");
  if (/^(midnight|terminal|daylight|aurora)$/.test(q || "")) localStorage.setItem("theme", q);
  document.documentElement.dataset.theme = localStorage.getItem("theme") || "midnight";
} catch (e) { /* storage disabled */ }
