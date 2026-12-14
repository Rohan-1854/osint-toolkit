"""PDF report for a completed domain scan (fpdf2, no system dependencies)."""
from datetime import datetime

from fpdf import FPDF
from fpdf.enums import XPos, YPos

ACCENT = (79, 70, 229)
MUTED = (110, 116, 140)
OK, WARN, BAD = (5, 150, 105), (180, 83, 9), (220, 38, 38)

_REPL = {"—": "-", "–": "-", "‘": "'", "’": "'", "“": '"', "”": '"', "•": "*", "…": "..."}


def _t(value, limit=400) -> str:
    """Make arbitrary target-controlled text safe for core PDF fonts (latin-1)."""
    s = str(value if value is not None else "-")
    for a, b in _REPL.items():
        s = s.replace(a, b)
    s = s.encode("latin-1", "replace").decode("latin-1")
    s = "".join(ch if ch.isprintable() else " " for ch in s)
    return s[:limit] + ("..." if len(s) > limit else "")


class Report(FPDF):
    def __init__(self, target):
        super().__init__(format="A4")
        self.target = target
        self.set_auto_page_break(True, margin=16)
        self.set_margins(16, 16, 16)

    def header(self):
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(*ACCENT)
        self.cell(0, 6, "OSINT TOOLKIT", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_draw_color(225, 228, 238)
        self.line(16, self.get_y(), 194, self.get_y())
        self.ln(4)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*MUTED)
        self.cell(0, 6, f"{_t(self.target)} - page {self.page_no()} - authorized use only", align="C")

    def h1(self, text):
        self.set_font("Helvetica", "B", 20)
        self.set_text_color(15, 20, 36)
        self.multi_cell(0, 9, _t(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def section(self, title, badge=None, color=ACCENT):
        if self.get_y() > 250:
            self.add_page()
        self.ln(4)
        self.set_font("Helvetica", "B", 12)
        self.set_text_color(15, 20, 36)
        self.cell(120, 8, _t(title))
        if badge:
            self.set_font("Helvetica", "B", 9)
            self.set_text_color(*color)
            self.cell(0, 8, _t(badge), align="R")
        self.ln(9)
        self.set_draw_color(*color)
        self.set_line_width(0.6)
        self.line(16, self.get_y() - 1, 40, self.get_y() - 1)
        self.set_line_width(0.2)

    def kv(self, key, value, color=None):
        self.set_font("Helvetica", "", 9)
        self.set_text_color(*MUTED)
        y = self.get_y()
        self.multi_cell(48, 5.5, _t(key, 60), new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.set_xy(64, y)
        self.set_text_color(*(color or (30, 35, 50)))
        self.multi_cell(0, 5.5, _t(value), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def para(self, text, color=(30, 35, 50), size=9):
        self.set_font("Helvetica", "", size)
        self.set_text_color(*color)
        self.multi_cell(0, 5.5, _t(text, 1000), new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def build_pdf(scan) -> bytes:
    results = scan.results
    pdf = Report(scan.target)
    pdf.add_page()
    pdf.h1(f"Domain footprint: {scan.target}")
    pdf.para(f"Scan #{scan.id} - {scan.created_at:%Y-%m-%d %H:%M} UTC - generated {datetime.utcnow():%Y-%m-%d %H:%M} UTC", MUTED)
    pdf.para(f"Modules: {scan.modules} - status: {scan.status} - findings: {scan.findings}", MUTED)

    def ok(name):
        r = results.get(name) or {}
        return r.get("data") if r.get("status") == "success" else None

    for name, r in results.items():
        if r.get("status") not in ("success", "skipped"):
            pdf.section(name.upper(), "error", BAD)
            pdf.para(r.get("error", "Module failed"), BAD)

    if (d := ok("whois")) is not None:
        pdf.section("WHOIS")
        for k in ("registrar", "org", "country", "creation_date", "expiration_date"):
            pdf.kv(k.replace("_", " ").title(), d.get(k) or "-")
        if d.get("name_servers"):
            pdf.kv("Name servers", ", ".join(map(str, d["name_servers"])))

    if (d := ok("dns")) is not None:
        pdf.section("DNS records", f"{len(d)} types")
        for k, v in d.items():
            pdf.kv(k, ", ".join(map(str, v)))

    if (d := ok("subdomains")) is not None:
        pdf.section("Subdomains", f"{d.get('total_unique', 0)} found")
        for s in d.get("brute_force", []):
            pdf.kv(s.get("subdomain"), s.get("ip"))
        extra = [s for s in d.get("crtsh", []) if s not in {b.get("subdomain") for b in d.get("brute_force", [])}]
        if extra:
            pdf.kv("Certificate logs", ", ".join(extra[:60]))

    if (d := ok("emails")) is not None:
        pdf.section("Email addresses", f"{d.get('total', 0)} found")
        pdf.para(", ".join(d.get("on_domain", []) + d.get("off_domain", [])) or "None found")

    if (d := ok("ssl")) is not None:
        days = d.get("days_left")
        color = OK if (days or 0) > 60 else WARN if (days or 0) > 30 else BAD
        pdf.section("TLS certificate", "valid" if d.get("valid") else "INVALID", OK if d.get("valid") else BAD)
        pdf.kv("Protocol", d.get("version"))
        pdf.kv("Issuer", (d.get("issuer") or {}).get("organizationName"))
        pdf.kv("Expires", f"{d.get('expires')} ({days} days)", color)
        for w in d.get("warnings", []):
            pdf.para(f"! {w}", WARN)

    if (d := ok("headers")) is not None:
        g = str(d.get("grade", "F"))
        pdf.section("Security headers", f"Grade {g}", OK if g.startswith("A") else WARN if g in "BC" else BAD)
        for m in d.get("missing", []):
            pdf.kv(m.get("header"), f"[{m.get('severity')}] {m.get('desc')}", BAD if m.get("severity") == "high" else WARN)
        for h in (d.get("present") or {}):
            pdf.kv(h, "present", OK)

    if (d := ok("js")) is not None:
        f = d.get("findings", [])
        pdf.section("JavaScript secrets", f"{len(f)} findings", BAD if f else OK)
        if not f:
            pdf.para(f"No secrets found in {d.get('js_files_scanned', 0)} files.", OK)
        for x in f:
            pdf.kv(x.get("type"), f"{x.get('match')}  ({x.get('source')})", BAD)

    if (d := ok("ports")) is not None:
        pdf.section("Open ports", f"{d.get('total_open', 0)} open", WARN if d.get("total_open") else OK)
        for p in d.get("open_ports", []):
            pdf.kv(str(p.get("port")), f"{p.get('service')}{'  - RISKY' if p.get('risky') else ''}", BAD if p.get("risky") else None)

    sh = results.get("shodan") or {}
    if sh.get("status") == "skipped":
        pdf.section("Shodan", "skipped", MUTED)
        pdf.para(sh.get("reason", ""), MUTED)
    elif (d := ok("shodan")) is not None:
        pdf.section("Shodan", f"{len(d)} hosts")
        for ip, h in d.items():
            if "error" in h:
                pdf.kv(ip, h["error"], WARN)
                continue
            pdf.kv(ip, f"{h.get('org')} - {h.get('city')}, {h.get('country')} - ports {', '.join(map(str, h.get('open_ports', [])))}")
            if h.get("vulns"):
                pdf.kv("  vulns", ", ".join(h["vulns"][:30]), BAD)

    return bytes(pdf.output())
