import json
import os
from datetime import datetime
from jinja2 import Template

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>OSINT Report - {{ domain }}</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', sans-serif; background: #0f1117; color: #e2e8f0; padding: 2rem; }
  h1 { color: #63b3ed; font-size: 1.8rem; margin-bottom: 0.25rem; }
  .meta { color: #718096; font-size: 0.9rem; margin-bottom: 2rem; }
  .section { background: #1a1f2e; border: 1px solid #2d3748; border-radius: 8px; padding: 1.5rem; margin-bottom: 1.5rem; }
  .section h2 { color: #90cdf4; font-size: 1.1rem; margin-bottom: 1rem; border-bottom: 1px solid #2d3748; padding-bottom: 0.5rem; }
  table { width: 100%; border-collapse: collapse; font-size: 0.875rem; }
  td, th { padding: 0.5rem 0.75rem; text-align: left; border-bottom: 1px solid #2d3748; }
  th { color: #90cdf4; font-weight: 600; }
  td:first-child { color: #718096; width: 200px; }
  .tag { display: inline-block; background: #2b4c7e; color: #90cdf4; border-radius: 4px; padding: 2px 8px; font-size: 0.75rem; margin: 2px; }
  .tag.green { background: #1c4532; color: #68d391; }
  .tag.red { background: #4a1c1c; color: #fc8181; }
  .badge { display: inline-block; background: #2d3748; color: #a0aec0; border-radius: 12px; padding: 3px 10px; font-size: 0.8rem; margin-left: 0.5rem; }
</style>
</head>
<body>
<h1>OSINT Footprint Report</h1>
<p class="meta">Target: <strong>{{ domain }}</strong> &nbsp;|&nbsp; Generated: {{ timestamp }}</p>

{% if whois %}
<div class="section">
  <h2>WHOIS <span class="badge">{{ whois.status }}</span></h2>
  {% if whois.status == "success" %}
  <table>
    {% for k, v in whois.data.items() %}
    <tr><td>{{ k }}</td><td>{{ v }}</td></tr>
    {% endfor %}
  </table>
  {% else %}
  <p style="color:#718096">{{ whois.get('error', 'No data') }}</p>
  {% endif %}
</div>
{% endif %}

{% if dns %}
<div class="section">
  <h2>DNS Records <span class="badge">{{ dns.data | length }} types</span></h2>
  <table>
    <tr><th>Type</th><th>Records</th></tr>
    {% for rtype, records in dns.data.items() %}
    <tr><td>{{ rtype }}</td><td>{% for r in records %}<span class="tag">{{ r }}</span>{% endfor %}</td></tr>
    {% endfor %}
  </table>
</div>
{% endif %}

{% if subdomains %}
<div class="section">
  <h2>Subdomains <span class="badge">{{ subdomains.data.total_unique }} found</span></h2>
  {% if subdomains.data.brute_force %}
  <table>
    <tr><th>Subdomain</th><th>IP Address</th><th>Source</th></tr>
    {% for r in subdomains.data.brute_force %}
    <tr><td>{{ r.subdomain }}</td><td><span class="tag green">{{ r.ip }}</span></td><td>brute-force</td></tr>
    {% endfor %}
    {% for s in subdomains.data.crtsh %}
    <tr><td>{{ s }}</td><td></td><td>crt.sh</td></tr>
    {% endfor %}
  </table>
  {% endif %}
</div>
{% endif %}

{% if emails %}
<div class="section">
  <h2>Emails <span class="badge">{{ emails.data.total }} found</span></h2>
  {% if emails.data.on_domain %}
  <p style="margin-bottom:0.5rem;color:#718096;font-size:0.85rem">On-domain</p>
  {% for e in emails.data.on_domain %}<span class="tag green">{{ e }}</span>{% endfor %}
  {% endif %}
  {% if emails.data.off_domain %}
  <p style="margin:0.75rem 0 0.5rem;color:#718096;font-size:0.85rem">Off-domain</p>
  {% for e in emails.data.off_domain %}<span class="tag">{{ e }}</span>{% endfor %}
  {% endif %}
</div>
{% endif %}

{% if shodan and shodan.status == "success" %}
<div class="section">
  <h2>Shodan</h2>
  {% for ip, data in shodan.data.items() %}
  <p style="color:#90cdf4;margin-bottom:0.5rem">{{ ip }}</p>
  {% if data.error is defined %}
  <p style="color:#718096">{{ data.error }}</p>
  {% else %}
  <table>
    <tr><td>Org</td><td>{{ data.org }}</td></tr>
    <tr><td>Location</td><td>{{ data.city }}, {{ data.country }}</td></tr>
    <tr><td>Open ports</td><td>{% for p in data.open_ports %}<span class="tag">{{ p }}</span>{% endfor %}</td></tr>
    {% if data.vulns %}<tr><td>CVEs</td><td>{% for v in data.vulns %}<span class="tag red">{{ v }}</span>{% endfor %}</td></tr>{% endif %}
  </table>
  {% endif %}
  {% endfor %}
</div>
{% endif %}

</body>
</html>
"""

def run(domain: str, results: dict) -> dict:
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    template  = Template(HTML_TEMPLATE)
    html = template.render(
        domain     = domain,
        timestamp  = timestamp,
        whois      = results.get("whois"),
        dns        = results.get("dns"),
        subdomains = results.get("subdomains"),
        emails     = results.get("emails"),
        shodan     = results.get("shodan"),
    )
    filename = f"reports/{domain}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    os.makedirs("reports", exist_ok=True)
    with open(filename, "w", encoding="utf-8") as f:
        f.write(html)

    json_file = filename.replace(".html", ".json")
    with open(json_file, "w", encoding="utf-8") as f:
        json.dump({"domain": domain, "timestamp": timestamp, "results": results}, f, indent=2, default=str)

    return {"html": filename, "json": json_file}
