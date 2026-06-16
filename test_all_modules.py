from modules import ssl_analyzer, headers_analyzer, password_checker, ip_geolocate, js_scanner, port_scanner, cve_lookup
from rich.console import Console
from rich.table import Table

console = Console()

console.rule("[bold cyan]SSL Analyzer[/bold cyan]")
ssl = ssl_analyzer.run("hiddenvault.in")
if ssl["status"] == "success":
    d = ssl["data"]
    console.print(f"Valid: [green]{d['valid']}[/green]  |  Version: [cyan]{d['version']}[/cyan]  |  Expires: {d['expires']}  |  Days left: [yellow]{d['days_left']}[/yellow]")
    console.print(f"Issuer: {d['issuer']}")
    for w in d["warnings"]: console.print(f"[yellow]! {w}[/yellow]")
else: console.print(f"[red]{ssl.get('error')}[/red]")

console.rule("[bold cyan]Security Headers[/bold cyan]")
hdr = headers_analyzer.run("hiddenvault.in")
if hdr["status"] == "success":
    d = hdr["data"]
    color = "green" if d["grade"] in ["A+","A"] else "yellow" if d["grade"] in ["B","C"] else "red"
    console.print(f"Grade: [{color}]{d['grade']}[/{color}]  |  Score: {d['score']}/{len(d['present'])+len(d['missing'])}")
    if d["missing"]:
        console.print("[red]Missing headers:[/red]")
        for m in d["missing"]: console.print(f"  [yellow]{m['header']}[/yellow] ({m['severity']}) -- {m['desc']}")
    for w in d["warnings"]: console.print(f"[yellow]! {w}[/yellow]")
else: console.print(f"[red]{hdr.get('error')}[/red]")

console.rule("[bold cyan]Password Checker[/bold cyan]")
for pwd in ["password123", "P@ssw0rd!", "correct-horse-battery-staple-42"]:
    p = password_checker.run(pwd)
    d = p["data"]
    s = d["strength"]
    color = s.get("color", "white")
    breach = d["breach"]
    breach_str = f"[red]BREACHED {breach['count']} times![/red]" if breach.get("breached") else "[green]Not breached[/green]"
    console.print(f"[cyan]{pwd[:30]}[/cyan] -> [{color}]{s['label']}[/{color}] | {breach_str}")

console.rule("[bold cyan]IP Geolocation[/bold cyan]")
geo = ip_geolocate.run("8.8.8.8")
if geo["status"] == "success":
    d = geo["data"]
    console.print(f"IP: {d['ip']} | {d['city']}, {d['country']} | ISP: {d['isp']}")
    console.print(f"Proxy: {d['is_proxy']} | Hosting: {d['is_hosting']}")
    for w in d["warnings"]: console.print(f"[yellow]! {w}[/yellow]")

console.rule("[bold cyan]Port Scanner[/bold cyan]")
ports = port_scanner.run("hiddenvault.in")
if ports["status"] == "success":
    console.print(f"Open ports: [green]{ports['data']['total_open']}[/green]")
    for p in ports["data"]["open_ports"]:
        risk = "[red] RISKY[/red]" if p["risky"] else ""
        console.print(f"  [cyan]{p['port']}[/cyan] ({p['service']}){risk}")
    for w in ports["data"]["warnings"]: console.print(f"[red]! {w}[/red]")
else: console.print(f"[red]{ports.get('error')}[/red]")

console.rule("[bold cyan]JS Secrets Scanner[/bold cyan]")
js = js_scanner.run("hiddenvault.in")
if js["status"] == "success":
    console.print(f"JS files found: {js['data']['js_files_found']} | Scanned: {js['data']['js_files_scanned']}")
    if js["data"]["findings"]:
        for f in js["data"]["findings"]:
            console.print(f"  [red]{f['type']}[/red]: {f['match'][:60]}")
    else:
        console.print("[green]No secrets found[/green]")
else: console.print(f"[red]{js.get('error')}[/red]")

console.rule("[bold cyan]CVE Lookup[/bold cyan]")
cve = cve_lookup.run("apache", limit=5)
if cve["status"] == "success":
    console.print(f"Total CVEs: {cve['data']['total_found']} | Critical: [red]{cve['data']['critical']}[/red] | High: [yellow]{cve['data']['high']}[/yellow]")
    t = Table("CVE ID", "Score", "Severity", "Published")
    for c in cve["data"]["cves"][:5]:
        color = "red" if c["severity"] == "CRITICAL" else "yellow" if c["severity"] == "HIGH" else "white"
        t.add_row(c["id"], str(c["score"]), f"[{color}]{c['severity']}[/{color}]", c["published"])
    console.print(t)
else: console.print(f"[red]{cve.get('error')}[/red]")
