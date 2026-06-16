from modules import subdomain_enum, shodan_scan
from rich.console import Console
from rich.table import Table

console = Console()
TARGET = "google.com"

console.rule("[bold]Subdomain Enumeration[/bold]")
sub_result = subdomain_enum.run(TARGET)

console.print(f"\n[green]crt.sh found {len(sub_result['data']['crtsh'])} subdomains[/green]")
if sub_result["data"]["crtsh"]:
    for s in sub_result["data"]["crtsh"][:10]:
        console.print(f"  [cyan]{s}[/cyan]")
    if len(sub_result["data"]["crtsh"]) > 10:
        console.print(f"  [dim]... and {len(sub_result['data']['crtsh']) - 10} more[/dim]")

console.print(f"\n[green]Brute-force resolved {len(sub_result['data']['brute_force'])} subdomains[/green]")
if sub_result["data"]["brute_force"]:
    table = Table("Subdomain", "IP Address")
    for r in sub_result["data"]["brute_force"]:
        table.add_row(r["subdomain"], r["ip"])
    console.print(table)

console.print(f"\n[bold]Total unique subdomains: {sub_result['data']['total_unique']}[/bold]")

console.rule("[bold]Shodan Scan[/bold]")
ips = [r["ip"] for r in sub_result["data"]["brute_force"][:3]]
if ips:
    shodan_result = shodan_scan.run(ips)
    if shodan_result["status"] == "skipped":
        console.print(f"[yellow]Shodan skipped: {shodan_result['reason']}[/yellow]")
    else:
        for ip, data in shodan_result["data"].items():
            console.print(f"\n[cyan]{ip}[/cyan]")
            if "error" in data:
                console.print(f"  [red]{data['error']}[/red]")
            else:
                console.print(f"  Org: {data['org']} | Country: {data['country']}")
                console.print(f"  Open ports: {data['open_ports']}")
                if data['vulns']:
                    console.print(f"  [red]CVEs: {', '.join(data['vulns'])}[/red]")
else:
    console.print("[yellow]No IPs to scan[/yellow]")
