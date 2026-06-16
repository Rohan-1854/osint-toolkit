from modules import whois_lookup, dns_enum, subdomain_enum, email_harvest, report_gen
from rich.console import Console

console = Console()
TARGET = "google.com"
results = {}

console.rule("[bold]Running all modules[/bold]")

console.print("[cyan]1/4[/cyan] WHOIS...")
results["whois"] = whois_lookup.run(TARGET)
console.print(f"    Registrar: {results['whois']['data'].get('registrar')}")

console.print("[cyan]2/4[/cyan] DNS...")
results["dns"] = dns_enum.run(TARGET)
console.print(f"    Record types found: {list(results['dns']['data'].keys())}")

console.print("[cyan]3/4[/cyan] Subdomains...")
results["subdomains"] = subdomain_enum.run(TARGET)
console.print(f"    Found: {results['subdomains']['data']['total_unique']} subdomains")

console.print("[cyan]4/4[/cyan] Emails...")
results["emails"] = email_harvest.run(TARGET)
console.print(f"    Found: {results['emails']['data']['total']} emails")

console.rule("[bold]Generating Report[/bold]")
output = report_gen.run(TARGET, results)
console.print(f"\n[green]HTML report:[/green] {output['html']}")
console.print(f"[green]JSON report:[/green] {output['json']}")
console.print("\n[bold yellow]Open the HTML file in your browser to see the full report![/bold yellow]")
