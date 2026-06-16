from modules import whois_lookup, dns_enum
from rich.console import Console
from rich.table import Table
import json

console = Console()
TARGET = "google.com"

console.rule("[bold]WHOIS Lookup[/bold]")
whois_result = whois_lookup.run(TARGET)
if whois_result["status"] == "success":
    table = Table(show_header=False, box=None, padding=(0,2))
    for k, v in whois_result["data"].items():
        table.add_row(f"[cyan]{k}[/cyan]", str(v))
    console.print(table)
else:
    console.print(f"[red]Error:[/red] {whois_result.get('error')}")

console.rule("[bold]DNS Enumeration[/bold]")
dns_result = dns_enum.run(TARGET)
if dns_result["data"]:
    table = Table("Record Type", "Values", show_header=True)
    for rtype, records in dns_result["data"].items():
        table.add_row(f"[cyan]{rtype}[/cyan]", "\n".join(records))
    console.print(table)
else:
    console.print("[yellow]No DNS records found[/yellow]")
