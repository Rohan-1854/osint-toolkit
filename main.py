import argparse
import sys
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.panel import Panel
from rich.table import Table
from modules import whois_lookup, dns_enum, subdomain_enum, email_harvest, shodan_scan, report_gen

console = Console()

BANNER = """
+--------------------------------------------------+
|        OSINT Footprinting Toolkit                |
|        For authorized use only                   |
+--------------------------------------------------+
"""

ALL_MODULES = ["whois", "dns", "subdomains", "emails", "shodan"]

def parse_args():
    parser = argparse.ArgumentParser(
        description="OSINT Footprinting Toolkit",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--domain",  "-d", required=True, help="Target domain (e.g. example.com)")
    parser.add_argument("--modules", "-m", default="all",
        help="Comma-separated modules to run:\n  whois, dns, subdomains, emails, shodan, all")
    parser.add_argument("--passive", "-p", action="store_true",
        help="Passive mode: skip brute-force subdomain enumeration")
    parser.add_argument("--output",  "-o", default="reports",
        help="Output directory for reports (default: reports)")
    return parser.parse_args()

def resolve_modules(module_arg: str) -> list:
    if module_arg.strip().lower() == "all":
        return ALL_MODULES
    selected = [m.strip().lower() for m in module_arg.split(",")]
    invalid = [m for m in selected if m not in ALL_MODULES]
    if invalid:
        console.print(f"[red]Unknown modules: {invalid}. Choose from: {ALL_MODULES}[/red]")
        sys.exit(1)
    return selected

def print_summary(domain: str, results: dict, output: dict):
    table = Table(title="Scan Summary", show_header=True)
    table.add_column("Module",   style="cyan",  width=14)
    table.add_column("Status",   style="green", width=10)
    table.add_column("Findings", style="white")

    for module, data in results.items():
        status = data.get("status", "unknown")
        color  = "green" if status == "success" else "yellow" if status == "skipped" else "red"
        findings = ""
        if module == "whois" and status == "success":
            findings = data["data"].get("registrar", "")
        elif module == "dns" and status == "success":
            findings = f"{len(data['data'])} record types"
        elif module == "subdomains" and status == "success":
            findings = f"{data['data']['total_unique']} subdomains"
        elif module == "emails" and status == "success":
            findings = f"{data['data']['total']} emails found"
        elif module == "shodan":
            findings = f"{len(data.get('data', {}))} IPs scanned" if status == "success" else data.get("reason", "")
        table.add_row(module, f"[{color}]{status}[/{color}]", findings)

    console.print(table)
    console.print(f"\n[green]HTML report:[/green] {output['html']}")
    console.print(f"[green]JSON report:[/green] {output['json']}")

def main():
    console.print(f"[cyan]{BANNER}[/cyan]")
    args    = parse_args()
    modules = resolve_modules(args.modules)
    domain  = args.domain.strip().lower()

    console.print(Panel(
        f"[bold]Target:[/bold] {domain}\n"
        f"[bold]Modules:[/bold] {', '.join(modules)}\n"
        f"[bold]Mode:[/bold] {'Passive (no brute-force)' if args.passive else 'Active'}",
        title="Scan Configuration", border_style="cyan"
    ))

    results = {}

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
        transient=True
    ) as progress:

        if "whois" in modules:
            task = progress.add_task("[cyan]Running WHOIS lookup...", total=None)
            results["whois"] = whois_lookup.run(domain)
            progress.remove_task(task)
            console.print(f"[green]done[/green] WHOIS complete")

        if "dns" in modules:
            task = progress.add_task("[cyan]Enumerating DNS records...", total=None)
            results["dns"] = dns_enum.run(domain)
            progress.remove_task(task)
            console.print(f"[green]done[/green] DNS complete -- {len(results['dns']['data'])} record types")

        if "subdomains" in modules:
            task = progress.add_task("[cyan]Enumerating subdomains...", total=None)
            results["subdomains"] = subdomain_enum.run(domain)
            progress.remove_task(task)
            console.print(f"[green]done[/green] Subdomains complete -- {results['subdomains']['data']['total_unique']} found")

        if "emails" in modules:
            task = progress.add_task("[cyan]Harvesting emails...", total=None)
            results["emails"] = email_harvest.run(domain)
            progress.remove_task(task)
            console.print(f"[green]done[/green] Emails complete -- {results['emails']['data']['total']} found")

        if "shodan" in modules and "subdomains" in results:
            ips = [r["ip"] for r in results["subdomains"]["data"]["brute_force"][:5]]
            if ips:
                task = progress.add_task("[cyan]Running Shodan scan...", total=None)
                results["shodan"] = shodan_scan.run(ips)
                progress.remove_task(task)
                console.print(f"[green]done[/green] Shodan complete")
            else:
                results["shodan"] = {"module": "shodan", "status": "skipped", "reason": "No IPs from subdomain scan", "data": {}}

    console.print()
    output = report_gen.run(domain, results)
    print_summary(domain, results, output)

if __name__ == "__main__":
    main()
