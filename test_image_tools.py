from modules import exif_extractor, stego_detector, reverse_image
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
import sys
import os

console = Console()

if len(sys.argv) < 2:
    console.print("[yellow]Usage: python test_image_tools.py <image_path>[/yellow]")
    console.print("[dim]Example: python test_image_tools.py C:\\Users\\rohan\\Pictures\\photo.jpg[/dim]")
    sys.exit(0)

image_path = sys.argv[1]

if not os.path.exists(image_path):
    console.print(f"[red]File not found: {image_path}[/red]")
    sys.exit(1)

console.rule("[bold]EXIF Metadata Extractor[/bold]")
exif = exif_extractor.run(image_path)
if exif["status"] == "success":
    t = Table(show_header=False, box=None, padding=(0,2))
    for k, v in exif["data"]["basic"].items():
        t.add_row(f"[cyan]{k}[/cyan]", str(v))
    console.print(t)
    if exif["data"]["gps"]:
        console.print(f"\n[red]GPS FOUND:[/red] {exif['data']['gps']['maps_url']}")
    if exif["data"]["software"]:
        console.print(f"[yellow]Software:[/yellow] {exif['data']['software']}")
    if exif["data"]["manipulated"]:
        console.print(f"[red]WARNING: Image appears to have been edited![/red]")
    for w in exif["data"]["warnings"]:
        console.print(f"[yellow]! {w}[/yellow]")
    if exif["data"]["exif"]:
        console.print(f"\n[dim]Total EXIF tags found: {len(exif['data']['exif'])}[/dim]")
else:
    console.print(f"[red]Error: {exif.get('error')}[/red]")

console.rule("[bold]Steganography Detector[/bold]")
stego = stego_detector.run(image_path)
if stego["status"] == "success":
    score = stego["data"]["risk_score"]
    verdict = stego["data"]["verdict"]
    color = "red" if verdict == "suspicious" else "yellow" if verdict == "possibly_hidden" else "green"
    console.print(f"Verdict: [{color}]{verdict.upper()}[/{color}]  |  Risk score: [{color}]{score}/10[/{color}]")
    entropy = stego["data"]["entropy"]
    console.print(f"Entropy — R:{entropy['red']} G:{entropy['green']} B:{entropy['blue']} Overall:{entropy['overall']}")
    lsb = stego["data"]["lsb"]
    console.print(f"LSB ratio: {lsb['ones_ratio']} — {lsb['note']}")
    for f in stego["data"]["findings"]:
        console.print(f"[yellow]! {f}[/yellow]")
    if stego["data"]["hidden_text"]:
        console.print(Panel(stego["data"]["hidden_text"], title="Hidden text found", border_style="red"))
else:
    console.print(f"[red]Error: {stego.get('error')}[/red]")

console.rule("[bold]Reverse Image / Hash Analysis[/bold]")
rev = reverse_image.run(image_path)
if rev["status"] == "success":
    t = Table(show_header=False, box=None, padding=(0,2))
    t.add_row("[cyan]MD5[/cyan]",    rev["data"]["hashes"]["md5"])
    t.add_row("[cyan]SHA256[/cyan]", rev["data"]["hashes"]["sha256"][:32] + "...")
    t.add_row("[cyan]pHash[/cyan]",  rev["data"]["perceptual_hashes"]["phash"])
    t.add_row("[cyan]dHash[/cyan]",  rev["data"]["perceptual_hashes"]["dhash"])
    console.print(t)
    vt = rev["data"]["virustotal"]
    if vt.get("status") == "skipped":
        console.print(f"[dim]VirusTotal: {vt['reason']}[/dim]")
    elif vt.get("malicious", 0) > 0:
        console.print(f"[red]VirusTotal: {vt['malicious']}/{vt['total']} engines flagged as malicious![/red]")
    console.print("\n[dim]Reverse search links (open in browser):[/dim]")
    for name, url in rev["data"]["search_links"].items():
        if name != "note":
            console.print(f"  [blue]{name}:[/blue] {url}")
    for w in rev["data"]["warnings"]:
        console.print(f"[red]! {w}[/red]")
else:
    console.print(f"[red]Error: {rev.get('error')}[/red]")
