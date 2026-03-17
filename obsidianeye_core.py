"""
nightwatch.py — ObsidianEye Main Entry Point
============================================
ObsidianEye is a real-time Linux log monitoring and threat detection tool
(mini-SIEM). It reads log files, detects threats via regex pattern matching,
queries AbuseIPDB for IP reputation, and outputs colored terminal alerts.

Usage:
    python obsidianeye.py --log /var/log/auth.log --watch    # live monitoring
    python obsidianeye.py --log /var/log/auth.log --report   # scan & generate report
"""

import argparse        # for parsing --log, --watch, --report CLI arguments
import json            # for reading config.json and writing report.json
import os              # for checking file/directory existence
import sys             # for clean exits on critical errors
import time            # for timestamps and brief pauses
from datetime import datetime  # for human-readable timestamps on alerts

from rich.console import Console   # colored terminal output
from rich.table import Table       # nice table for threat summaries
from rich.panel import Panel       # styled panels for banners
from rich import box               # box styles for rich tables

# --- Import our own modules ---
from parser.log_reader import LogReader          # reads & tails log files
from parser.threat_detector import ThreatDetector  # all regex detection logic
from api.abuseipdb import check_ip_reputation      # AbuseIPDB API calls
from report.generator import generate_report       # HTML report builder

# ─── Global rich console (used throughout for all terminal prints) ───────────
console = Console()


# ─────────────────────────────────────────────────────────────────────────────
def load_config(config_path: str = "config.json") -> dict:
    """
    Load configuration from config.json.

    Returns a dict with settings like the AbuseIPDB API key.
    If the file is missing or malformed, returns an empty dict so the
    tool continues gracefully without crashing.
    """
    if not os.path.exists(config_path):
        console.print("[yellow][!] config.json not found — AbuseIPDB checks will be skipped.[/yellow]")
        return {}

    try:
        with open(config_path, "r") as f:
            config = json.load(f)
        return config
    except json.JSONDecodeError as e:
        # Config file exists but has invalid JSON
        console.print(f"[yellow][!] config.json is malformed ({e}) — using defaults.[/yellow]")
        return {}


# ─────────────────────────────────────────────────────────────────────────────
def save_report(threats: list, output_path: str = "output/report.json") -> None:
    """
    Save detected threats list to a JSON file for persistence and later analysis.

    Args:
        threats     : list of threat dicts collected during this session
        output_path : where to write the JSON file (default: output/report.json)
    """
    try:
        # Make sure the output directory exists before writing
        os.makedirs(os.path.dirname(output_path), exist_ok=True)

        with open(output_path, "w") as f:
            json.dump(threats, f, indent=4)  # indent=4 makes it human-readable

        console.print(f"[green][✓] Threat report saved to {output_path}[/green]")
    except IOError as e:
        console.print(f"[red][✗] Failed to save report: {e}[/red]")


# ─────────────────────────────────────────────────────────────────────────────
def print_banner() -> None:
    """
    Print the ObsidianEye ASCII art banner when the tool starts.
    Uses rich Panel for a styled, colored display.
    """
    banner = (
        "[bold red]"
        "  ____  _         _     _ _             _____            \n"
        " / __ \\| |       (_)   | (_)           |  ___|           \n"
        "| |  | | |__  ___ _  __| |_  __ _ _ __ | |__ _   _  ___  \n"
        "| |  | | '_ \\/ __| |/ _` | |/ _` | '_ \\|  __| | | |/ _ \\ \n"
        "| |__| | |_) \\__ \\ | (_| | | (_| | | | | |__| |_| |  __/ \n"
        " \\____/|_.__/|___/_|\\__,_|_|\\__,_|_| |_|____/\\__, |\\___| \n"
        "[/bold red][cyan]ObsidianEye v1.0 - Real-Time Log Threat Detector[/cyan]"
    )
    console.print(Panel(banner, border_style="red", expand=False))
    console.print("[dim]  Developed for cybersecurity monitoring on Linux systems.[/dim]\n")


# ─────────────────────────────────────────────────────────────────────────────
def print_threat_alert(threat: dict) -> None:
    """
    Print a single threat alert to the terminal in a colored, formatted way.

    Args:
        threat : dict containing threat type, IP, log line, timestamp, abuse score
    """
    # Choose alert color based on severity / abuse score
    score = threat.get("abuse_score", 0)
    if score is None:
        score = 0

    if score >= 75:
        color = "bold red"       # high risk
    elif score >= 40:
        color = "bold yellow"    # medium risk
    else:
        color = "bold cyan"      # low / unknown risk

    # Build a rich table row for this threat
    timestamp = threat.get("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    threat_type = threat.get("threat_type", "Unknown")
    ip_address = threat.get("ip", "N/A")
    log_line = threat.get("log_line", "")[:80]  # truncate long lines

    console.print(
        f"[{color}]"
        f"[ALERT] {timestamp}  |  {threat_type}  |  IP: {ip_address}  |  "
        f"AbuseScore: {score}%"
        f"[/{color}]"
    )
    # Print the raw log line in dim style for context
    console.print(f"  [dim]↳ {log_line}[/dim]")


# ─────────────────────────────────────────────────────────────────────────────
def print_summary_table(threats: list) -> None:
    """
    Print a final summary table of all detected threats at the end of a scan session.

    Args:
        threats : list of all threat dicts collected in this session
    """
    if not threats:
        console.print("\n[green][✓] No threats detected in this session.[/green]")
        return

    # Count how many times each threat type appeared
    type_counts: dict = {}
    ip_counts: dict = {}
    for t in threats:
        threat_type = t.get("threat_type", "Unknown")
        ip = t.get("ip", "N/A")
        type_counts[threat_type] = type_counts.get(threat_type, 0) + 1
        ip_counts[ip] = ip_counts.get(ip, 0) + 1

    # Build a rich summary table
    table = Table(
        title=f"\n[bold red]ObsidianEye — Threat Summary ({len(threats)} total)[/bold red]",
        box=box.ROUNDED,
        border_style="red",
        header_style="bold white on red",
    )
    table.add_column("Threat Type", style="cyan", no_wrap=True)
    table.add_column("Count", style="bold yellow", justify="center")

    for threat_type, count in sorted(type_counts.items(), key=lambda x: -x[1]):
        table.add_row(threat_type, str(count))

    console.print(table)

    # Print top attacking IPs
    if ip_counts:
        ip_table = Table(
            title="[bold red]Top Attacking IPs[/bold red]",
            box=box.SIMPLE_HEAVY,
            border_style="yellow",
            header_style="bold white on dark_orange",
        )
        ip_table.add_column("IP Address", style="bold magenta")
        ip_table.add_column("Hit Count", style="bold yellow", justify="center")

        # Sort by count descending, show top 10
        for ip, count in sorted(ip_counts.items(), key=lambda x: -x[1])[:10]:
            ip_table.add_row(ip, str(count))

        console.print(ip_table)


# ─────────────────────────────────────────────────────────────────────────────
def run_watch_mode(log_path: str, config: dict) -> None:
    """
    Live monitoring mode: tail the log file continuously and print alerts
    in real time as new lines appear.

    Args:
        log_path : absolute path to the log file to monitor
        config   : loaded config dict (may contain AbuseIPDB API key)
    """
    console.print(f"[bold green][*] Starting live watch on:[/bold green] [white]{log_path}[/white]")
    console.print("[dim]    Press Ctrl+C to stop monitoring.[/dim]\n")

    # Instantiate our log reader and threat detector
    reader = LogReader(log_path)
    detector = ThreatDetector()

    # all_threats keeps a running list of everything found this session
    all_threats: list = []

    api_key = config.get("abuseipdb_api_key", "")  # empty string = skip API

    try:
        # reader.tail() is a generator that yields new lines as they appear
        for line in reader.tail():
            # Run all detection rules against this log line
            threats_found = detector.analyze_line(line)

            for threat in threats_found:
                # Enrich with current timestamp
                threat["timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                # Query AbuseIPDB only if we have an IP and an API key
                ip = threat.get("ip")
                if ip and api_key:
                    threat["abuse_score"] = check_ip_reputation(ip, api_key)
                else:
                    threat["abuse_score"] = None  # gracefully skip

                # Display colored terminal alert
                print_threat_alert(threat)

                # Accumulate for final report
                all_threats.append(threat)

    except KeyboardInterrupt:
        # User pressed Ctrl+C — clean shutdown
        console.print("\n[yellow][!] Monitoring stopped by user.[/yellow]")
    except Exception as e:
        console.print(f"[red][✗] Unexpected error during watch: {e}[/red]")
    finally:
        # Always save report and print summary before exiting
        save_report(all_threats)
        print_summary_table(all_threats)


# ─────────────────────────────────────────────────────────────────────────────
def run_report_mode(log_path: str, config: dict) -> None:
    """
    Report mode: read the entire log file once, detect all threats,
    query AbuseIPDB, save JSON results, and generate an HTML dashboard.

    Args:
        log_path : absolute path to the log file to scan
        config   : loaded config dict (may contain AbuseIPDB API key)
    """
    console.print(f"[bold green][*] Scanning log file:[/bold green] [white]{log_path}[/white]\n")

    reader = LogReader(log_path)
    detector = ThreatDetector()
    all_threats: list = []
    api_key = config.get("abuseipdb_api_key", "")

    # Track which IPs we've already queried to avoid duplicate API calls
    queried_ips: dict = {}

    try:
        # reader.read_all() returns a list of all lines in the file
        lines = reader.read_all()
        console.print(f"[dim]    Read {len(lines)} log lines — analyzing...[/dim]\n")

        for line in lines:
            threats_found = detector.analyze_line(line)

            for threat in threats_found:
                threat["timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                ip = threat.get("ip")
                if ip and api_key:
                    # Use cached score if we already checked this IP
                    if ip not in queried_ips:
                        queried_ips[ip] = check_ip_reputation(ip, api_key)
                    threat["abuse_score"] = queried_ips[ip]
                else:
                    threat["abuse_score"] = None

                print_threat_alert(threat)
                all_threats.append(threat)

    except Exception as e:
        console.print(f"[red][✗] Error while scanning log: {e}[/red]")

    # Save JSON report
    save_report(all_threats)

    # Ask whether user wants an HTML dashboard after the scan/test is complete.
    # Default is yes so existing report workflow stays convenient.
    wants_html_report = True
    try:
        user_choice = input("\nGenerate HTML report file now? [Y/n]: ").strip().lower()
        wants_html_report = user_choice in ("", "y", "yes")
    except EOFError:
        # Non-interactive shell: skip prompt and keep default yes.
        wants_html_report = True

    if wants_html_report:
        if all_threats:
            html_output = "output/report.html"
            generate_report(all_threats, html_output)
            console.print(f"[bold green][✓] HTML dashboard generated:[/bold green] [white]{html_output}[/white]")
        else:
            console.print("[green][✓] No threats found — no HTML report generated.[/green]")
    else:
        console.print("[yellow][!] Skipped HTML report generation by user choice.[/yellow]")

    print_summary_table(all_threats)


# ─────────────────────────────────────────────────────────────────────────────
def main() -> None:
    """
    Main function — parses CLI arguments and routes to watch or report mode.
    This is the first function called when ObsidianEye starts.
    """
    print_banner()

    # Set up argument parser for CLI usage
    parser = argparse.ArgumentParser(
        prog="obsidianeye",
        description="ObsidianEye — Real-Time Linux Log Threat Detection Tool",
        epilog="Examples:\n"
               "  python obsidianeye.py --log /var/log/auth.log --watch\n"
               "  python obsidianeye.py --log /var/log/auth.log --report",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # --log is required: path to the log file to monitor / scan
    parser.add_argument(
        "--log",
        required=True,
        metavar="LOG_FILE",
        help="Path to the Linux log file (e.g. /var/log/auth.log)",
    )

    # Mutually exclusive: either --watch (live tail) or --report (full scan)
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--watch",
        action="store_true",
        help="Live monitoring mode — tail the log file in real time",
    )
    mode_group.add_argument(
        "--report",
        action="store_true",
        help="Scan mode — read entire log, then generate HTML report",
    )

    args = parser.parse_args()

    # Verify the log file actually exists before proceeding
    if not os.path.isfile(args.log):
        console.print(f"[bold red][✗] Log file not found:[/bold red] {args.log}")
        sys.exit(1)  # exit with error code

    # Load config (API key, etc.)
    config = load_config("config.json")

    # Route to the appropriate mode
    if args.watch:
        run_watch_mode(args.log, config)
    elif args.report:
        run_report_mode(args.log, config)


# ─────────────────────────────────────────────────────────────────────────────
# Standard Python entry-point guard: only run main() when script is executed
# directly (not when imported as a module by tests etc.)
if __name__ == "__main__":
    main()
