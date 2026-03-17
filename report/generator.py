"""
report/generator.py — HTML Report Generator
=============================================
Takes the list of detected threats and renders a clean HTML dashboard
using the Jinja2 templating engine and the template.html file.

The generated report includes:
    - Total threat count
    - Threat type breakdown (bar/pie chart via Chart.js)
    - Top attacking IPs with AbuseIPDB scores
    - Attack timeline (chronological list)

Usage (called by obsidianeye.py):
    from report.generator import generate_report
    generate_report(threats, "output/report.html")
"""

import os                          # for building paths to the template file
import json                        # for serializing chart data into the HTML
from collections import Counter    # for counting threat types and IPs
from datetime import datetime      # for putting a generation timestamp in the report

from jinja2 import Environment, FileSystemLoader, TemplateNotFound  # HTML templating


# ─────────────────────────────────────────────────────────────────────────────
def generate_report(threats: list, output_path: str = "output/report.html") -> None:
    """
    Render the HTML dashboard from the collected threats list and save it.

    Args:
        threats     : list of threat dicts as produced by ThreatDetector
        output_path : where to write the final HTML file (default output/report.html)
    """

    # ── Locate the template file relative to this script ─────────────────
    # This script lives in report/, so the template is in the same folder.
    template_dir = os.path.dirname(os.path.abspath(__file__))

    # ── Set up Jinja2 environment ─────────────────────────────────────────
    try:
        env = Environment(
            loader=FileSystemLoader(template_dir),  # look for templates in report/
            autoescape=True,   # auto-escape HTML to prevent XSS in the report
        )
        template = env.get_template("template.html")

    except TemplateNotFound:
        print("[!] template.html not found in report/ — HTML report skipped.")
        return
    except Exception as e:
        print(f"[!] Jinja2 setup failed: {e}")
        return

    # ── Prepare statistics for the template ──────────────────────────────
    # 1. Count occurrences of each threat type
    threat_type_counts = Counter(
        t.get("threat_type", "Unknown") for t in threats
    )

    # 2. Count attacks per IP (exclude None IPs)
    ip_counts = Counter(
        t["ip"] for t in threats if t.get("ip")
    )

    # 3. Build top-10 IP table with their abuse scores
    # For each unique IP, take the highest abuse_score we recorded
    ip_scores: dict = {}
    for threat in threats:
        ip = threat.get("ip")
        score = threat.get("abuse_score")
        if ip:
            # Keep the highest score seen for this IP
            if ip not in ip_scores or (score is not None and score > (ip_scores[ip] or 0)):
                ip_scores[ip] = score

    # Build sorted list of (ip, count, abuse_score) for the top 10 IPs
    top_ips = []
    for ip, count in ip_counts.most_common(10):
        top_ips.append({
            "ip":          ip,
            "count":       count,
            "abuse_score": ip_scores.get(ip),   # None if not queried
        })

    # 4. Prepare Chart.js data (labels + values as JSON arrays)
    chart_labels = json.dumps(list(threat_type_counts.keys()))
    chart_values = json.dumps(list(threat_type_counts.values()))

    # Chart.js timeline: group by hour of timestamp for the bar chart
    # Format: { "2026-03-17 02:00": 3, "2026-03-17 14:00": 7, ... }
    timeline_counts: Counter = Counter()
    for t in threats:
        ts = t.get("timestamp", "")
        if ts:
            try:
                # Parse to datetime then round down to the hour
                dt = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
                hour_key = dt.strftime("%Y-%m-%d %H:00")
                timeline_counts[hour_key] += 1
            except ValueError:
                pass  # skip malformed timestamps

    # Sort timeline by time
    sorted_timeline = sorted(timeline_counts.items())
    timeline_labels = json.dumps([item[0] for item in sorted_timeline])
    timeline_values = json.dumps([item[1] for item in sorted_timeline])

    # ── Build the context dict passed to the Jinja2 template ─────────────
    context = {
        "total_threats":       len(threats),
        "threat_type_counts":  dict(threat_type_counts),
        "top_ips":             top_ips,
        "all_threats":         threats,              # full list for the table
        "chart_labels":        chart_labels,         # JSON string for Chart.js
        "chart_values":        chart_values,         # JSON string for Chart.js
        "timeline_labels":     timeline_labels,
        "timeline_values":     timeline_values,
        "generated_at":        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }

    # ── Render template with context ──────────────────────────────────────
    try:
        rendered_html = template.render(**context)
    except Exception as e:
        print(f"[!] Template rendering failed: {e}")
        return

    # ── Write rendered HTML to output file ───────────────────────────────
    try:
        os.makedirs(os.path.dirname(output_path), exist_ok=True)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(rendered_html)

    except IOError as e:
        print(f"[!] Failed to write HTML report to {output_path}: {e}")
