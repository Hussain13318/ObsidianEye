# ObsidianEye 🔍

> **Real-Time Linux Log Monitoring & Threat Detection Tool**  
> A lightweight mini-SIEM written in Python — built for Kali Linux.

---

## What It Does

ObsidianEye continuously watches Linux log files (auth.log, syslog, apache2 access logs)
and automatically detects:

| Threat | Detection Method |
|--------|-----------------|
| Failed SSH Login | Regex on `Failed password` entries |
| Brute Force Attack | 5+ failed logins from the same IP |
| Privilege Escalation | Unauthorized sudo / `NOT in sudoers` |
| Port Scan Behavior | UFW BLOCK / repeated connection attempts |
| Unusual Login Time | Successful SSH login between 00:00–05:00 |

Each detected threat is:
- Displayed instantly in the terminal with **color-coded severity**
- Enriched with an **AbuseIPDB reputation score** for the attacker's IP
- Saved to `output/report.json`
- Visualized in a **clean HTML dashboard** (`output/report.html`)

---

## Project Structure

```
ObsidianEye/
├── obsidianeye.py             ← main entry point (CLI)
├── parser/
│   ├── log_reader.py          ← reads & tails log files
│   └── threat_detector.py     ← all regex detection rules
├── api/
│   └── abuseipdb.py           ← AbuseIPDB v2 API integration
├── report/
│   ├── template.html          ← Jinja2 HTML dashboard template
│   └── generator.py           ← renders the HTML report
├── output/
│   └── report.json            ← saved threat results
├── config.json                ← API key configuration
└── requirements.txt           ← Python dependencies
```

---

## Installation

**Requirements:** Python 3.10+, Kali Linux (or any Debian/Ubuntu based distro)

```bash
# Clone the repository
git clone https://github.com/yourname/obsidianeye.git
cd obsidianeye

# Install dependencies
pip install -r requirements.txt
```

---

## Configuration

Add your **AbuseIPDB API key** to `config.json`:

```json
{
    "abuseipdb_api_key": "YOUR_API_KEY_HERE"
}
```

Get a free API key at [https://www.abuseipdb.com/register](https://www.abuseipdb.com/register)  
*(Free plan allows 1,000 checks/day — sufficient for most monitoring use cases.)*

> **Note:** If the key is left as the placeholder or the file is missing,  
> ObsidianEye skips IP reputation checks and continues monitoring normally.

---

## Usage

### Live Monitoring Mode
Tails the log file in real time and prints alerts as they happen:

```bash
sudo python obsidianeye.py --log /var/log/auth.log --watch
```

### Report / Scan Mode
Reads the entire log file, detects all threats, and generates an HTML dashboard:

```bash
sudo python obsidianeye.py --log /var/log/auth.log --report
```

Then open `output/report.html` in a browser to view the dashboard.

### Other log files you can monitor:
```bash
sudo python obsidianeye.py --log /var/log/syslog --watch
sudo python obsidianeye.py --log /var/log/apache2/access.log --report
```

---

## HTML Dashboard Features

The generated `output/report.html` includes:

- **Stat Cards** — total threats, unique IPs, high-risk event count
- **Threat Type Doughnut Chart** — breakdown of attack categories
- **Top IPs Bar Chart** — most active attacking IPs by volume
- **Attack Timeline** — events grouped by hour
- **IP Intelligence Table** — AbuseIPDB scores with risk levels
- **Full Threat Log Table** — every detected event with raw log line

---

## Tech Stack

| Component | Library |
|-----------|---------|
| CLI arguments | `argparse` |
| Log file tailing | Pure Python (`seek` + `readline`) |
| Threat detection | `re` (regex) |
| Terminal output | `rich` |
| IP reputation | `requests` → AbuseIPDB v2 API |
| HTML report | `jinja2` + `Chart.js` |
| Data storage | `json` |

---

## Output Files

| File | Description |
|------|-------------|
| `output/report.json` | All threats in machine-readable JSON |
| `output/report.html` | Visual dashboard (open in browser) |

---

## Security Notes

- ObsidianEye is a **read-only monitoring tool** — it never modifies log files
- The AbuseIPDB API key is stored locally in `config.json` — **never commit this file to public repos**
- Add `config.json` to `.gitignore` before pushing

---

## License

MIT License — free for personal and educational use.
