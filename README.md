# ObsidianEye

> Real-Time Linux Log Monitoring and Threat Detection CLI  
> Lightweight mini-SIEM for SOC labs, Kali practice, and cybersecurity coursework.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20WSL%20%7C%20Windows-informational)
![License](https://img.shields.io/badge/License-MIT-brightgreen)
![Status](https://img.shields.io/badge/Status-Active-success)

## Why ObsidianEye

ObsidianEye turns noisy Linux authentication logs into actionable threat signals.
It monitors, detects, enriches, and reports suspicious activity in one flow:

1. Reads and tails Linux log files (`auth.log`, `syslog`, `apache2/access.log`).
2. Detects known attack patterns using regex-based rules.
3. Enriches attacker IPs with AbuseIPDB reputation scores.
4. Exports findings to JSON and an optional HTML dashboard.

## Detection Coverage

| Threat Type | Detection Logic |
|---|---|
| Failed SSH Login | Matches `Failed password` patterns |
| Brute Force Attack | 5+ failed logins from same source IP |
| Privilege Escalation Attempt | `sudo` auth failures and `NOT in sudoers` lines |
| Port Scan / Repeated Connection | UFW block and repeated probe signatures |
| Unusual Login Time | Successful SSH login between 00:00 and 05:00 |

## Quick Start

```bash
git clone https://github.com/Hussain13318/ObsidianEye.git
cd ObsidianEye

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On Windows PowerShell:

```powershell
cd "D:\Air universty\My projects\Nights Watch"
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Configuration

Create `config.json` from `config.example.json` and add your AbuseIPDB key:

```json
{
    "abuseipdb_api_key": "YOUR_ABUSEIPDB_API_KEY_HERE"
}
```

Get an API key: https://www.abuseipdb.com/register

If `config.json` is missing or key is empty, ObsidianEye still runs and simply skips IP reputation checks.

## Usage

Report mode (scan full file once):

```bash
python obsidianeye.py --log /var/log/auth.log --report
```

Watch mode (live monitoring):

```bash
python obsidianeye.py --log /var/log/auth.log --watch
```

More examples:

```bash
python obsidianeye.py --log /var/log/syslog --watch
python obsidianeye.py --log /var/log/apache2/access.log --report
```

## Output

| File | Purpose |
|---|---|
| `output/report.json` | Machine-readable event records |
| `output/report.html` | Visual dashboard with charts and summaries |

Terminal output includes color-coded alerts and final summary tables (threat counts and top attacking IPs).

## Architecture

```text
ObsidianEye/
|- obsidianeye.py          # official CLI entry point
|- obsidianeye_core.py     # main orchestration logic
|- parser/
|  |- log_reader.py        # safe read-all and tail implementations
|  |- threat_detector.py   # regex detection rules
|- api/
|  |- abuseipdb.py         # AbuseIPDB API client
|- report/
|  |- generator.py         # HTML report generation
|  |- template.html        # dashboard template
|- config.example.json
|- requirements.txt
```

## Tech Stack

- Python 3.10+
- `rich` for terminal UX
- `requests` for AbuseIPDB API calls
- `jinja2` and `Chart.js` for HTML reporting
- `argparse`, `json`, `re` from standard library

## Security Notes

- `config.json` is ignored by git and should never be committed.
- Rotate AbuseIPDB keys immediately if accidentally exposed.
- ObsidianEye is read-only with respect to monitored log files.

## Roadmap

- Add unit tests for each detection rule.
- Add optional CSV export.
- Add dockerized demo profile for classroom setup.

## License

MIT License.
