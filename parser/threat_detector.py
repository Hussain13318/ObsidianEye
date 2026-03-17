"""
parser/threat_detector.py — Threat Detection Engine
=====================================================
Contains ALL detection rules for ObsidianEye.
Each rule is a regex pattern that matches a specific threat signature
commonly found in Linux log files.

Detected threat types:
    1. Failed SSH Login       — single SSH authentication failure
    2. Brute Force Attack     — 5+ failed logins from the same IP
    3. Sudo / Privilege Esc.  — unauthorized sudo use or privilege abuse
    4. Port Scan              — repeated connection attempts from one IP
    5. Unusual Login Time     — successful login between 00:00 and 05:00

Each call to analyze_line() returns a list of threat dicts (can be empty).
A threat dict has:
    {
        "threat_type"  : str   — human-readable name of the threat
        "ip"           : str   — extracted attacker IP (or None)
        "log_line"     : str   — the original raw log line
        "timestamp"    : str   — filled in by nightwatch.py after detection
        "abuse_score"  : int   — filled in by abuseipdb.py (0-100, or None)
    }
"""

import re           # Python built-in regex library
from datetime import datetime   # for parsing timestamps in unusual-time detection
from collections import defaultdict  # for counting failed logins per IP


class ThreatDetector:
    """
    Runs a set of regex-based detection rules against each log line.

    Attributes:
        failed_login_tracker (defaultdict[str, int]):
            Tracks how many failed login attempts each IP has generated,
            so we can trigger a brute-force alert at the 5th attempt.
    """

    def __init__(self):
        """
        Initialise all regex patterns and the brute-force IP counter.
        Patterns are compiled once here (not inside the loop) for performance.
        """

        # ── Pattern 1: Failed SSH Login ────────────────────────────────────
        # Matches lines like:
        #   "Failed password for root from 192.168.1.5 port 22 ssh2"
        #   "Failed password for invalid user admin from 10.0.0.1 port 54321 ssh2"
        self.pattern_ssh_failed = re.compile(
            r"Failed password for (?:invalid user )?(\S+) from ([\d.]+)",
            re.IGNORECASE,
        )

        # ── Pattern 2: Invalid User SSH Attempt ───────────────────────────
        # Matches "Invalid user webadmin from 192.168.1.99 port 54321"
        self.pattern_invalid_user = re.compile(
            r"Invalid user \S+ from ([\d.]+)",
            re.IGNORECASE,
        )

        # ── Pattern 3: Sudo Attempt (authorized) ──────────────────────────
        # Matches "sudo: john : TTY=pts/0 ; PWD=/home/john ; USER=root ; COMMAND=/bin/bash"
        # We flag ALL sudo usage for review (especially to root)
        self.pattern_sudo = re.compile(
            r"sudo:\s+(\S+)\s*:.*COMMAND=(.*)",
            re.IGNORECASE,
        )

        # ── Pattern 4: Sudo Auth Failure (privilege escalation attempt) ───
        # Matches "sudo: pam_unix(sudo:auth): authentication failure"
        # or "user NOT in sudoers"
        self.pattern_sudo_fail = re.compile(
            r"(sudo.*authentication failure|NOT in sudoers|incorrect password attempts)",
            re.IGNORECASE,
        )

        # ── Pattern 5: Port Scan / Repeated Connection ────────────────────
        # Matches UFW / iptables block lines or repeated connection refused:
        #   "UFW BLOCK IN=eth0 ... SRC=45.33.32.156 DST=..."
        #   "connection from 45.33.32.156 port 443..."
        self.pattern_port_scan = re.compile(
            r"(?:UFW BLOCK|BLOCKED|DPT=\d+).*SRC=([\d.]+)|"
            r"connect(?:ion)? (?:from|attempt from) ([\d.]+)",
            re.IGNORECASE,
        )

        # ── Pattern 6: Accepted SSH Login ─────────────────────────────────
        # Matches "Accepted password for alice from 10.0.0.5 port 22 ssh2"
        # Used to detect unusual-time logins
        self.pattern_ssh_accepted = re.compile(
            r"Accepted (?:password|publickey) for (\S+) from ([\d.]+)",
            re.IGNORECASE,
        )

        # ── Pattern 7: Extract timestamp from auth.log line ───────────────
        # Standard syslog format: "Mar 17 02:34:12 hostname sshd: ..."
        self.pattern_timestamp = re.compile(
            r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
        )

        # ── Brute-force counter: maps IP → number of failed attempts ───────
        # When an IP hits BRUTE_FORCE_THRESHOLD failures, trigger alert
        self.failed_login_tracker = defaultdict(int)
        self.BRUTE_FORCE_THRESHOLD = 5   # number of failures before brute-force alert

        # Track IPs that already triggered a brute-force alert this session
        # (avoid re-alerting on every subsequent failure from the same IP)
        self.brute_force_alerted: set = set()

        # ── Unusual login hours: 00:00 to 05:00 ───────────────────────────
        self.UNUSUAL_HOUR_START = 0   # midnight
        self.UNUSUAL_HOUR_END   = 5   # 5 AM (exclusive)

    # ─────────────────────────────────────────────────────────────────────────
    def _extract_ip(self, match_groups: tuple) -> str | None:
        """
        Helper: return the first non-None group from a regex match tuple.
        Some patterns have multiple capturing groups (one per alternative),
        so only one of them will be populated.

        Args:
            match_groups : tuple of captured groups from re.match / re.search

        Returns:
            First non-None, non-empty group string, or None if nothing found.
        """
        for group in match_groups:
            if group:
                return group.strip()
        return None

    # ─────────────────────────────────────────────────────────────────────────
    def _build_threat(self, threat_type: str, ip: str | None, log_line: str) -> dict:
        """
        Helper: build a standardised threat dictionary.

        Args:
            threat_type : human-readable label (e.g. "Failed SSH Login")
            ip          : attacker IP address (or None if not extracted)
            log_line    : the raw log line that triggered this detection

        Returns:
            dict with keys: threat_type, ip, log_line, timestamp, abuse_score
            (timestamp and abuse_score are placeholders, filled by nightwatch.py)
        """
        return {
            "threat_type":  threat_type,
            "ip":           ip,
            "log_line":     log_line,
            "timestamp":    None,   # set by nightwatch.py
            "abuse_score":  None,   # set by abuseipdb.py
        }

    # ─────────────────────────────────────────────────────────────────────────
    def _check_unusual_time(self, log_line: str) -> bool:
        """
        Parse the timestamp inside a log line and return True if the event
        occurred between UNUSUAL_HOUR_START and UNUSUAL_HOUR_END.

        Standard syslog format: "Mar 17 02:34:12 ..."
        We extract the hour (02 in the example above).

        Args:
            log_line : raw log line string

        Returns:
            True if the log event hour is considered unusual, False otherwise.
        """
        match = self.pattern_timestamp.search(log_line)
        if not match:
            return False  # can't determine time — don't flag

        try:
            # Parse just the time portion (HH:MM:SS) from the matched timestamp
            # e.g. "Mar 17 02:34:12" → split by spaces → "02:34:12"
            time_str = match.group(1).split()[-1]    # "02:34:12"
            hour = int(time_str.split(":")[0])        # 2

            # Flag if the hour falls in the suspicious window
            return self.UNUSUAL_HOUR_START <= hour < self.UNUSUAL_HOUR_END

        except (ValueError, IndexError):
            # Something went wrong parsing — don't crash, just return False
            return False

    # ─────────────────────────────────────────────────────────────────────────
    def analyze_line(self, log_line: str) -> list:
        """
        Run ALL detection rules against a single log line.

        This is the main public method called by nightwatch.py for every line
        in the log file.

        Args:
            log_line : a single line from a Linux log file (no trailing newline)

        Returns:
            List of threat dicts (may be empty if no threats detected).
            A single line can theoretically match multiple rules.
        """
        # Accumulate all threats detected in this line
        detected_threats = []

        # ── Rule 1: Failed SSH Login ───────────────────────────────────────
        ssh_fail_match = self.pattern_ssh_failed.search(log_line)
        if ssh_fail_match:
            # Group 2 is the IP (group 1 is the username)
            ip = ssh_fail_match.group(2)
            detected_threats.append(
                self._build_threat("Failed SSH Login", ip, log_line)
            )

            # ── Rule 2: Brute Force Detection (based on failed SSH counter) ─
            # Count this failure against the IP
            self.failed_login_tracker[ip] += 1

            if (
                self.failed_login_tracker[ip] >= self.BRUTE_FORCE_THRESHOLD
                and ip not in self.brute_force_alerted
            ):
                # This IP just crossed the threshold — raise a brute-force alert
                detected_threats.append(
                    self._build_threat("Brute Force Attack", ip, log_line)
                )
                # Mark so we don't spam the same alert for every subsequent failure
                self.brute_force_alerted.add(ip)

        # ── Rule 3: Invalid User SSH Attempt ──────────────────────────────
        # Only trigger if the failed-password rule didn't already catch it
        # (both can appear in the same line but we avoid double-counting)
        elif self.pattern_invalid_user.search(log_line):
            inv_match = self.pattern_invalid_user.search(log_line)
            ip = inv_match.group(1) if inv_match else None

            detected_threats.append(
                self._build_threat("Failed SSH Login (Invalid User)", ip, log_line)
            )

            # Also count towards brute-force tracker
            if ip:
                self.failed_login_tracker[ip] += 1
                if (
                    self.failed_login_tracker[ip] >= self.BRUTE_FORCE_THRESHOLD
                    and ip not in self.brute_force_alerted
                ):
                    detected_threats.append(
                        self._build_threat("Brute Force Attack", ip, log_line)
                    )
                    self.brute_force_alerted.add(ip)

        # ── Rule 4: Sudo / Privilege Escalation ───────────────────────────
        # Flag unauthorized sudo attempts first (higher severity)
        if self.pattern_sudo_fail.search(log_line):
            detected_threats.append(
                self._build_threat(
                    "Privilege Escalation Attempt (sudo failure)", None, log_line
                )
            )

        # Also flag authorized sudo commands (for audit purposes)
        elif self.pattern_sudo.search(log_line):
            sudo_match = self.pattern_sudo.search(log_line)
            command = sudo_match.group(2).strip() if sudo_match else "unknown"
            # Only alert if escalating to root (most suspicious case)
            if "root" in log_line.lower():
                detected_threats.append(
                    self._build_threat(
                        f"Sudo Privilege Use (cmd: {command[:40]})", None, log_line
                    )
                )

        # ── Rule 5: Port Scan / Repeated Connections ──────────────────────
        port_scan_match = self.pattern_port_scan.search(log_line)
        if port_scan_match:
            ip = self._extract_ip(port_scan_match.groups())
            detected_threats.append(
                self._build_threat("Port Scan / Repeated Connection", ip, log_line)
            )

        # ── Rule 6: Unusual Login Time ────────────────────────────────────
        # Check if this is a SUCCESSFUL SSH login at a suspicious hour
        accepted_match = self.pattern_ssh_accepted.search(log_line)
        if accepted_match and self._check_unusual_time(log_line):
            ip = accepted_match.group(2)  # group 2 = IP address
            detected_threats.append(
                self._build_threat("Unusual Login Time (00:00–05:00)", ip, log_line)
            )

        return detected_threats
