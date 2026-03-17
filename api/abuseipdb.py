"""
api/abuseipdb.py — AbuseIPDB Reputation Checker
=================================================
Queries the AbuseIPDB v2 API to get the abuse confidence score for a given IP.
Score range: 0 (clean) to 100 (very malicious).

API docs: https://www.abuseipdb.com/api.html

If the API key is missing, the caller passes an empty string and we return None.
All HTTP errors are caught gracefully so ObsidianEye never crashes on API issues.
"""

import requests   # for making HTTP GET requests to the AbuseIPDB API

# ── API configuration constants ───────────────────────────────────────────────
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

# How many days of historical reports to include when checking an IP
LOOKBACK_DAYS = 30

# Timeout in seconds for the API HTTP request (avoids hanging forever)
REQUEST_TIMEOUT = 10


# ─────────────────────────────────────────────────────────────────────────────
def check_ip_reputation(ip: str, api_key: str) -> int | None:
    """
    Query AbuseIPDB for the abuse confidence score of a given IP address.

    The "abuseConfidenceScore" returned by the API is a 0–100 integer:
        0   = no reports, considered clean
        100 = heavily reported for malicious activity

    Args:
        ip      : IPv4 or IPv6 address string to check (e.g. "192.168.1.5")
        api_key : AbuseIPDB v2 API key from config.json

    Returns:
        int   : abuse confidence score (0–100)
        None  : if the check could not be completed (API error, missing key, etc.)
    """

    # ── Guard: if no API key provided, skip gracefully ────────────────────
    if not api_key or not api_key.strip():
        return None   # caller will display "N/A" score

    # ── Guard: basic IP validation before sending to API ─────────────────
    if not ip or not _is_valid_ip(ip):
        return None

    # ── Build request headers and parameters ─────────────────────────────
    headers = {
        "Key": api_key,           # AbuseIPDB requires the API key in this header
        "Accept": "application/json",  # we want JSON back
    }

    params = {
        "ipAddress":    ip,
        "maxAgeInDays": LOOKBACK_DAYS,  # check reports from last 30 days
        "verbose":      "",             # include ISP / country details
    }

    # ── Make the API request ─────────────────────────────────────────────
    try:
        response = requests.get(
            ABUSEIPDB_URL,
            headers=headers,
            params=params,
            timeout=REQUEST_TIMEOUT,
        )

        # Raise an exception for HTTP 4xx / 5xx status codes
        response.raise_for_status()

        # Parse the JSON response body
        data = response.json()

        # Navigate to the score in the expected response structure:
        # { "data": { "abuseConfidenceScore": 87, "countryCode": "CN", ... } }
        score = data.get("data", {}).get("abuseConfidenceScore")

        # Return as int (the API returns it as int already, but be safe)
        return int(score) if score is not None else None

    except requests.exceptions.Timeout:
        # API took too long to respond — skip, don't crash
        print(f"[!] AbuseIPDB request timed out for IP: {ip}")
        return None

    except requests.exceptions.ConnectionError:
        # No internet or AbuseIPDB is down
        print("[!] AbuseIPDB connection failed — check your internet connection.")
        return None

    except requests.exceptions.HTTPError as e:
        # 4xx or 5xx from the API (e.g. 401 Unauthorized = bad API key)
        status = e.response.status_code if e.response else "unknown"
        if status == 401:
            print("[!] AbuseIPDB: Invalid or expired API key (401 Unauthorized).")
        elif status == 429:
            print("[!] AbuseIPDB: Rate limit exceeded (429). Slow down requests.")
        else:
            print(f"[!] AbuseIPDB HTTP error {status} for IP {ip}: {e}")
        return None

    except (ValueError, KeyError) as e:
        # JSON parsing failed or unexpected response structure
        print(f"[!] AbuseIPDB returned unexpected data for IP {ip}: {e}")
        return None

    except Exception as e:
        # Catch-all: any other unexpected error
        print(f"[!] Unexpected error during AbuseIPDB check for {ip}: {e}")
        return None


# ─────────────────────────────────────────────────────────────────────────────
def _is_valid_ip(ip: str) -> bool:
    """
    Basic validation: check that `ip` looks like a proper IPv4 address.
    This prevents sending garbage strings to the API.

    We do NOT import socket/ipaddress here to keep dependencies minimal.
    Simple dot-split check is sufficient for log-extracted IPs.

    Args:
        ip : string to validate

    Returns:
        True if it looks like a valid IPv4 address, False otherwise.
    """
    parts = ip.strip().split(".")

    # IPv4 must have exactly 4 octets
    if len(parts) != 4:
        return False

    try:
        # Each octet must be an integer in range 0–255
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False  # non-numeric part found
