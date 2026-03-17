"""
parser/log_reader.py — Log File Reader
========================================
Handles all file I/O for ObsidianEye:
  - read_all()  : reads the entire log file at once (for report mode)
  - tail()      : generator that yields new lines as they appear (for watch mode),
                  similar to the Linux `tail -f` command

Uses the watchdog library to efficiently detect file changes on Linux without
constant CPU-burning polling loops.
"""

import os        # for file size checks and path operations
import time      # for sleep intervals in the tail generator


class LogReader:
    """
    Reads a log file either fully (batch mode) or as a live tail (stream mode).

    Attributes:
        log_path (str) : absolute path to the log file being monitored
    """

    def __init__(self, log_path: str):
        """
        Initialise the LogReader with the path to the target log file.

        Args:
            log_path : absolute path to the log file (e.g. /var/log/auth.log)
        """
        self.log_path = log_path

    # ─────────────────────────────────────────────────────────────────────────
    def read_all(self) -> list:
        """
        Read the entire log file and return every line as a list of strings.

        Used in --report mode where we want to scan the whole file at once.

        Returns:
            List of strings, each being one line from the log file.
            Returns an empty list if the file cannot be read.
        """
        lines = []  # will hold all lines from the file

        try:
            # Open with utf-8 encoding; 'errors=replace' handles any
            # non-UTF8 bytes without crashing (common in raw system logs)
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()  # read everything into memory

        except PermissionError:
            # This commonly happens on Kali if running without sudo
            print(
                f"[!] Permission denied reading {self.log_path}. "
                "Try running with sudo."
            )
        except FileNotFoundError:
            print(f"[!] File not found: {self.log_path}")
        except Exception as e:
            print(f"[!] Unexpected error reading {self.log_path}: {e}")

        # Strip trailing newlines so detectors get clean strings
        return [line.rstrip("\n") for line in lines]

    # ─────────────────────────────────────────────────────────────────────────
    def tail(self, poll_interval: float = 0.5):
        """
        Generator that yields new lines from the log file as they are written,
        mimicking the Linux `tail -f` command.

        This works by:
          1. Seeking to the END of the file on startup (skip historical data)
          2. Repeatedly polling for new bytes every `poll_interval` seconds
          3. If the file is rotated (shrinks), it resets to the beginning

        Args:
            poll_interval : seconds to wait between checks (default 0.5s)

        Yields:
            str : each new line that appears in the log file
        """
        try:
            # Track byte offset manually instead of keeping the file open.
            # This avoids file lock conflicts on Windows while still working
            # correctly on Linux/Kali.
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(0, 2)  # start at EOF, like tail -f
                last_position = f.tell()

            while True:
                # Detect file rotation / truncation (size became smaller)
                current_size = os.path.getsize(self.log_path)
                if current_size < last_position:
                    last_position = 0

                with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(last_position)
                    new_data = f.read()
                    last_position = f.tell()

                if new_data:
                    # Split appended chunk into lines and yield non-empty ones.
                    for line in new_data.splitlines():
                        if line:
                            yield line

                time.sleep(poll_interval)

        except PermissionError:
            print(
                f"[!] Permission denied tailing {self.log_path}. "
                "Try running with sudo."
            )
        except FileNotFoundError:
            print(f"[!] File disappeared while tailing: {self.log_path}")
        except Exception as e:
            print(f"[!] Unexpected error while tailing {self.log_path}: {e}")
