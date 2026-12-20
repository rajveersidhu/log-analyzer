"""Review failed SSH password attempts in a UTF-8 authentication log."""

import argparse
import csv
import ipaddress
import os
from pathlib import Path
import re
import sys

SAMPLE_LOG = Path(__file__).resolve().parent / "docs" / "sample-auth.log"
FAILURE = re.compile(
    r"\bsshd(?:-session)?(?:\[\d+\])?:\s+Failed password for "
    r"(?:invalid user )?(\S+) from ([\dA-Fa-f:.]+) port \d+\b",
    re.ASCII,
)


def parse_logs(path=None):
    """Return recognized log events as (username, canonical source IP, log line)."""
    if path is None:
        path = os.environ.get("SSH_LOG_FILE") or SAMPLE_LOG
    entries = []
    with Path(path).open(encoding="utf-8-sig") as log:
        for line in log:
            match = FAILURE.search(line)
            if not match:
                continue
            username, address = match.groups()
            if re.fullmatch(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", address):
                address = ".".join(str(int(part)) for part in address.split("."))
            try:
                ip = str(ipaddress.ip_address(address))
            except ValueError:
                continue
            entries.append((username, ip, line.rstrip()))
    return entries


def csv_cell(value):
    """Treat spreadsheet formulas in account names as text."""
    text = str(value)
    if text.startswith(("\t", "\r", "\n")) or text.lstrip("\ufeff \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", nargs="?", help="Plain-text SSH log. Defaults to SSH_LOG_FILE or the included sample.")
    parser.add_argument("--threshold", type=int, default=3, help="Failures per source required to flag it (default: 3).")
    parser.add_argument("--csv", action="store_true", help="Write a CSV report to stdout.")
    args = parser.parse_args()
    if not 2 <= args.threshold <= 1000:
        parser.error("threshold must be between 2 and 1000")
    try:
        entries = parse_logs(args.log)
    except (OSError, UnicodeError) as error:
        parser.exit(1, f"Could not read the SSH log: {error}\n")

    counts = {}
    accounts = {}
    for username, ip, _ in entries:
        counts[ip] = counts.get(ip, 0) + 1
        accounts.setdefault(ip, {}).setdefault(username, None)

    if args.csv:
        writer = csv.writer(sys.stdout)
        writer.writerow(["source_ip", "failed_logins", "flagged", "accounts"])
    else:
        print(f"{len(entries)} failed logins from {len(counts)} source IPs")

    for ip, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        users = "; ".join(accounts[ip])
        flagged = count >= args.threshold
        if args.csv:
            writer.writerow([ip, count, "Yes" if flagged else "No", csv_cell(users)])
        else:
            print(f"{ip:>39}  {count:>5}  {'flagged' if flagged else 'below threshold'}  {users}")


if __name__ == "__main__":
    main()
