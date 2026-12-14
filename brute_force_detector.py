"""
Brute-Force Login Detector
Reads a Linux SSH auth log and flags IP addresses that look like they are
trying to guess passwords. Also catches the worst case: an IP that failed a
bunch of times and then got in.

Usage:
    python brute_force_detector.py sample_auth.log
    python brute_force_detector.py sample_auth.log --threshold 5 --window 10
"""

import argparse
import re
from collections import defaultdict
from datetime import datetime, timedelta

# Regex patterns for the two log lines we care about.
# Example failed line:
#   Dec 10 10:14:02 labserver sshd[2101]: Failed password for invalid user test from 203.0.113.77 port 51234 ssh2
FAILED = re.compile(
    r"^(?P<time>\w{3}\s+\d+ \d{2}:\d{2}:\d{2}) .* Failed password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>[\d.]+)"
)
# Example success line:
#   Dec 10 10:15:40 labserver sshd[2150]: Accepted password for backup from 198.51.100.23 port 40112 ssh2
ACCEPTED = re.compile(
    r"^(?P<time>\w{3}\s+\d+ \d{2}:\d{2}:\d{2}) .* Accepted \S+ for (?P<user>\S+) from (?P<ip>[\d.]+)"
)


def parse_time(text, year):
    # auth.log leaves out the year, so we add it ourselves
    return datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")


def read_log(path, year):
    """Pull every failed and successful login out of the log file."""
    failures = defaultdict(list)   # ip -> list of (time, username)
    successes = defaultdict(list)  # ip -> list of (time, username)

    with open(path) as f:
        for line in f:
            match = FAILED.search(line)
            if match:
                failures[match["ip"]].append((parse_time(match["time"], year), match["user"]))
                continue
            match = ACCEPTED.search(line)
            if match:
                successes[match["ip"]].append((parse_time(match["time"], year), match["user"]))

    return failures, successes


def max_in_window(times, window):
    """Most failures from one IP inside any single time window (sliding window)."""
    times = sorted(times)
    best = 0
    start = 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def analyze(failures, successes, threshold, window):
    findings = []

    for ip, attempts in failures.items():
        times = [t for t, _ in attempts]
        burst = max_in_window(times, window)
        if burst < threshold:
            continue  # not enough failures close together to call it an attack

        users = sorted({u for _, u in attempts})
        last_fail = max(times)

        # Did this IP log in successfully AFTER failing? That's a likely compromise.
        breach = [(t, u) for t, u in successes.get(ip, []) if t >= min(times)]

        findings.append({
            "ip": ip,
            "total": len(attempts),
            "burst": burst,
            "users": users,
            "first": min(times),
            "last": last_fail,
            "breach": breach,
            "severity": "CRITICAL" if breach else ("HIGH" if burst >= threshold * 3 else "MEDIUM"),
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    return sorted(findings, key=lambda f: (order[f["severity"]], -f["total"]))


def print_report(findings, failures, successes, threshold, window_minutes):
    total_fail = sum(len(v) for v in failures.values())
    total_ok = sum(len(v) for v in successes.values())

    print("=" * 60)
    print("BRUTE-FORCE DETECTION REPORT")
    print("=" * 60)
    print(f"Failed logins:      {total_fail}")
    print(f"Successful logins:  {total_ok}")
    print(f"Unique failing IPs: {len(failures)}")
    print(f"Rule: {threshold}+ failures from one IP within {window_minutes} minutes")
    print(f"Suspicious IPs:     {len(findings)}")
    print()

    if not findings:
        print("No brute-force activity found.")
        return

    for f in findings:
        print(f"[{f['severity']}] {f['ip']}")
        print(f"  Failed attempts:  {f['total']} (peak {f['burst']} in {window_minutes} min)")
        print(f"  Active:           {f['first']:%b %d %H:%M:%S} to {f['last']:%H:%M:%S}")
        print(f"  Usernames tried:  {', '.join(f['users'])}")
        for t, u in f["breach"]:
            print(f"  !! SUCCESSFUL LOGIN as '{u}' at {t:%H:%M:%S} after failures. Investigate now.")
        print()

    print("Recommended actions:")
    print("  - Block flagged IPs at the firewall (or use fail2ban to do it automatically)")
    print("  - For any CRITICAL finding: disable the account, reset its password, review what it did")
    print("  - Turn off password login for SSH and use keys instead")


def main():
    parser = argparse.ArgumentParser(description="Detect SSH brute-force attempts in an auth log.")
    parser.add_argument("logfile", help="path to an auth.log file")
    parser.add_argument("--threshold", type=int, default=5, help="failures needed to flag an IP (default 5)")
    parser.add_argument("--window", type=int, default=10, help="time window in minutes (default 10)")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="year the log is from")
    args = parser.parse_args()

    failures, successes = read_log(args.logfile, args.year)
    findings = analyze(failures, successes, args.threshold, timedelta(minutes=args.window))
    print_report(findings, failures, successes, args.threshold, args.window)


if __name__ == "__main__":
    main()
