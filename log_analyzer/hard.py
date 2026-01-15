import re
import json
import sys
from collections import defaultdict
from datetime import datetime

FAILED_LOGIN_RE = re.compile(r"(?P<date>\w+\s+\d+\s+\d+:\d+:\d+).*failed password for (invalid user )?(?P<user>\w+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
SUDO_FAIL_RE = re.compile(r"(?P<date>\w+\s+\d+\s+\d+:\d+:\d+).*sudo: .*authentication failure")
SSH_RE = re.compile(r"sshd")
BRUTEFORCE_THRESHOLD = 5

def parse_timestamp(ts):
    try:
        return datetime.strptime(ts, "%b %d %H:%M:%S")
    except ValueError:
        return None

def analyze_log(file_path):
    events = {
        "failed_logins": defaultdict(list),
        "ssh_attempts": 0,
        "sudo_failures": 0,
        "alerts": []
    }

    with open(file_path, "r", errors="ignore") as f:
        for line in f:
            lower = line.lower()

            if SSH_RE.search(lower):
                events["ssh_attempts"] += 1

            failed_match = FAILED_LOGIN_RE.search(lower)
            if failed_match:
                ip = failed_match.group("ip")
                user = failed_match.group("user")
                ts = parse_timestamp(failed_match.group("date"))

                events["failed_logins"][ip].append({
                    "user": user,
                    "timestamp": ts.isoformat() if ts else None
                })

            if SUDO_FAIL_RE.search(lower):
                events["sudo_failures"] += 1

    detect_bruteforce(events)
    return events

def detect_bruteforce(events):
    for ip, attempts in events["failed_logins"].items():
        if len(attempts) >= BRUTEFORCE_THRESHOLD:
            events["alerts"].append({
                "type": "bruteforce_detected",
                "ip": ip,
                "attempts": len(attempts)
            })

def clean_output(events):
    return {
        "summary": {
            "ssh_attempts": events["ssh_attempts"],
            "sudo_failures": events["sudo_failures"]
        },
        "failed_logins": dict(events["failed_logins"]),
        "alerts": events["alerts"]
    }

def main():
    if len(sys.argv) != 2:
        print("Usage: python log_analyzer.py <logfile>")
        sys.exit(1)

    logfile = sys.argv[1]
    events = analyze_log(logfile)
    output = clean_output(events)

    print(json.dumps(output, indent=4))

def run_hard(logfile):
    events = analyze_log(logfile)
    output = clean_output(events)
    print(json.dumps(output, indent=4))


if __name__ == "__main__":
    main()

