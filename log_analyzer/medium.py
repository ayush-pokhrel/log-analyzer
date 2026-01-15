import re
import json
import sys
from collections import defaultdict

FAILED_LOGIN_RE = re.compile(r"failed password for (invalid user )?(?P<user>\w+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
SSH_RE = re.compile(r"sshd")
SUDO_FAIL_RE = re.compile(r"sudo: .*authentication failure")

def parse_log(file_path):
    data = {
        "failed_logins": defaultdict(int),
        "ssh_attempts": 0,
        "sudo_failures": 0
    }

    with open(file_path, "r", errors="ignore") as f:
        for line in f:
            line = line.lower()

            ssh_match = SSH_RE.search(line)
            if ssh_match:
                data["ssh_attempts"] += 1

            failed_match = FAILED_LOGIN_RE.search(line)
            if failed_match:
                ip = failed_match.group("ip")
                data["failed_logins"][ip] += 1

            if SUDO_FAIL_RE.search(line):
                data["sudo_failures"] += 1

    return data

def normalize_output(data):
    return {
        "ssh_attempts": data["ssh_attempts"],
        "sudo_failures": data["sudo_failures"],
        "failed_logins_by_ip": dict(data["failed_logins"])
    }

def main():
    if len(sys.argv) != 2:
        print("Usage: python log_analyzer.py <logfile>")
        sys.exit(1)

    logfile = sys.argv[1]
    parsed = parse_log(logfile)
    output = normalize_output(parsed)

    print(json.dumps(output, indent=4))

def run_medium(logfile):
    data = parse_log(logfile)
    output = normalize_output(data)
    print(json.dumps(output, indent=4))


if __name__ == "__main__":
    main()

