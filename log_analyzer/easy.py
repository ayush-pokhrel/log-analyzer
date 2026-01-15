import json

LOG_FILE = "/tmp/auth.log"

def analyze_log(file_path):
    failed_logins = 0
    ssh_attempts = 0
    sudo_failures = 0

    with open(file_path, "r", errors="ignore") as f:
        for line in f:
            line = line.lower()

            if "failed password" in line:
                failed_logins += 1

            if "sshd" in line:
                ssh_attempts += 1

            if "sudo" in line and "authentication failure" in line:
                sudo_failures += 1

    return {
        "failed_logins": failed_logins,
        "ssh_attempts": ssh_attempts,
        "sudo_failures": sudo_failures
    }

def main():
    report = analyze_log(LOG_FILE)
    print(json.dumps(report, indent=4))

def run_easy(logfile):
    result = analyze_log(logfile)
    print(json.dumps(result, indent=4))

if __name__ == "__main__":
    main()

