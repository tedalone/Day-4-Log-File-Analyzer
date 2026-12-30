"""Read log files and extract security information from each line."""
import ipaddress
import re

LOG_LEVELS = ("INFO", "WARNING", "ERROR")

# Expected format: 2026-12-29 08:01:12 INFO service: message
LINE_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} "
    r"(?P<level>INFO|WARNING|ERROR) (?P<service>[\w-]+): (?P<message>.*)$"
)

# Anchored to the END of the message, so text typed into the username
# field (such as "x from 10.0.0.1") cannot fake the source address.
FAILED_LOGIN_PATTERN = re.compile(
    r"^Failed password for (?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port \d+(?: ssh2)?$"
)

IPV4_PATTERN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")


def is_valid_ip(text):
    """Return True if text is a real IP address."""
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def extract_ips(line):
    """Return every valid IPv4 address found in a line."""
    return [ip for ip in IPV4_PATTERN.findall(line) if is_valid_ip(ip)]


def read_log_lines(file_path):
    """Yield one line at a time, so large files do not fill up memory."""
    with open(file_path, "r", encoding="utf-8", errors="replace") as log_file:
        for line in log_file:
            yield line.rstrip("\n")


def analyze_logs(lines):
    """Count entries, levels, failed logins and IP addresses."""
    results = {
        "total_entries": 0,
        "levels": {level: 0 for level in LOG_LEVELS},
        "unrecognized": 0,
        "failed_logins": 0,
        "failed_by_ip": {},
        "all_ips": {},
    }

    for line in lines:
        line = line.strip()
        if not line:
            continue  # blank lines are not log entries
        results["total_entries"] += 1

        for ip in extract_ips(line):
            results["all_ips"][ip] = results["all_ips"].get(ip, 0) + 1

        entry = LINE_PATTERN.match(line)
        if not entry:
            results["unrecognized"] += 1
            continue
        results["levels"][entry.group("level")] += 1

        # Only trust login messages written by the SSH service.
        if entry.group("service") != "sshd":
            continue
        failure = FAILED_LOGIN_PATTERN.match(entry.group("message"))
        if failure and is_valid_ip(failure.group("ip")):
            ip = failure.group("ip")
            results["failed_logins"] += 1
            results["failed_by_ip"][ip] = results["failed_by_ip"].get(ip, 0) + 1

    return results
