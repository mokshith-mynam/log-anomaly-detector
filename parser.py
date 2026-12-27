import ipaddress
import re
from pathlib import Path

# Regex for standard Linux syslog / auth.log lines:
# Example: "Dec 25 10:15:33 parrot sshd[1495]: Failed password for root from 45.33.32.156 port 49155 ssh2"
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<service>[^:\[]+)(?:\[\d+\])?:\s+"
    r"(?P<message>.+)$"
)

# Regex to extract a candidate source IPv4 or IPv6 address when present
IP_PATTERN = re.compile(r"\bfrom\s+([0-9a-fA-F:.]+)(?=\s|$)")


def normalize_ip(raw_ip: str) -> str | None:
    """Validate and return the canonical string form of an IPv4 or IPv6 address."""
    try:
        return str(ipaddress.ip_address(raw_ip))
    except ValueError:
        return None


def classify_event(message: str) -> str:
    """Categorize a log message into a simple event label."""
    if "Failed password" in message:
        return "failed_login"
    if "Accepted publickey" in message or "Accepted password" in message:
        return "accepted_login"
    if "session opened" in message:
        return "session_opened"
    if "COMMAND=" in message:
        return "sudo_command"
    return "other"


def parse_line(line: str) -> dict | None:
    """Parse a single auth.log line into structured fields."""
    line = line.strip()
    if not line:
        return None

    match = LOG_PATTERN.match(line)
    if not match:
        return None

    message = match.group("message")
    ip_match = IP_PATTERN.search(message)

    return {
        "timestamp": match.group("timestamp"),
        "service": match.group("service").strip(),
        "event": classify_event(message),
        "ip": normalize_ip(ip_match.group(1)) if ip_match else None,
        "message": message,
    }


def parse_log_file(filepath: str | Path) -> list[dict]:
    """Read a log file and return a list of parsed log entries."""
    entries = []
    with open(filepath, "r", encoding="utf-8") as file:
        for line in file:
            parsed = parse_line(line)
            if parsed:
                entries.append(parsed)
    return entries


if __name__ == "__main__":
    log_path = Path(__file__).parent / "sample.log"
    parsed_logs = parse_log_file(log_path)

    print(f"Parsed {len(parsed_logs)} log entries from {log_path.name}:\n")
    for entry in parsed_logs:
        ip_display = entry["ip"] or "N/A"
        print(
            f"[{entry['timestamp']}] {entry['service']:<5} | "
            f"{entry['event']:<15} | IP: {ip_display:<15} | {entry['message']}"
        )
