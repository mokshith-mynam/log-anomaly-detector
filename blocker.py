import ipaddress
import subprocess
from pathlib import Path

from detector import detect_brute_force
from parser import parse_log_file

def is_valid_ip(ip: str) -> bool:
    """Return True if the string is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def block_ip(ip: str, dry_run: bool = True) -> dict:
    """Block a suspicious IP using ufw (dry-run mode by default for safety)."""
    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return {"ip": ip, "action": "skipped", "reason": "invalid IP address"}

    normalized_ip = str(ip_obj)
    if ip_obj.is_loopback:
        return {"ip": normalized_ip, "action": "skipped", "reason": "protected loopback IP"}

    command = ["sudo", "ufw", "deny", "from", normalized_ip, "to", "any"]
    command_str = " ".join(command)

    if dry_run:
        print(f"[DRY-RUN] Would execute: {command_str}")
        return {"ip": normalized_ip, "action": "dry_run", "command": command_str}

    # Note: shell=False (passing a list) prevents command injection
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    status = "blocked" if result.returncode == 0 else "error"
    return {
        "ip": normalized_ip,
        "action": status,
        "command": command_str,
        "output": (result.stdout or result.stderr).strip(),
    }


def block_ips(ips: list[str], dry_run: bool = True) -> list[dict]:
    """Process a list of unique IPs and apply dry-run or live firewall rules."""
    normalized = []
    for ip in ips:
        try:
            normalized.append(str(ipaddress.ip_address(ip)))
        except ValueError:
            normalized.append(ip)
    unique_ips = list(dict.fromkeys(normalized))
    return [block_ip(ip, dry_run=dry_run) for ip in unique_ips]


if __name__ == "__main__":
    log_path = Path(__file__).parent / "sample.log"
    entries = parse_log_file(log_path)
    alerts = detect_brute_force(entries)

    suspicious_ips = [alert["ip"] for alert in alerts]
    print(f"Found {len(suspicious_ips)} IP(s) to block from {log_path.name} (dry-run mode):\n")
    block_ips(suspicious_ips, dry_run=True)
