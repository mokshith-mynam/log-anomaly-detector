from collections import Counter
from pathlib import Path

from parser import parse_log_file

DEFAULT_THRESHOLD = 3


def detect_brute_force(
    entries: list[dict], threshold: int = DEFAULT_THRESHOLD
) -> list[dict]:
    """Flag IP addresses with failed SSH login counts at or above the threshold."""
    failed_counts = Counter(
        entry["ip"]
        for entry in entries
        if entry["event"] == "failed_login" and entry["ip"] is not None
    )

    alerts = []
    for ip, count in failed_counts.most_common():
        if count >= threshold:
            alerts.append(
                {
                    "ip": ip,
                    "failed_attempts": count,
                    "reason": f"{count} failed SSH login attempts (threshold: {threshold})",
                }
            )
    return alerts


if __name__ == "__main__":
    log_path = Path(__file__).parent / "sample.log"
    entries = parse_log_file(log_path)
    alerts = detect_brute_force(entries, threshold=DEFAULT_THRESHOLD)

    print(f"Scanned {len(entries)} entries from {log_path.name}")
    print(f"Found {len(alerts)} suspicious IP(s):\n")

    for alert in alerts:
        print(f"[ALERT] {alert['ip']} -> {alert['reason']}")
