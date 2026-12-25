from collections import defaultdict
from pathlib import Path

from sklearn.ensemble import IsolationForest

from parser import parse_log_file


def extract_ip_features(entries: list[dict]) -> tuple[list[str], list[list[float]]]:
    """Build numeric behavior features for each IP address found in the logs."""
    stats = defaultdict(lambda: {"total": 0, "failed": 0, "accepted": 0})

    for entry in entries:
        ip = entry.get("ip")
        if not ip:
            continue
        stats[ip]["total"] += 1
        if entry["event"] == "failed_login":
            stats[ip]["failed"] += 1
        elif entry["event"] == "accepted_login":
            stats[ip]["accepted"] += 1

    ips = []
    features = []
    for ip, counts in stats.items():
        total = counts["total"]
        failed = counts["failed"]
        accepted = counts["accepted"]
        failure_ratio = failed / total if total else 0.0

        ips.append(ip)
        features.append([total, failed, accepted, failure_ratio])

    return ips, features


def detect_anomalies_ml(
    entries: list[dict], contamination: float | str = "auto"
) -> list[dict]:
    """Use IsolationForest to flag IPs with unusual login behavior."""
    ips, features = extract_ip_features(entries)
    if len(ips) < 2:
        return []

    model = IsolationForest(contamination=contamination, random_state=42)
    predictions = model.fit_predict(features)
    scores = model.decision_function(features)

    results = []
    for ip, feat, pred, score in zip(ips, features, predictions, scores):
        results.append(
            {
                "ip": ip,
                "total_events": int(feat[0]),
                "failed_logins": int(feat[1]),
                "accepted_logins": int(feat[2]),
                "failure_ratio": round(feat[3], 2),
                "anomaly_score": round(float(score), 4),
                "is_anomaly": bool(pred == -1),
            }
        )

    # Sort so the most suspicious (lowest score) appear first
    results.sort(key=lambda item: item["anomaly_score"])
    return results


if __name__ == "__main__":
    log_path = Path(__file__).parent / "sample.log"
    entries = parse_log_file(log_path)
    results = detect_anomalies_ml(entries)

    print(f"ML Analysis on {log_path.name} ({len(results)} unique IPs):\n")
    for item in results:
        status = "ANOMALY" if item["is_anomaly"] else "NORMAL "
        print(
            f"[{status}] {item['ip']:<15} | "
            f"failed={item['failed_logins']:<2} accepted={item['accepted_logins']:<2} "
            f"ratio={item['failure_ratio']:.2f} | score={item['anomaly_score']:.4f}"
        )
