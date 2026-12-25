import argparse
from pathlib import Path

from blocker import block_ips
from detector import DEFAULT_THRESHOLD, detect_brute_force
from parser import parse_log_file


def run_pipeline(
    log_path: Path,
    threshold: int = DEFAULT_THRESHOLD,
    use_ml: bool = False,
    apply_blocks: bool = False,
) -> None:
    """Run the full pipeline: parse logs -> detect threats -> block IPs."""
    print(f"=== Log Anomaly Detector ===")
    print(f"Log file : {log_path}")
    print(f"Mode     : {'LIVE (ufw)' if apply_blocks else 'DRY-RUN (safe simulation)'}\n")

    # Step 1: Parse logs
    entries = parse_log_file(log_path)
    print(f"[1/3] Parsed {len(entries)} log entries.\n")

    flagged_ips = []

    # Step 2a: Rule-based detection
    print(f"[2/3] Rule-Based Detection (threshold >= {threshold} failed logins):")
    rule_alerts = detect_brute_force(entries, threshold=threshold)
    if rule_alerts:
        for alert in rule_alerts:
            print(f"  [ALERT] {alert['ip']} -> {alert['reason']}")
            flagged_ips.append(alert["ip"])
    else:
        print("  No brute-force IPs detected.")

    # Step 2b: Optional ML anomaly detection
    if use_ml:
        print("\n[2b/3] ML Anomaly Detection (IsolationForest):")
        try:
            from ml_detector import detect_anomalies_ml

            ml_results = detect_anomalies_ml(entries)
            for item in ml_results:
                status = "ANOMALY" if item["is_anomaly"] else "NORMAL "
                print(
                    f"  [{status}] {item['ip']:<15} | "
                    f"failed={item['failed_logins']:<2} accepted={item['accepted_logins']:<2} "
                    f"ratio={item['failure_ratio']:.2f} | score={item['anomaly_score']:.4f}"
                )
                if item["is_anomaly"]:
                    flagged_ips.append(item["ip"])
        except ModuleNotFoundError:
            print("  [SKIPPED] scikit-learn is not installed. Run: pip install -r requirements.txt")

    # Step 3: Firewall blocking (dry-run by default)
    unique_flagged = list(dict.fromkeys(flagged_ips))
    print(f"\n[3/3] Firewall Response ({len(unique_flagged)} unique flagged IP(s)):")
    if unique_flagged:
        block_ips(unique_flagged, dry_run=not apply_blocks)
    else:
        print("  No IPs to block.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AI-Powered Linux Intrusion & Log Anomaly Detector"
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=Path(__file__).parent / "sample.log",
        help="Path to the auth.log file to analyze (default: sample.log)",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=DEFAULT_THRESHOLD,
        help=f"Failed login count to flag an IP (default: {DEFAULT_THRESHOLD})",
    )
    parser.add_argument(
        "--ml",
        action="store_true",
        help="Also run IsolationForest ML anomaly detection",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually run sudo ufw commands instead of dry-run simulation",
    )
    args = parser.parse_args()

    if not args.log.exists():
        print(f"Error: Log file not found: {args.log}")
        return

    run_pipeline(
        log_path=args.log,
        threshold=args.threshold,
        use_ml=args.ml,
        apply_blocks=args.apply,
    )


if __name__ == "__main__":
    main()
