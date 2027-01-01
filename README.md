# log-anomaly-detector

**AI-Powered Linux Intrusion & Log Anomaly Detector** built in Python on Parrot OS.

This tool parses Linux `auth.log`-style authentication logs, detects suspicious SSH brute-force activity using a **hybrid approach** (rule-based thresholds + `IsolationForest` machine learning), and responds with a **safe dry-run `ufw` firewall blocker** to prevent accidental lockouts.

---

## How It Works

```mermaid
flowchart LR
    A["Linux auth.log / sample.log"] --> B["parser.py<br/>(Extract Timestamp, Event, IP)"]
    B --> C["detector.py<br/>(Rule-Based: >= 3 Failed Logins)"]
    B --> D["ml_detector.py<br/>(IsolationForest Outlier Detection)"]
    C --> E["main.py<br/>(Combine & Deduplicate Alerts)"]
    D --> E
    E --> F["blocker.py<br/>(Safe Dry-Run / Optional ufw)"]
```

---

## Project Structure

```text
log-anomaly-detector/
├── main.py            # Single CLI entry point for the full pipeline
├── parser.py          # Regex-based auth.log parser
├── detector.py        # Rule-based SSH brute-force detector
├── ml_detector.py     # Lightweight IsolationForest ML anomaly detector
├── blocker.py         # IP-validated ufw blocker (dry-run by default)
├── sample.log         # Safe sample log with normal & attack entries
├── requirements.txt   # Python dependencies (scikit-learn)
└── README.md
```

---

## Setup Instructions (Parrot OS / Linux)

1. **Clone the repository:**
   ```bash
   git clone https://github.com/mokshith-mynam/log-anomaly-detector.git
   cd log-anomaly-detector
   ```

2. **Create and activate a Python virtual environment** (recommended on Parrot OS/Debian):
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Install dependencies** (needed for `--ml` mode):
   ```bash
   pip install -r requirements.txt
   ```

---

## Usage

Run the full pipeline safely in **dry-run mode** (default):

```bash
# Rule-based detection on sample.log
python3 main.py

# Hybrid mode: Rule-based + IsolationForest ML detection
python3 main.py --ml

# Custom log file and failed-login threshold
python3 main.py --log /path/to/auth.log --threshold 5 --ml

# Apply real ufw firewall rules (use with caution!)
sudo .venv/bin/python main.py --log /path/to/auth.log --apply
```

> **Safety Note:** `blocker.py` defaults to `dry_run=True`, validates and normalizes every IPv4/IPv6 address using Python's `ipaddress` module, passes arguments as a list (`shell=False`) to prevent command injection, and protects all loopback addresses (`127.0.0.0/8` and `::1`) via `is_loopback`.

> **Supported Log Format & Real-World Usage:** You can pass any `auth.log` file with `python3 main.py --log /path/to/auth.log` (reading `/var/log/auth.log` on Linux typically requires `sudo`). The current parser targets **classic syslog timestamps** (e.g., `Dec 25 10:15:33 parrot sshd[1495]: ...`). Lines using ISO 8601 timestamps (common in newer `rsyslog`/`systemd` configs, e.g., `2027-01-01T12:20:01+05:30`) are skipped safely without crashing.

---

## Sample Detection Results (`sample.log`)

From a test run on `sample.log` (18 entries: 6 normal/sudo lines, 12 failed SSH login lines across 6 unique IPv4/IPv6 addresses):

| Metric | Value |
| :--- | :--- |
| Total log entries parsed | `18` |
| Unique IPs observed | `6` (`192.168.1.15`, `192.168.1.20`, `2001:db8::10`, `45.33.32.156`, `185.220.101.4`, `2001:db8::1`) |
| True Positives (attackers caught) | `3 / 3` (`45.33.32.156`: 5, `185.220.101.4`: 4, `2001:db8::1`: 3 attempts) |
| False Positives (benign IPs flagged) | `0 / 3` (`192.168.1.15`, `192.168.1.20`, `2001:db8::10`) |
| Precision (rule-based, `>= 3`) | `100%` (`3 / 3`) |
| Recall (rule-based, `>= 3`) | `100%` (`3 / 3`) |
| End-to-end CLI runtime | `69.7 ms` (`python3 main.py`, measured via `time.perf_counter()`) |

### Dataset & Environment
- **OS:** Parrot Security 7.5 (echo)
- **Python:** 3.13.5
- **Commands tested:**
  - `python3 main.py` (rule-based dual-stack detection + dry-run blocking, timed at `69.7 ms`)
  - `python3 main.py --ml` (adds `IsolationForest` when `scikit-learn` is installed via `pip install -r requirements.txt`)

> **Disclaimer:** `sample.log` contains **synthetic, simulated SSH log entries** (including reserved `2001:db8::/32` documentation IPv6 addresses) created purely for safe local testing and demonstration—not live production traffic. The `100%` precision and recall numbers reflect this 18-line smoke test in rule-based mode; a larger real-world or labeled synthetic `auth.log` dataset is recommended for evaluating ML (`--ml`) performance and scalability.

```text
=== Log Anomaly Detector ===
Log file : sample.log
Mode     : DRY-RUN (safe simulation)

[1/3] Parsed 18 log entries.

[2/3] Rule-Based Detection (threshold >= 3 failed logins):
  [ALERT] 45.33.32.156 -> 5 failed SSH login attempts (threshold: 3)
  [ALERT] 185.220.101.4 -> 4 failed SSH login attempts (threshold: 3)
  [ALERT] 2001:db8::1 -> 3 failed SSH login attempts (threshold: 3)

[3/3] Firewall Response (3 unique flagged IP(s)):
[DRY-RUN] Would execute: sudo ufw deny from 45.33.32.156 to any
[DRY-RUN] Would execute: sudo ufw deny from 185.220.101.4 to any
[DRY-RUN] Would execute: sudo ufw deny from 2001:db8::1 to any
```

---

## Demo

![Terminal demo on Parrot OS](docs/demo.svg)

---

## Future Improvements
- Add `/64` prefix grouping to catch IPv6 brute-force rotation across the same subnet.
- Add a larger labeled test dataset to measure ML precision/recall.
- Support real-time log tailing (`tail -f` style monitoring).
- Add automated unit tests with `pytest`.
- Export alerts to JSON or CSV for SIEM dashboards.
