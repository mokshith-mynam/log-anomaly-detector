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

> **Safety Note:** `blocker.py` defaults to `dry_run=True`, validates every IP using Python's `ipaddress` module, passes arguments as a list (`shell=False`) to prevent command injection, and protects loopback addresses (`127.0.0.1`, `::1`).

---

## Sample Detection Results (`sample.log`)

From a test run on `sample.log` (14 entries: 5 normal/sudo lines, 9 failed SSH login lines across 4 unique IPs):

| Metric | Value |
| :--- | :--- |
| Total log entries parsed | `14` |
| Unique IPs observed | `4` (`192.168.1.15`, `192.168.1.20`, `45.33.32.156`, `185.220.101.4`) |
| True Positives (attackers caught) | `2 / 2` (`45.33.32.156`: 5 attempts, `185.220.101.4`: 4 attempts) |
| False Positives (local IPs flagged) | `0 / 2` (`192.168.1.15`, `192.168.1.20`) |
| Precision (rule-based, `>= 3`) | `100%` (`2 / 2`) |
| Recall (rule-based, `>= 3`) | `100%` (`2 / 2`) |
| End-to-end CLI runtime | `~83 ms` (`python3 main.py`, measured via `time.perf_counter()`) |

### Dataset & Environment
- **OS:** Parrot Security 7.5 (echo)
- **Python:** 3.13.5
- **Commands tested:**
  - `python3 main.py` (rule-based detection + dry-run blocking, timed at `83.2 ms`)
  - `python3 main.py --ml` (adds `IsolationForest` when `scikit-learn` is installed via `pip install -r requirements.txt`)

> **Disclaimer:** `sample.log` contains **synthetic, simulated SSH log entries** created purely for safe local testing and demonstration—not live production traffic. The `100%` precision and recall numbers reflect this 14-line smoke test in rule-based mode; a larger real-world or labeled synthetic `auth.log` dataset is recommended for evaluating ML (`--ml`) performance and scalability.

```text
=== Log Anomaly Detector ===
Log file : /home/mokshith/Dev/log-anomaly-detector/sample.log
Mode     : DRY-RUN (safe simulation)

[1/3] Parsed 14 log entries.

[2/3] Rule-Based Detection (threshold >= 3 failed logins):
  [ALERT] 45.33.32.156 -> 5 failed SSH login attempts (threshold: 3)
  [ALERT] 185.220.101.4 -> 4 failed SSH login attempts (threshold: 3)

[3/3] Firewall Response (2 unique flagged IP(s)):
[DRY-RUN] Would execute: sudo ufw deny from 45.33.32.156 to any
[DRY-RUN] Would execute: sudo ufw deny from 185.220.101.4 to any
```

---

## Demo Screenshot / GIF

<!-- Once you capture your screenshot or GIF, save it in docs/demo.png (or docs/demo.gif) and uncomment one of the lines below: -->
<!-- ![Terminal demo on Parrot OS](docs/demo.png) -->
<!-- ![Terminal demo GIF on Parrot OS](docs/demo.gif) -->

### How to Capture a Terminal Demo on Parrot OS

**Option A: Screenshot (`flameshot` or `scrot`)**
1. Clear your terminal and run `python3 main.py --ml`.
2. Take a screenshot and save it to `docs/demo.png`.
3. Uncomment `![Terminal demo on Parrot OS](docs/demo.png)` above.

**Option B: Animated GIF (`asciinema` + `agg`)**
1. Record your terminal session:
   ```bash
   mkdir -p docs
   asciinema rec docs/demo.cast
   # Inside the recording, run: python3 main.py --ml
   # Then press Ctrl+D to stop
   ```
2. Convert `docs/demo.cast` to a GIF using [agg](https://github.com/asciinema/agg):
   ```bash
   agg docs/demo.cast docs/demo.gif
   ```
3. Uncomment `![Terminal demo GIF on Parrot OS](docs/demo.gif)` above.

---

## Future Improvements
- Add a larger labeled test dataset to measure ML precision/recall.
- Support real-time log tailing (`tail -f` style monitoring).
- Add automated unit tests with `pytest`.
- Export alerts to JSON or CSV for SIEM dashboards.
