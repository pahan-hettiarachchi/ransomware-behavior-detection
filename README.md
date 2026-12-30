# Ransomware Behavior Simulation & Detection

[![tests](https://github.com/YOUR_USERNAME/ransomware-behavior-detection/actions/workflows/tests.yml/badge.svg)](https://github.com/YOUR_USERNAME/ransomware-behavior-detection/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1486%20%7C%20T1490-red)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)
![Purpose](https://img.shields.io/badge/purpose-defensive%20%7C%20educational-informational)

A behavior-based ransomware detector, tested against synthetic process telemetry.

> **Safety:** the simulator only writes log records. It contains no encryption
> and never touches user files or runs the commands named in the logs.

## How it works

```mermaid
flowchart LR
    A[Synthetic event generator] --> B[JSON Lines log]
    B --> C[10-second window per process]
    C --> D[Rules and risk score]
    D -->|score 60 or more| E[Alert with ATT&CK IDs]
```

## Detection rules

| Rule | Trigger | Score | ATT&CK |
|---|---|---|---|
| High-entropy burst | 15+ writes with entropy above 7.5 in 10 s | 30 | T1486 |
| Extension change burst | 15+ extension-changing renames in 10 s | 40 | T1486 |
| Canary touched | A decoy file is written, renamed or deleted | 60 | T1486 |
| Recovery tampering | Command that removes backups or recovery | 50 | T1490 |

## Quick start

```bash
git clone https://github.com/YOUR_USERNAME/ransomware-behavior-detection.git
cd ransomware-behavior-detection
python -m src.simulate fast_ransomware
python -m src.detect data/events.jsonl
python -m src.evaluate
python -m unittest -v
```

## Dashboard

```bash
python -m src.dashboard
```

Open `dashboard.html` in a browser. It shows detection counts, false alarms,
time to detect, files touched before the alert, severity, matched rules with
ATT&CK IDs, activity timelines and suggested response steps.

## Results

| Scenario | Malicious | Alerted | Result |
|---|---|---|---|
| Office editing | No | No | Correct |
| Backup job | No | No | Correct |
| Bulk photo rename | No | No | Correct |
| Fast ransomware | Yes | Yes | Correct |
| Slow ransomware | Yes | No | **Missed** |

These are five hand-written scenarios, so they show how the rules behave and
are not a measure of real-world accuracy.

## Limitations and next steps

- Slow encryption stays under the burst limits. Try longer windows or cumulative counts.
- Events are synthetic. Next, map real Sysmon logs from an isolated lab to this format.
- Entropy alone cannot separate encryption from compression.
- The detector only alerts. It does not stop processes.

## Project layout

```
src/simulate.py    synthetic telemetry
src/detect.py      rules and scoring
src/evaluate.py    scenario comparison
src/dashboard.py   HTML dashboard
tests/             unit tests
```

## License

MIT
