# Ransomware Behavior Simulation & Detection

[![tests](https://github.com/pahan-hettiarachchi/ransomware-behavior-detection/actions/workflows/tests.yml/badge.svg)](https://github.com/pahan-hettiarachchi/ransomware-behavior-detection/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1486%20%7C%20T1490-red)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)
![Purpose](https://img.shields.io/badge/purpose-defensive%20%7C%20educational-informational)

A zero-dependency behavior-based ransomware detector mapped to MITRE ATT&CK (`T1486`, `T1490`), tested against synthetic process telemetry with an offline SOC-style HTML dashboard.

> **Safety:** the simulator only writes log records. It contains no encryption and never touches user files or executes the commands named in the logs.

## How it works

```mermaid
flowchart LR
    A[Synthetic event generator] --> B[JSON Lines log]
    B --> C[10-second sliding window per PID]
    C --> D[Rules and risk score]
    D -->|score 60 or more| E[Alert with ATT&CK IDs]
```

## Demo video 
    https://github.com/user-attachments/assets/2941ab55-c5b1-42cb-a879-5fc0a8ae5579
    
## Screenshots

<table>
  <tr>
    <td width="50%" align="center">
      <img src="screenshots/Screenshot%202026-12-30%20124640.png" alt="Dashboard overview" width="100%" /><br />
      <sub><b>Dashboard Overview</b> — KPIs, scenario summary, and risk score vs. 60-point threshold</sub>
    </td>
    <td width="50%" align="center">
      <img src="screenshots/Screenshot%202026-12-30%20124652.png" alt="Fast ransomware alert card" width="100%" /><br />
      <sub><b>Fast Ransomware (Alert)</b> — detected in 0.61 s with timeline marker, ATT&amp;CK tags, and command evidence</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="screenshots/Screenshot%202026-12-30%20124702.png" alt="Slow ransomware and backup cards" width="100%" /><br />
      <sub><b>Slow Ransomware (Missed) &amp; Backup (Watch)</b> — low-and-slow evasion gap vs. benign high-entropy writes</sub>
    </td>
    <td width="50%" align="center">
      <img src="screenshots/Screenshot%202026-12-30%20124712.png" alt="Office and bulk rename cards" width="100%" /><br />
      <sub><b>Office &amp; Bulk Rename (Clear)</b> — normal baseline activity triggers no rules</sub>
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <img src="screenshots/Screenshot%202026-12-30%20124630.png" alt="Evaluation and unit tests terminal output" width="70%" /><br />
      <sub><b>Evaluation &amp; Unit Tests</b> — <code>src.evaluate</code>, <code>src.dashboard</code>, and passing <code>unittest</code> checks</sub>
    </td>
  </tr>
</table>

## Detection rules & scoring

Events are grouped by process ID (`pid`) and evaluated over a **10-second** sliding window (`WINDOW = 10.0`, `BURST = 15`). An alert fires once a process reaches a cumulative score of **60 or more** (`THRESHOLD = 60`).

| Rule | Trigger | Score | ATT&CK |
|---|---|---:|---|
| `high_entropy_burst` | 15+ `write` events with entropy above `7.5` in 10 s | +30 | [T1486](https://attack.mitre.org/techniques/T1486/) |
| `extension_change_burst` | 15+ extension-changing `rename` events in 10 s | +40 | [T1486](https://attack.mitre.org/techniques/T1486/) |
| `canary_touched` | Decoy file (`_canary` in path) written, renamed, or deleted | +60 | [T1486](https://attack.mitre.org/techniques/T1486/) |
| `recovery_tampering` | Command matches `vssadmin delete shadows`, `wbadmin delete catalog`, or `recoveryenabled no` | +50 | [T1490](https://attack.mitre.org/techniques/T1490/) |

**Severity tiers (dashboard):** `Critical` (100+), `High` (60–99), `Low` (1–59), `None` (0).

## Quick start

**Prerequisites:** Python 3.10+ (standard library only — no `pip install` required).

```bash
git clone [https://github.com/pahan-hettiarachchi/ransomware-behavior-detection.git](https://github.com/pahan-hettiarachchi/ransomware-behavior-detection.git)
cd ransomware-behavior-detection

# Generate synthetic telemetry (writes data/events.jsonl by default)
python -m src.simulate fast_ransomware

# Run the detector against a JSON Lines log
python -m src.detect data/events.jsonl

# Compare all built-in scenarios against ground-truth labels
python -m src.evaluate

# Generate the offline HTML dashboard
python -m src.dashboard

# Run the unit test suite
python -m unittest -v
```

Built-in scenario names for `src.simulate`: `office`, `backup`, `bulk_rename`, `fast_ransomware`, `slow_ransomware` (supports `--out path/to/file.jsonl`).

## Dashboard

```bash
python -m src.dashboard
# Optional custom output path:
python -m src.dashboard --out report.html
```

Open `dashboard.html` in any browser (on PowerShell: `ii dashboard.html`). The dashboard reads directly from `SCENARIOS` in `src/simulate.py` (not `data/events.jsonl`) and runs completely offline:

- **Overview & metrics:** Recall (`1 of 2`), false alarms (`0`), mean time to detect (`0.61 s`), files exposed at alert, and a **Risk Score vs. Threshold** chart with click-to-jump navigation.
- **Interactive triage:** Status filter pills (`All`, `Alert`, `Missed`, `Watch`, `Clear`), live search (scenario, process, PID, rule, command, ATT&CK ID), and sorting by priority, score, event count, or duration.
- **Event timelines:** Stacked color-coded bars per time bucket (normal write, high-entropy write, rename, extension rename, canary touch, command), diamond pins, dashed `Alert @ t` marker, and hover tooltips.
- **Evidence & response:** First-hit timestamps per rule, clickable MITRE ATT&CK chips, copyable observed-command box, suggested response / detection-gap notes, and a collapsible **Inspect telemetry** drawer highlighting the alert-triggering event.
- **Themes & export:** Dark/Light mode toggle (saved in browser `localStorage`) and one-click **Export JSON** (`ransomware-detection-report.json`).

## Event schema (`.jsonl`)

Each line passed to `src.detect` is a JSON object with these fields:

```json
{
  "time": 0.0,
  "pid": 400,
  "process": "unknown.exe",
  "action": "command",
  "path": "",
  "new_path": "",
  "entropy": 0.0,
  "command": "vssadmin delete shadows /all /quiet"
}
```

Supported `action` values used by the rules are `write`, `rename`, `delete`, and `command`.

## Results

| Scenario | Process | Malicious | Alerted | Status | Score | TTD | Files exposed* | Result |
|---|---|---|---|---|---:|---|---:|---|
| `fast_ransomware` | `unknown.exe` | Yes | Yes | Alert | 180 (triggered at 110) | 0.61 s | 6 / 40 | Correct |
| `slow_ransomware` | `unknown.exe` | Yes | No | Missed | 0 | — | 40 | **Missed** |
| `backup` | `backup.exe` | No | No | Watch | 30 | — | 60 | Correct |
| `office` | `editor.exe` | No | No | Clear | 0 | — | 20 | Correct |
| `bulk_rename` | `photos.exe` | No | No | Clear | 0 | — | 40 | Correct |

*\*Files touched up to the alert, or across the full run when no alert fired.*

These are five hand-written scenarios demonstrating rule behavior and a known evasion gap — not a measure of real-world detection accuracy.

## Limitations and next steps

- **Slow encryption evasion:** stays under the 15-event / 10 s burst limits; add longer sliding windows or cumulative per-process rate rules.
- **Synthetic telemetry:** map real Windows Sysmon logs (from an isolated lab) into the `.jsonl` event schema.
- **Entropy false positives:** high entropy alone cannot distinguish encryption from compression (`backup.exe` triggers `high_entropy_burst` as `Watch`).
- **Alert-only scope:** the detector logs and visualizes alerts; it does not isolate hosts or terminate processes.

## Project layout

```text
ransomware-behavior-detection/
├── .github/workflows/tests.yml   CI test workflow
├── data/                         generated JSONL telemetry logs
├── screenshots/                  dashboard & terminal screenshots
├── src/
│   ├── __init__.py
│   ├── simulate.py               synthetic telemetry generator
│   ├── detect.py                 sliding-window rules and scoring
│   ├── evaluate.py               scenario comparison script
│   └── dashboard.py              self-contained HTML dashboard builder
├── tests/
│   ├── test_detect.py            detector unit tests
│   └── test_dashboard.py         dashboard unit tests
├── dashboard.html                generated offline report
├── LICENSE                       MIT license
└── README.md
```

## License

MIT
