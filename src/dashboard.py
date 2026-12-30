"""Build a self-contained HTML dashboard from the synthetic scenarios."""
import argparse
import json
import os
from collections import deque
from html import escape

from src.detect import BURST, RULES, THRESHOLD, WINDOW, detect, matches
from src.simulate import SCENARIOS, generate

ACTIONS = {
    "canary_touched": "Isolate the host and preserve memory before shutting anything down.",
    "recovery_tampering": "Check that backups and shadow copies still exist. Protect offline backups.",
    "extension_change_burst": "List renamed files and identify the responsible process and user.",
    "high_entropy_burst": "Confirm whether the process is an approved backup or compression tool.",
}

RULE_DESC = {
    "high_entropy_burst": f"{BURST}+ writes with entropy > 7.5 in {WINDOW:.0f} s",
    "extension_change_burst": f"{BURST}+ extension-changing renames in {WINDOW:.0f} s",
    "canary_touched": "Decoy file (_canary) written, renamed, or deleted",
    "recovery_tampering": "Command removes backups or disables recovery",
}

EVENT_LABELS = {
    "canary": "Canary event",
    "command": "Command",
    "ext_rename": "Ext. rename",
    "rename": "Rename",
    "high_ent": "High-entropy write",
    "write": "Write",
    "other": "Other",
}

STATUS_ORDER = {"Alert": 0, "Missed": 1, "False alarm": 2, "Watch": 3, "Clear": 4}

CSS = """
:root, [data-theme="dark"] {
  --bg: #0b101b;
  --bg-glow-1: rgba(59, 130, 246, 0.10);
  --bg-glow-2: rgba(239, 68, 68, 0.06);
  --surface: #121a2a;
  --surface-2: #0e1523;
  --surface-hover: #172136;
  --border: #233047;
  --border-strong: #324361;
  --text: #eef2f8;
  --text-2: #9eb0c9;
  --text-3: #6e819d;
  --accent: #3b82f6;
  --accent-soft: rgba(59, 130, 246, 0.14);

  --alert: #ef4444;
  --alert-text: #fca5a5;
  --alert-bg: rgba(239, 68, 68, 0.14);
  --alert-bd: rgba(239, 68, 68, 0.36);

  --missed: #f59e0b;
  --missed-text: #fcd34d;
  --missed-bg: rgba(245, 158, 11, 0.14);
  --missed-bd: rgba(245, 158, 11, 0.36);

  --false: #fb7185;
  --false-text: #fda4af;
  --false-bg: rgba(251, 113, 133, 0.15);
  --false-bd: rgba(251, 113, 133, 0.38);

  --watch: #38bdf8;
  --watch-text: #7dd3fc;
  --watch-bg: rgba(56, 189, 248, 0.12);
  --watch-bd: rgba(56, 189, 248, 0.32);

  --clear: #10b981;
  --clear-text: #6ee7b7;
  --clear-bg: rgba(16, 185, 129, 0.12);
  --clear-bd: rgba(16, 185, 129, 0.32);

  --seg-write: #3b82f6;
  --seg-high: #f59e0b;
  --seg-rename: #14b8a6;
  --seg-ext: #ef4444;
  --seg-canary: #fb7185;
  --seg-cmd: #a78bfa;
  --seg-other: #64748b;

  --shadow: 0 10px 30px rgba(0, 0, 0, 0.32);
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  --sans: Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}

[data-theme="light"] {
  --bg: #f3f6fb;
  --bg-glow-1: rgba(59, 130, 246, 0.08);
  --bg-glow-2: rgba(239, 68, 68, 0.04);
  --surface: #ffffff;
  --surface-2: #f8fafc;
  --surface-hover: #f1f5f9;
  --border: #dfe6f0;
  --border-strong: #c5d0e0;
  --text: #0f172a;
  --text-2: #475569;
  --text-3: #64748b;
  --accent: #2563eb;
  --accent-soft: rgba(37, 99, 235, 0.10);

  --alert: #dc2626;
  --alert-text: #b91c1c;
  --alert-bg: #fef2f2;
  --alert-bd: #fecaca;

  --missed: #d97706;
  --missed-text: #b45309;
  --missed-bg: #fffbeb;
  --missed-bd: #fde68a;

  --false: #e11d48;
  --false-text: #be123c;
  --false-bg: #fff1f2;
  --false-bd: #fecdd3;

  --watch: #0284c7;
  --watch-text: #0369a1;
  --watch-bg: #f0f9ff;
  --watch-bd: #bae6fd;

  --clear: #059669;
  --clear-text: #047857;
  --clear-bg: #ecfdf5;
  --clear-bd: #a7f3d0;

  --seg-write: #2563eb;
  --seg-high: #d97706;
  --seg-rename: #0d9488;
  --seg-ext: #dc2626;
  --seg-canary: #e11d48;
  --seg-cmd: #7c3aed;
  --seg-other: #64748b;

  --shadow: 0 6px 20px rgba(15, 23, 42, 0.06);
}

* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  font: 14px/1.5 var(--sans);
  color: var(--text);
  background:
    radial-gradient(900px 420px at 12% -10%, var(--bg-glow-1), transparent 65%),
    radial-gradient(700px 360px at 92% -10%, var(--bg-glow-2), transparent 65%),
    var(--bg);
  min-height: 100vh;
}

.wrap {
  max-width: 1240px;
  margin: 0 auto;
  padding: 24px 20px 48px;
}

/* Header */
.topbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  margin-bottom: 18px;
}
.brand {
  display: flex;
  gap: 14px;
  align-items: center;
}
.brand-icon {
  width: 44px;
  height: 44px;
  border-radius: 12px;
  display: grid;
  place-items: center;
  background: linear-gradient(135deg, rgba(239, 68, 68, 0.2), rgba(59, 130, 246, 0.2));
  border: 1px solid var(--border-strong);
  color: var(--alert);
  flex-shrink: 0;
}
.brand h1 {
  margin: 0;
  font-size: 22px;
  letter-spacing: -0.02em;
  line-height: 1.2;
}
.subtitle {
  margin: 3px 0 0;
  color: var(--text-2);
  font-size: 13px;
}
.top-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.btn {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 8px 13px;
  border-radius: 9px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text);
  font: 500 12.5px var(--sans);
  cursor: pointer;
  transition: border-color 0.15s, background 0.15s, transform 0.1s;
}
.btn:hover { border-color: var(--border-strong); background: var(--surface-hover); }
.btn:active { transform: translateY(1px); }

.meta-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 18px;
}
.meta-pill {
  font: 500 11.5px var(--mono);
  color: var(--text-2);
  background: var(--surface);
  border: 1px solid var(--border);
  padding: 4px 10px;
  border-radius: 999px;
}
.meta-pill strong {
  color: var(--text);
  font-weight: 600;
}

/* KPI Grid */
.kpis {
  display: grid;
  gap: 14px;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  margin-bottom: 16px;
}
.kpi {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 16px 18px;
  box-shadow: var(--shadow);
  position: relative;
  overflow: hidden;
}
.kpi::before {
  content: "";
  position: absolute;
  top: 0; left: 0; right: 0;
  height: 3px;
  background: var(--kpi-accent, var(--accent));
}
.kpi-label {
  font-size: 12px;
  font-weight: 500;
  color: var(--text-2);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.kpi-val {
  display: flex;
  align-items: baseline;
  gap: 8px;
  margin: 6px 0 4px;
  font-size: 28px;
  font-weight: 700;
  letter-spacing: -0.02em;
  line-height: 1.1;
}
.kpi-sub {
  font-size: 12px;
  color: var(--text-3);
}
.kpi-bar {
  margin-top: 10px;
  height: 5px;
  border-radius: 999px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  overflow: hidden;
}
.kpi-bar > span {
  display: block;
  height: 100%;
  background: var(--kpi-accent, var(--accent));
  border-radius: 999px;
}

/* Overview 2-column */
.overview {
  display: grid;
  gap: 14px;
  grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr);
  margin-bottom: 22px;
}
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 16px 18px;
  box-shadow: var(--shadow);
  min-width: 0;
}
.panel-head {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 10px;
  margin-bottom: 12px;
}
.panel-title {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  letter-spacing: -0.01em;
}
.panel-note {
  font-size: 11.5px;
  color: var(--text-3);
}

/* Tables */
.table-wrap { overflow-x: auto; }
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12.5px;
}
th {
  text-align: left;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-3);
  padding: 7px 8px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}
td {
  padding: 9px 8px;
  border-bottom: 1px solid var(--border);
  vertical-align: middle;
}
tbody tr:last-child td { border-bottom: none; }
.summary-row {
  cursor: pointer;
  transition: background 0.12s;
}
.summary-row:hover { background: var(--surface-hover); }
.mono { font-family: var(--mono); }
.right { text-align: right; }

/* Status & Severity Pills */
.badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 600;
  border: 1px solid transparent;
  white-space: nowrap;
}
.badge::before {
  content: "";
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
}
.st-alert { color: var(--alert-text); background: var(--alert-bg); border-color: var(--alert-bd); }
.st-missed { color: var(--missed-text); background: var(--missed-bg); border-color: var(--missed-bd); }
.st-false-alarm { color: var(--false-text); background: var(--false-bg); border-color: var(--false-bd); }
.st-watch { color: var(--watch-text); background: var(--watch-bg); border-color: var(--watch-bd); }
.st-clear { color: var(--clear-text); background: var(--clear-bg); border-color: var(--clear-bd); }

.sev {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 600;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text-2);
}
.sev-Critical { color: var(--alert-text); background: var(--alert-bg); border-color: var(--alert-bd); }
.sev-High { color: var(--missed-text); background: var(--missed-bg); border-color: var(--missed-bd); }
.sev-Low { color: var(--watch-text); background: var(--watch-bg); border-color: var(--watch-bd); }

.mitre-chip {
  display: inline-block;
  padding: 1px 7px;
  border-radius: 5px;
  font: 600 11px var(--mono);
  color: var(--watch-text);
  background: var(--watch-bg);
  border: 1px solid var(--watch-bd);
  text-decoration: none;
}
.mitre-chip:hover { filter: brightness(1.15); }

/* Score vs Threshold Chart */
.score-chart {
  position: relative;
  display: grid;
  gap: 10px;
  padding-top: 16px;
}
.score-row {
  display: grid;
  grid-template-columns: 122px 1fr 38px;
  align-items: center;
  gap: 10px;
  cursor: pointer;
}
.score-row:hover .score-name { color: var(--accent); }
.score-name {
  font: 500 12px var(--mono);
  color: var(--text-2);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.score-track {
  position: relative;
  height: 16px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 6px;
  overflow: visible;
}
.score-fill {
  height: 100%;
  border-radius: 5px;
  transition: width 0.35s ease;
}
.score-fill.st-alert { background: var(--alert); border: none; }
.score-fill.st-missed { background: var(--missed); border: none; }
.score-fill.st-false-alarm { background: var(--false); border: none; }
.score-fill.st-watch { background: var(--watch); border: none; }
.score-fill.st-clear { background: var(--clear); border: none; }
.score-thresh {
  position: absolute;
  top: -5px;
  bottom: -5px;
  width: 0;
  border-left: 1.5px dashed var(--missed);
  pointer-events: none;
}
.score-thresh-label {
  position: absolute;
  top: -18px;
  transform: translateX(-50%);
  font: 600 10px var(--mono);
  color: var(--missed-text);
  white-space: nowrap;
}
.score-num {
  font: 600 12px var(--mono);
  text-align: right;
  color: var(--text);
}

/* Rules Matrix inside right column */
.rules-grid {
  display: grid;
  gap: 8px;
  margin-top: 14px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
}
.rule-item {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 7px 10px;
  font-size: 12px;
}
.rule-item .desc {
  color: var(--text-3);
  font-size: 11px;
  margin-top: 1px;
}
.rule-pts {
  font: 700 12px var(--mono);
  color: var(--text);
  margin-right: 6px;
}

/* Controls & Legend */
.controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}
.filters {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.pill-btn {
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text-2);
  padding: 6px 12px;
  border-radius: 999px;
  font: 500 12px var(--sans);
  cursor: pointer;
  transition: all 0.14s;
}
.pill-btn:hover { border-color: var(--border-strong); color: var(--text); }
.pill-btn.active {
  background: var(--accent-soft);
  border-color: var(--accent);
  color: var(--text);
  font-weight: 600;
}
.pill-count {
  font-family: var(--mono);
  font-size: 11px;
  opacity: 0.78;
  margin-left: 4px;
}
.search-sort {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}
.input, .select {
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 9px;
  padding: 7px 11px;
  font: 12.5px var(--sans);
  outline: none;
}
.input { min-width: 240px; }
.input:focus, .select:focus { border-color: var(--accent); }

.legend {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  align-items: center;
  font-size: 11.5px;
  color: var(--text-2);
  margin-bottom: 14px;
  padding: 8px 12px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
}
.lg-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.lg-swatch {
  width: 10px;
  height: 10px;
  border-radius: 3px;
  display: inline-block;
}
.lg-pin {
  width: 8px;
  height: 8px;
  transform: rotate(45deg);
  display: inline-block;
}
.lg-line {
  width: 14px;
  height: 0;
  border-top: 2px dashed var(--alert);
  display: inline-block;
}

/* Scenario Cards */
.cards {
  display: grid;
  gap: 16px;
  grid-template-columns: repeat(auto-fit, minmax(460px, 1fr));
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 18px 20px;
  box-shadow: var(--shadow);
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
  border-left-width: 3px;
  transition: border-color 0.2s, box-shadow 0.2s;
}
.card.card-alert { border-left-color: var(--alert); }
.card.card-missed { border-left-color: var(--missed); }
.card.card-false-alarm { border-left-color: var(--false); }
.card.card-watch { border-left-color: var(--watch); }
.card.card-clear { border-left-color: var(--clear); }
.cards:not(.is-filtered) .card.featured { grid-column: 1 / -1; }
.card.pulse {
  box-shadow: 0 0 0 2px var(--accent), var(--shadow);
}
.card[hidden] { display: none; }

.card-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
}
.card-title-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.card-title {
  margin: 0;
  font: 700 17px var(--mono);
  letter-spacing: -0.02em;
}
.card-proc {
  margin: 4px 0 0;
  font-size: 12.5px;
  color: var(--text-2);
}
.card-proc code {
  font-family: var(--mono);
  color: var(--text);
  background: var(--surface-2);
  padding: 1px 6px;
  border-radius: 5px;
  border: 1px solid var(--border);
}
.score-box {
  text-align: right;
  min-width: 110px;
}
.score-big {
  font: 700 24px/1 var(--mono);
  color: var(--text);
}
.score-cap {
  font-size: 11px;
  color: var(--text-3);
  margin-top: 3px;
}
.mini-bar {
  margin-top: 5px;
  height: 4px;
  border-radius: 999px;
  background: var(--surface-2);
  overflow: hidden;
  border: 1px solid var(--border);
}
.mini-bar span {
  display: block;
  height: 100%;
  border-radius: 999px;
}

/* Telemetry Mini-Stats */
.stats-row {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 8px;
}
.stat {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 9px;
  padding: 8px;
  min-width: 0;
}
.stat small {
  display: block;
  font-size: 10px;
  color: var(--text-3);
  text-transform: uppercase;
  letter-spacing: 0.02em;
}
.stat b {
  display: block;
  margin-top: 2px;
  font: 600 13px var(--mono);
  color: var(--text);
}
.stat b.warn { color: var(--missed-text); }
.stat b.crit { color: var(--alert-text); }

/* Responsive Stacked Timeline */
.tl-box {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 12px 8px;
}
.tl-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 11px;
  color: var(--text-3);
  margin-bottom: 26px;
}
.tl-chart {
  position: relative;
  display: flex;
  align-items: flex-end;
  gap: 3px;
  height: 82px;
  padding-top: 14px;
  border-bottom: 1px solid var(--border);
}
.tl-col {
  flex: 1;
  height: 100%;
  display: flex;
  flex-direction: column;
  justify-content: flex-end;
  position: relative;
  cursor: crosshair;
  border-radius: 3px 3px 0 0;
  transition: background 0.1s;
}
.tl-col:hover { background: rgba(148, 163, 184, 0.12); }
.tl-seg {
  display: block;
  width: 100%;
  min-height: 2px;
}
.tl-seg:first-of-type { border-radius: 2px 2px 0 0; }
.seg-write { background: var(--seg-write); }
.seg-high_ent { background: var(--seg-high); }
.seg-rename { background: var(--seg-rename); }
.seg-ext_rename { background: var(--seg-ext); }
.seg-canary { background: var(--seg-canary); }
.seg-command { background: var(--seg-cmd); }
.seg-other { background: var(--seg-other); }

.tl-pins {
  position: absolute;
  top: -12px;
  left: 50%;
  transform: translateX(-50%);
  display: flex;
  gap: 2px;
}
.tl-pin {
  width: 6px;
  height: 6px;
  transform: rotate(45deg);
  display: block;
}
.pin-canary { background: var(--seg-canary); box-shadow: 0 0 6px var(--seg-canary); }
.pin-cmd { background: var(--seg-cmd); box-shadow: 0 0 6px var(--seg-cmd); }

.tl-alert-line {
  position: absolute;
  top: -4px;
  bottom: 0;
  border-left: 2px dashed var(--alert);
  pointer-events: none;
  z-index: 3;
}
.tl-alert-tag {
  position: absolute;
  top: -16px;
  left: 0;
  transform: translateX(-50%);
  background: var(--alert);
  color: #fff;
  font: 600 9.5px var(--mono);
  padding: 1px 5px;
  border-radius: 4px;
  white-space: nowrap;
}
.tl-alert-line.edge-left .tl-alert-tag { transform: translateX(0); }
.tl-alert-line.edge-right .tl-alert-tag { transform: translateX(-100%); }

.tl-axis {
  display: flex;
  justify-content: space-between;
  font: 10.5px var(--mono);
  color: var(--text-3);
  margin-top: 5px;
}

/* Split body for featured card */
.card-body {
  display: grid;
  gap: 14px;
}
.card.featured .card-body {
  grid-template-columns: minmax(0, 1.15fr) minmax(0, 1fr);
  align-items: start;
}
.sub-h {
  margin: 0 0 6px;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-3);
}

/* Command callout */
.cmd-box {
  background: #070b12;
  color: #e2e8f0;
  border: 1px solid #2b3a55;
  border-radius: 9px;
  padding: 9px 11px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  font: 12px var(--mono);
}
[data-theme="light"] .cmd-box {
  background: #0f172a;
  color: #f1f5f9;
  border-color: #1e293b;
}
.cmd-box code { word-break: break-all; }
.copy-btn {
  background: rgba(255, 255, 255, 0.1);
  color: #e2e8f0;
  border: 1px solid rgba(255, 255, 255, 0.16);
  border-radius: 6px;
  padding: 3px 8px;
  font: 500 11px var(--sans);
  cursor: pointer;
  flex-shrink: 0;
}
.copy-btn:hover { background: rgba(255, 255, 255, 0.2); }

/* Response callout */
.resp-box {
  border-radius: 9px;
  padding: 10px 12px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-left: 3px solid var(--accent);
}
.resp-box.resp-alert { border-left-color: var(--alert); background: var(--alert-bg); border-color: var(--alert-bd); }
.resp-box.resp-missed { border-left-color: var(--missed); background: var(--missed-bg); border-color: var(--missed-bd); }
.resp-box.resp-watch { border-left-color: var(--watch); background: var(--watch-bg); border-color: var(--watch-bd); }
.resp-box ul {
  margin: 0;
  padding-left: 17px;
  font-size: 12.5px;
  color: var(--text);
}
.resp-box li + li { margin-top: 4px; }

/* Event Inspector */
details.inspector {
  border-top: 1px solid var(--border);
  padding-top: 10px;
}
details.inspector summary {
  cursor: pointer;
  font-size: 12px;
  font-weight: 600;
  color: var(--text-2);
  user-select: none;
  list-style: none;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
details.inspector summary::-webkit-details-marker { display: none; }
details.inspector summary::before {
  content: "▸";
  display: inline-block;
  transition: transform 0.15s;
}
details.inspector[open] summary::before { transform: rotate(90deg); }
details.inspector summary:hover { color: var(--text); }
.inspector .table-wrap { margin-top: 8px; }
.inspector td { font: 11.5px var(--mono); padding: 5px 6px; }
.ev-alert-row { background: var(--alert-bg); }
.ev-tag {
  font: 600 10px var(--mono);
  padding: 1px 5px;
  border-radius: 4px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text-2);
}
.ev-tag.hit { background: var(--alert); color: #fff; border-color: var(--alert); }

/* Empty state & Tooltip & Footer */
.empty-state {
  display: none;
  text-align: center;
  padding: 36px 20px;
  background: var(--surface);
  border: 1px dashed var(--border-strong);
  border-radius: 14px;
  color: var(--text-2);
}
#tip {
  position: fixed;
  z-index: 9999;
  pointer-events: none;
  opacity: 0;
  background: #0f172a;
  color: #f8fafc;
  border: 1px solid #334155;
  border-radius: 8px;
  padding: 7px 10px;
  font: 11.5px/1.4 var(--mono);
  box-shadow: 0 8px 24px rgba(0, 0, 0, 0.45);
  max-width: 280px;
  transition: opacity 0.08s;
}
footer {
  margin-top: 28px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
  color: var(--text-3);
}

@media (max-width: 960px) {
  .overview { grid-template-columns: 1fr; }
  .card.featured .card-body { grid-template-columns: 1fr; }
}
@media (max-width: 600px) {
  .wrap { padding: 16px 12px 36px; }
  .cards { grid-template-columns: 1fr; }
  .stats-row { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .input { min-width: 100%; }
  .score-row { grid-template-columns: 98px 1fr 34px; }
}
"""

JS = """
(() => {
  const root = document.documentElement;
  const themeBtn = document.getElementById("theme-toggle");
  const themeLabel = document.getElementById("theme-label");
  const sun = document.getElementById("ico-sun");
  const moon = document.getElementById("ico-moon");

  function setTheme(theme) {
    root.dataset.theme = theme;
    try { localStorage.setItem("rbd-theme", theme); } catch (_) {}
    const isDark = theme === "dark";
    themeLabel.textContent = isDark ? "Light mode" : "Dark mode";
    sun.style.display = isDark ? "inline" : "none";
    moon.style.display = isDark ? "none" : "inline";
  }

  let saved = "dark";
  try { saved = localStorage.getItem("rbd-theme") || "dark"; } catch (_) {}
  setTheme(saved === "light" ? "light" : "dark");

  themeBtn.addEventListener("click", () => {
    setTheme(root.dataset.theme === "dark" ? "light" : "dark");
  });

  // Export JSON
  document.getElementById("export-json").addEventListener("click", () => {
    const raw = document.getElementById("report-data").textContent;
    const blob = new Blob([raw], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "ransomware-detection-report.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  // Filtering, searching, sorting
  const grid = document.getElementById("cards-grid");
  const cards = Array.from(grid.querySelectorAll(".card"));
  const pills = Array.from(document.querySelectorAll(".pill-btn"));
  const search = document.getElementById("search-box");
  const sortSel = document.getElementById("sort-box");
  const empty = document.getElementById("empty-state");
  let activeFilter = "all";

  function applyFilters() {
    const q = search.value.trim().toLowerCase();
    let visible = 0;
    cards.forEach((c) => {
      const st = c.dataset.status;
      const hay = c.dataset.search || "";
      const matchStatus = activeFilter === "all" || st === activeFilter;
      const matchQuery = !q || hay.includes(q);
      const show = matchStatus && matchQuery;
      c.hidden = !show;
      if (show) visible++;
    });
    const isFiltered = activeFilter !== "all" || q !== "" || sortSel.value !== "default";
    grid.classList.toggle("is-filtered", isFiltered);
    empty.style.display = visible === 0 ? "block" : "none";
  }

  function applySort() {
    const mode = sortSel.value;
    const sorted = [...cards].sort((a, b) => {
      if (mode === "score-desc") return Number(b.dataset.score) - Number(a.dataset.score) || Number(a.dataset.order) - Number(b.dataset.order);
      if (mode === "events-desc") return Number(b.dataset.events) - Number(a.dataset.events);
      if (mode === "duration-desc") return Number(b.dataset.duration) - Number(a.dataset.duration);
      return Number(a.dataset.order) - Number(b.dataset.order);
    });
    sorted.forEach((c) => grid.appendChild(c));
    applyFilters();
  }

  pills.forEach((p) => {
    p.addEventListener("click", () => {
      pills.forEach((x) => x.classList.remove("active"));
      p.classList.add("active");
      activeFilter = p.dataset.filter;
      applyFilters();
    });
  });
  search.addEventListener("input", applyFilters);
  sortSel.addEventListener("change", applySort);

  // Jump from summary rows & score bars to card
  document.querySelectorAll("[data-jump]").forEach((el) => {
    el.addEventListener("click", () => {
      const id = el.dataset.jump;
      const target = document.getElementById(id);
      if (!target) return;
      if (target.hidden) {
        activeFilter = "all";
        search.value = "";
        pills.forEach((x) => x.classList.toggle("active", x.dataset.filter === "all"));
        applyFilters();
      }
      target.scrollIntoView({ behavior: "smooth", block: "center" });
      target.classList.remove("pulse");
      void target.offsetWidth;
      target.classList.add("pulse");
      setTimeout(() => target.classList.remove("pulse"), 1400);
    });
  });

  // Copy command buttons
  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const text = btn.dataset.cmd || "";
      try {
        await navigator.clipboard.writeText(text);
      } catch (_) {
        const ta = document.createElement("textarea");
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.remove();
      }
      const prev = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => { btn.textContent = prev; }, 1200);
    });
  });

  // Timeline hover tooltip
  const tip = document.getElementById("tip");
  function showTip(el, ev) {
    tip.textContent = el.dataset.tip || "";
    tip.style.opacity = "1";
    const pad = 12;
    let x = ev.clientX + 14;
    let y = ev.clientY - 12;
    const rect = tip.getBoundingClientRect();
    if (x + rect.width + pad > window.innerWidth) x = ev.clientX - rect.width - 14;
    if (y + rect.height + pad > window.innerHeight) y = window.innerHeight - rect.height - pad;
    if (y < pad) y = pad;
    tip.style.left = x + "px";
    tip.style.top = y + "px";
  }
  document.querySelectorAll(".tl-col").forEach((col) => {
    col.addEventListener("mouseenter", (e) => showTip(col, e));
    col.addEventListener("mousemove", (e) => showTip(col, e));
    col.addEventListener("mouseleave", () => { tip.style.opacity = "0"; });
  });
})();
"""


def _status_slug(status):
    return status.lower().replace(" ", "-")


def _is_ext_change(e):
    return (
        e["action"] == "rename"
        and os.path.splitext(e["path"])[1] != os.path.splitext(e["new_path"])[1]
    )


def _is_canary(e):
    return e["action"] in ("write", "rename", "delete") and "_canary" in e["path"]


def _classify_event(e):
    if _is_canary(e):
        return "canary"
    if e["action"] == "command" or e["command"]:
        return "command"
    if _is_ext_change(e):
        return "ext_rename"
    if e["action"] == "rename":
        return "rename"
    if e["action"] == "write" and e["entropy"] > 7.5:
        return "high_ent"
    if e["action"] == "write":
        return "write"
    return "other"


def _mitre_chip(tech_id):
    safe = escape(tech_id, quote=True)
    return (
        f'<a class="mitre-chip" href="https://attack.mitre.org/techniques/{safe}/" '
        f'target="_blank" rel="noopener noreferrer" title="View MITRE ATT&amp;CK {safe}">{safe}</a>'
    )


def all_rules(events):
    """Every rule that matched at any point, including after the first alert."""
    window, found = deque(), set()
    for e in events:
        window.append(e)
        while e["time"] - window[0]["time"] > WINDOW:
            window.popleft()
        found |= matches(window, e)
    return found


def _rule_first_times(events):
    """Return {rule_name: first_relative_seconds} across the run."""
    if not events:
        return {}
    t0 = events[0]["time"]
    window, first = deque(), {}
    for e in events:
        window.append(e)
        while e["time"] - window[0]["time"] > WINDOW:
            window.popleft()
        for rule in matches(window, e):
            if rule not in first:
                first[rule] = e["time"] - t0
    return first


def files_touched(events, until):
    return len({e["path"] for e in events if e["path"] and e["time"] <= until})


def analyse(name):
    events = sorted(generate(name), key=lambda e: e["time"])
    alerts = detect(events)
    alert = alerts[0] if alerts else None
    rules = all_rules(events)
    score = sum(RULES[r][0] for r in rules)
    malicious = SCENARIOS[name][1]
    if alert:
        status = "Alert" if malicious else "False alarm"
    else:
        status = "Missed" if malicious else ("Watch" if rules else "Clear")

    t0 = events[0]["time"] if events else 0.0
    duration = (events[-1]["time"] - t0) if events else 0.0
    proc_label = f"{events[0]['process']} (PID {events[0]['pid']})" if events else "unknown"
    total_files = files_touched(events, float("inf"))
    high_ent_writes = sum(1 for e in events if e["action"] == "write" and e["entropy"] > 7.5)
    ext_changes = sum(1 for e in events if _is_ext_change(e))
    canary_hits = sum(1 for e in events if _is_canary(e))
    peak_entropy = max((e["entropy"] for e in events), default=0.0)
    commands = [e["command"] for e in events if e["command"]]
    mitre = sorted({RULES[r][1] for r in rules})

    return {
        "name": name,
        "events": events,
        "rules": rules,
        "rule_times": _rule_first_times(events),
        "score": score,
        "alert_score": alert["score"] if alert else 0,
        "alert_time_abs": alert["time"] if alert else None,
        "status": status,
        "malicious": malicious,
        "process": proc_label,
        "proc_name": events[0]["process"] if events else "unknown",
        "pid": events[0]["pid"] if events else 0,
        "duration": duration,
        "detect_time": (alert["time"] - t0) if alert else None,
        "exposed": files_touched(events, alert["time"] if alert else float("inf")),
        "total_files": total_files,
        "high_ent_writes": high_ent_writes,
        "ext_changes": ext_changes,
        "canary_hits": canary_hits,
        "peak_entropy": peak_entropy,
        "commands": commands,
        "mitre": mitre,
    }


def severity(score):
    if score >= 100:
        return "Critical"
    if score >= THRESHOLD:
        return "High"
    return "Low" if score else "None"


def timeline(r, buckets=40):
    events = r["events"]
    if not events:
        return '<div class="tl-box"><small>No events recorded.</small></div>'

    t0 = events[0]["time"]
    duration = r["duration"]
    span = duration if duration > 0 else 1.0
    cols = [{} for _ in range(buckets)]

    for e in events:
        rel = e["time"] - t0
        idx = min(int(rel / span * buckets), buckets - 1)
        kind = _classify_event(e)
        cols[idx][kind] = cols[idx].get(kind, 0) + 1

    totals = [sum(c.values()) for c in cols]
    top = max(totals) or 1
    seg_order = ("canary", "command", "ext_rename", "high_ent", "rename", "write", "other")

    col_html = []
    for i, c in enumerate(cols):
        total = totals[i]
        b_start = i / buckets * duration
        b_end = (i + 1) / buckets * duration
        if total:
            details = ", ".join(f"{EVENT_LABELS[k]}: {c[k]}" for k in seg_order if k in c)
            tip = f"{b_start:.1f}–{b_end:.1f} s | {total} event{'s' if total != 1 else ''} | {details}"
        else:
            tip = f"{b_start:.1f}–{b_end:.1f} s | 0 events"

        segs = "".join(
            f'<span class="tl-seg seg-{k}" style="height:{c[k] / top * 100:.2f}%"></span>'
            for k in seg_order if k in c
        )
        pins = ""
        if c.get("canary") or c.get("command"):
            pin_dots = ""
            if c.get("canary"):
                pin_dots += '<span class="tl-pin pin-canary"></span>'
            if c.get("command"):
                pin_dots += '<span class="tl-pin pin-cmd"></span>'
            pins = f'<span class="tl-pins">{pin_dots}</span>'

        col_html.append(
            f'<div class="tl-col" data-tip="{escape(tip, quote=True)}">{pins}{segs}</div>'
        )

    alert_marker = ""
    if r["detect_time"] is not None:
        pct = min(max((r["detect_time"] / span) * 100.0, 0.0), 100.0)
        edge_cls = "edge-left" if pct < 18 else ("edge-right" if pct > 82 else "")
        alert_marker = (
            f'<div class="tl-alert-line {edge_cls}" style="left:{pct:.2f}%">'
            f'<span class="tl-alert-tag">Alert {r["detect_time"]:.2f}s</span></div>'
        )

    mid = duration / 2
    return (
        f'<div class="tl-box">'
        f'<div class="tl-header"><span>Event activity timeline ({len(events)} events, {buckets} buckets)</span>'
        f'<span class="mono">peak {top}/bucket</span></div>'
        f'<div class="tl-chart" role="img" aria-label="Events over time for {escape(r["name"], quote=True)}">'
        f'{alert_marker}{"".join(col_html)}</div>'
        f'<div class="tl-axis"><span>0 s</span><span>{mid:.1f} s</span><span>{duration:.1f} s</span></div>'
        f'</div>'
    )


def _sample_events(events, alert_time_abs, limit=12):
    if len(events) <= limit:
        return events
    chosen = set()
    for i, e in enumerate(events):
        if e["command"] or _is_canary(e) or (alert_time_abs is not None and e["time"] == alert_time_abs):
            chosen.add(i)
    for i in range(len(events)):
        if len(chosen) >= limit - 1:
            break
        chosen.add(i)
    chosen.add(len(events) - 1)
    return [events[i] for i in sorted(chosen)]


def _event_inspector(r):
    events = r["events"]
    if not events:
        return ""
    t0 = events[0]["time"]
    sample = _sample_events(events, r["alert_time_abs"])
    rows = []
    for e in sample:
        rel = e["time"] - t0
        is_hit = r["alert_time_abs"] is not None and e["time"] == r["alert_time_abs"]
        target = e["command"] if e["command"] else (
            f'{e["path"]} → {os.path.basename(e["new_path"])}' if e["new_path"] else e["path"]
        )
        ent = f'{e["entropy"]:.2f}' if e["action"] == "write" else "—"
        tag = '<span class="ev-tag hit">ALERT</span>' if is_hit else f'<span class="ev-tag">{escape(e["action"])}</span>'
        rows.append(
            f'<tr class="{"ev-alert-row" if is_hit else ""}">'
            f'<td>+{rel:.2f}s</td><td>{tag}</td><td>{escape(target)}</td><td class="right">{ent}</td></tr>'
        )
    shown_note = f"showing {len(sample)} of {len(events)} key events" if len(sample) < len(events) else f"all {len(events)} events"
    return (
        f'<details class="inspector">'
        f'<summary>Inspect telemetry ({shown_note})</summary>'
        f'<div class="table-wrap"><table>'
        f'<thead><tr><th>Time</th><th>Action</th><th>Path / Command</th><th class="right">Entropy</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table></div></details>'
    )


def card(r, featured=False, order_idx=0):
    slug = _status_slug(r["status"])
    sev = severity(r["score"])
    score_pct = min(r["score"] / THRESHOLD * 100.0, 100.0) if THRESHOLD else 0.0
    bar_color = {
        "alert": "var(--alert)",
        "missed": "var(--missed)",
        "false-alarm": "var(--false)",
        "watch": "var(--watch)",
        "clear": "var(--clear)",
    }[slug]

    if r["rules"]:
        rule_rows = "".join(
            f'<tr>'
            f'<td class="mono">{escape(n)}</td>'
            f'<td class="mono">+{RULES[n][0]}</td>'
            f'<td class="mono">+{r["rule_times"].get(n, 0.0):.2f}s</td>'
            f'<td>{_mitre_chip(RULES[n][1])}</td>'
            f'</tr>'
            for n in sorted(r["rules"])
        )
    else:
        empty_msg = (
            f'No rules matched across {r["duration"]:.0f} s (stayed below {BURST}/{WINDOW:.0f}s burst limit)'
            if r["status"] == "Missed" else "No rules matched"
        )
        rule_rows = f'<tr><td colspan="4" style="color:var(--text-3)">{escape(empty_msg)}</td></tr>'

    action_items = [
        ACTIONS[n] for n in ACTIONS
        if n in r["rules"] and not (n == "high_entropy_burst" and r["score"] >= THRESHOLD)
    ]
    resp_cls = f"resp-{slug}" if slug in ("alert", "missed", "watch") else ""
    if r["status"] == "Missed":
        action_items = [
            f"Detection gap: {r['high_ent_writes']} high-entropy writes and {r['ext_changes']} extension changes stayed below the {BURST}-event / {WINDOW:.0f}s burst limits.",
            "Add a longer sliding window or cumulative per-process rate rule (e.g., 20+ encrypted writes over 10 minutes).",
        ]

    resp_html = ""
    if action_items:
        lis = "".join(f"<li>{escape(item)}</li>" for item in action_items)
        resp_html = f'<div><div class="sub-h">Suggested response</div><div class="resp-box {resp_cls}"><ul>{lis}</ul></div></div>'

    cmd_html = ""
    if r["commands"]:
        boxes = "".join(
            f'<div class="cmd-box"><code>{escape(cmd)}</code>'
            f'<button type="button" class="copy-btn" data-cmd="{escape(cmd, quote=True)}">Copy</button></div>'
            for cmd in r["commands"]
        )
        cmd_html = f'<div><div class="sub-h">Command observed</div>{boxes}</div>'

    score_cap = (
        f'triggered at {r["alert_score"]} / {THRESHOLD}'
        if r["detect_time"] is not None and r["alert_score"] != r["score"]
        else f'threshold {THRESHOLD} · {sev}'
    )

    he_cls = "crit" if (r["malicious"] and r["high_ent_writes"] and r["status"] == "Alert") else ("warn" if r["high_ent_writes"] >= BURST else "")
    ext_cls = "crit" if (r["ext_changes"] and r["status"] == "Alert") else ("warn" if r["ext_changes"] else "")
    can_cls = "crit" if r["canary_hits"] else ""

    files_val = f'{r["exposed"]} / {r["total_files"]}' if r["detect_time"] is not None else str(r["total_files"])
    search_blob = " ".join([
        r["name"], r["status"], sev, r["proc_name"], str(r["pid"]),
        " ".join(r["rules"]), " ".join(r["mitre"]), " ".join(r["commands"])
    ]).lower()

    feat_cls = " featured" if featured else ""
    return f"""<section id="card-{escape(r['name'], quote=True)}" class="card card-{slug}{feat_cls}"
  data-status="{slug}" data-score="{r['score']}" data-events="{len(r['events'])}"
  data-duration="{r['duration']:.2f}" data-order="{order_idx}"
  data-search="{escape(search_blob, quote=True)}">
  <div class="card-head">
    <div>
      <div class="card-title-row">
        <h2 class="card-title">{escape(r['name'])}</h2>
        <span class="badge st-{slug}">{escape(r['status'])}</span>
        <span class="sev sev-{sev}">{sev}</span>
      </div>
      <p class="card-proc">Process <code>{escape(r['proc_name'])}</code> · PID <span class="mono">{r['pid']}</span> · Run duration <span class="mono">{r['duration']:.1f} s</span></p>
    </div>
    <div class="score-box">
      <div class="score-big">{r['score']}</div>
      <div class="score-cap">{escape(score_cap)}</div>
      <div class="mini-bar"><span style="width:{score_pct:.1f}%;background:{bar_color}"></span></div>
    </div>
  </div>

  <div class="stats-row">
    <div class="stat"><small>High-ent. writes</small><b class="{he_cls}">{r['high_ent_writes']}</b></div>
    <div class="stat"><small>Ext. changes</small><b class="{ext_cls}">{r['ext_changes']}</b></div>
    <div class="stat"><small>Peak entropy</small><b>{r['peak_entropy']:.2f} / 8.0</b></div>
    <div class="stat"><small>Files exposed</small><b>{files_val}</b></div>
    <div class="stat"><small>Canary hits</small><b class="{can_cls}">{r['canary_hits']}</b></div>
  </div>

  {timeline(r)}

  <div class="card-body">
    <div>
      <div class="sub-h">Matched rules</div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Rule</th><th>Score</th><th>First hit</th><th>ATT&amp;CK</th></tr></thead>
          <tbody>{rule_rows}</tbody>
        </table>
      </div>
    </div>
    <div style="display:grid;gap:12px">
      {cmd_html}
      {resp_html}
    </div>
  </div>

  {_event_inspector(r)}
</section>"""


def _export_payload(results, caught, bad, false_alarms, avg_detect):
    return {
        "config": {
            "window_seconds": WINDOW,
            "threshold_score": THRESHOLD,
            "burst_limit": BURST,
        },
        "summary": {
            "scenarios": len(results),
            "malicious_total": len(bad),
            "detected": len(caught),
            "false_alarms": false_alarms,
            "mean_time_to_detect_s": round(avg_detect, 2) if avg_detect is not None else None,
            "files_touched_at_alert": sum(r["exposed"] for r in caught),
        },
        "results": [
            {
                "scenario": r["name"],
                "status": r["status"],
                "malicious": r["malicious"],
                "severity": severity(r["score"]),
                "score": r["score"],
                "alert_score": r["alert_score"],
                "process": r["proc_name"],
                "pid": r["pid"],
                "duration_s": round(r["duration"], 2),
                "detect_time_s": round(r["detect_time"], 2) if r["detect_time"] is not None else None,
                "files_exposed": r["exposed"],
                "total_files": r["total_files"],
                "high_entropy_writes": r["high_ent_writes"],
                "extension_changes": r["ext_changes"],
                "canary_hits": r["canary_hits"],
                "peak_entropy": round(r["peak_entropy"], 2),
                "rules": sorted(r["rules"]),
                "mitre": r["mitre"],
                "commands": r["commands"],
            }
            for r in results
        ],
    }


def build():
    results = [analyse(n) for n in SCENARIOS]
    results.sort(key=lambda r: (STATUS_ORDER[r["status"]], -r["score"]))

    bad = [r for r in results if r["malicious"]]
    benign = [r for r in results if not r["malicious"]]
    caught = [r for r in bad if r["detect_time"] is not None]
    missed_files = sum(r["total_files"] for r in bad if r["detect_time"] is None)
    false_alarms = sum(r["status"] == "False alarm" for r in results)
    avg_detect = (sum(r["detect_time"] for r in caught) / len(caught)) if caught else None
    speed = f"{avg_detect:.2f} s" if avg_detect is not None else "n/a"
    detect_pct = (len(caught) / len(bad) * 100.0) if bad else 0.0
    exposed_caught = sum(r["exposed"] for r in caught)

    kpi_detect_color = "var(--clear)" if len(caught) == len(bad) else "var(--missed)"
    kpi_false_color = "var(--clear)" if false_alarms == 0 else "var(--alert)"
    exposed_sub = (
        f"in caught runs · {missed_files} in missed" if missed_files else "across caught scenarios"
    )

    kpis_html = f"""
    <div class="kpi" style="--kpi-accent:{kpi_detect_color}">
      <div class="kpi-label">Malicious detected</div>
      <div class="kpi-val">{len(caught)} of {len(bad)}</div>
      <div class="kpi-sub">{detect_pct:.0f}% scenario recall</div>
      <div class="kpi-bar"><span style="width:{detect_pct:.0f}%"></span></div>
    </div>
    <div class="kpi" style="--kpi-accent:{kpi_false_color}">
      <div class="kpi-label">False alarms</div>
      <div class="kpi-val">{false_alarms}</div>
      <div class="kpi-sub">of {len(benign)} benign scenarios</div>
    </div>
    <div class="kpi" style="--kpi-accent:var(--accent)">
      <div class="kpi-label">Mean time to detect</div>
      <div class="kpi-val">{speed}</div>
      <div class="kpi-sub">from process start to alert</div>
    </div>
    <div class="kpi" style="--kpi-accent:var(--watch)">
      <div class="kpi-label">Files touched at alert</div>
      <div class="kpi-val">{exposed_caught}</div>
      <div class="kpi-sub">{escape(exposed_sub)}</div>
    </div>"""

    summary_rows = "".join(
        f'<tr class="summary-row" data-jump="card-{escape(r["name"], quote=True)}">'
        f'<td class="mono" style="font-weight:600">{escape(r["name"])}</td>'
        f'<td><span class="badge st-{_status_slug(r["status"])}">{escape(r["status"])}</span></td>'
        f'<td><span class="sev sev-{severity(r["score"])}">{severity(r["score"])}</span></td>'
        f'<td class="mono">{"—" if r["detect_time"] is None else format(r["detect_time"], ".2f") + " s"}</td>'
        f'<td class="mono right">{r["exposed"]}</td>'
        f'<td>{" ".join(_mitre_chip(m) for m in r["mitre"]) or "<span style=color:var(--text-3)>—</span>"}</td>'
        f'</tr>'
        for r in results
    )

    max_score = max([r["score"] for r in results] + [THRESHOLD, 100])
    thresh_pct = THRESHOLD / max_score * 100.0
    score_bars = "".join(
        f'<div class="score-row" data-jump="card-{escape(r["name"], quote=True)}">'
        f'<span class="score-name">{escape(r["name"])}</span>'
        f'<div class="score-track">'
        f'<div class="score-fill st-{_status_slug(r["status"])}" style="width:{r["score"] / max_score * 100:.2f}%"></div>'
        f'<span class="score-thresh" style="left:{thresh_pct:.2f}%">'
        f'{"<span class=score-thresh-label>Threshold " + str(THRESHOLD) + "</span>" if i == 0 else ""}'
        f'</span></div>'
        f'<span class="score-num">{r["score"]}</span></div>'
        for i, r in enumerate(results)
    )

    rules_matrix = "".join(
        f'<div class="rule-item">'
        f'<div><div class="mono" style="font-weight:600">{escape(name)}</div>'
        f'<div class="desc">{escape(RULE_DESC.get(name, ""))}</div></div>'
        f'<div style="white-space:nowrap"><span class="rule-pts">+{pts}</span>{_mitre_chip(tech)}</div>'
        f'</div>'
        for name, (pts, tech) in sorted(RULES.items(), key=lambda kv: -kv[1][0])
    )

    counts = {"all": len(results)}
    for st in STATUS_ORDER:
        counts[_status_slug(st)] = sum(1 for r in results if r["status"] == st)

    filter_defs = [
        ("all", "All"),
        ("alert", "Alert"),
        ("missed", "Missed"),
        ("false-alarm", "False alarm"),
        ("watch", "Watch"),
        ("clear", "Clear"),
    ]
    filter_pills = "".join(
        f'<button type="button" class="pill-btn{" active" if key == "all" else ""}" data-filter="{key}">'
        f'{label}<span class="pill-count">({counts.get(key, 0)})</span></button>'
        for key, label in filter_defs
        if key == "all" or counts.get(key, 0) > 0 or key in ("alert", "missed")
    )

    featured_idx = 0 if (results and results[0]["status"] in ("Alert", "False alarm")) else -1
    cards_html = "".join(
        card(r, featured=(i == featured_idx), order_idx=i)
        for i, r in enumerate(results)
    )

    payload_json = json.dumps(
        _export_payload(results, caught, bad, false_alarms, avg_detect), indent=2
    ).replace("</", "<\\/")

    return f"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ransomware Detection Dashboard</title>
<style>{CSS}</style>
</head>
<body>
<div class="wrap">
  <header class="topbar">
    <div class="brand">
      <div class="brand-icon" aria-hidden="true">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <path d="m9 12 2 2 4-4"/>
        </svg>
      </div>
      <div>
        <h1>Ransomware Behavior Detection</h1>
        <p class="subtitle">Synthetic telemetry validation dashboard · No encryption executed or user files touched</p>
      </div>
    </div>
    <div class="top-actions">
      <button type="button" class="btn" id="export-json" title="Download report summary as JSON">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
        Export JSON
      </button>
      <button type="button" class="btn" id="theme-toggle" title="Switch light or dark theme">
        <svg id="ico-sun" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>
        <svg id="ico-moon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:none"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>
        <span id="theme-label">Light mode</span>
      </button>
    </div>
  </header>

  <div class="meta-strip">
    <span class="meta-pill">Window: <strong>{WINDOW:.0f} s</strong></span>
    <span class="meta-pill">Alert threshold: <strong>{THRESHOLD} pts</strong></span>
    <span class="meta-pill">Burst limit: <strong>{BURST} events</strong></span>
    <span class="meta-pill">Scenarios: <strong>{len(results)}</strong></span>
    <span class="meta-pill">Mode: <strong>Offline · Zero dependencies</strong></span>
  </div>

  <section class="kpis" aria-label="Key metrics">{kpis_html}</section>

  <section class="overview">
    <div class="panel">
      <div class="panel-head">
        <h2 class="panel-title">Scenario Summary</h2>
        <span class="panel-note">Click a row to jump to details · *files touched up to alert</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Scenario</th><th>Status</th><th>Severity</th><th>TTD</th><th class="right">Files*</th><th>ATT&amp;CK</th></tr></thead>
          <tbody>{summary_rows}</tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <h2 class="panel-title">Risk Score vs. Threshold</h2>
        <span class="panel-note">Peak run score per process</span>
      </div>
      <div class="score-chart">{score_bars}</div>
      <div class="rules-grid">{rules_matrix}</div>
    </div>
  </section>

  <div class="controls">
    <div class="filters" role="group" aria-label="Filter scenarios by status">{filter_pills}</div>
    <div class="search-sort">
      <input type="search" id="search-box" class="input" placeholder="Search scenario, process, rule, T1486…">
      <select id="sort-box" class="select" aria-label="Sort scenarios">
        <option value="default">Sort: Priority</option>
        <option value="score-desc">Sort: Score (high → low)</option>
        <option value="events-desc">Sort: Events (high → low)</option>
        <option value="duration-desc">Sort: Duration (long → short)</option>
      </select>
    </div>
  </div>

  <div class="legend" aria-label="Timeline legend">
    <span style="font-weight:600;color:var(--text)">Timeline:</span>
    <span class="lg-item"><span class="lg-swatch" style="background:var(--seg-write)"></span>Normal write</span>
    <span class="lg-item"><span class="lg-swatch" style="background:var(--seg-high)"></span>High-entropy write (&gt;7.5)</span>
    <span class="lg-item"><span class="lg-swatch" style="background:var(--seg-rename)"></span>Rename</span>
    <span class="lg-item"><span class="lg-swatch" style="background:var(--seg-ext)"></span>Ext. rename</span>
    <span class="lg-item"><span class="lg-pin" style="background:var(--seg-canary)"></span>Canary touch</span>
    <span class="lg-item"><span class="lg-pin" style="background:var(--seg-cmd)"></span>Command</span>
    <span class="lg-item"><span class="lg-line"></span>Alert triggered</span>
  </div>

  <div id="cards-grid" class="cards">{cards_html}</div>
  <div id="empty-state" class="empty-state">No scenarios match your current filter or search query.</div>

  <footer>
    <span>Lab validation on synthetic telemetry · Each scenario runs on its own relative clock.</span>
    <span>Generated by <span class="mono">src/dashboard.py</span></span>
  </footer>
</div>

<div id="tip" role="tooltip"></div>
<script id="report-data" type="application/json">{payload_json}</script>
<script>{JS}</script>
</body>
</html>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="dashboard.html")
    args = parser.parse_args()
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(build())
    print(f"Dashboard written to {args.out}")


if __name__ == "__main__":
    main()