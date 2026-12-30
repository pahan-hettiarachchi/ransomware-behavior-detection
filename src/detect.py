"""Score each process over a sliding time window and raise alerts."""
import argparse
import json
import os
from collections import defaultdict, deque

WINDOW = 10.0      # seconds
THRESHOLD = 60     # alert score
BURST = 15         # events in one window

# rule name -> (score, MITRE ATT&CK technique)
RULES = {
    "high_entropy_burst": (30, "T1486"),
    "extension_change_burst": (40, "T1486"),
    "canary_touched": (60, "T1486"),
    "recovery_tampering": (50, "T1490"),
}

TAMPER = ("vssadmin delete shadows", "wbadmin delete catalog",
          "recoveryenabled no")


def matches(window, e):
    """Return the names of rules that are true after event e."""
    hits = set()
    if sum(x["action"] == "write" and x["entropy"] > 7.5 for x in window) >= BURST:
        hits.add("high_entropy_burst")
    changed = sum(
        x["action"] == "rename"
        and os.path.splitext(x["path"])[1] != os.path.splitext(x["new_path"])[1]
        for x in window)
    if changed >= BURST:
        hits.add("extension_change_burst")
    if e["action"] in ("write", "rename", "delete") and "_canary" in e["path"]:
        hits.add("canary_touched")
    if any(s in e["command"].lower() for s in TAMPER):
        hits.add("recovery_tampering")
    return hits


def detect(events):
    """Return one alert per process whose score reaches THRESHOLD."""
    windows, seen, alerts = defaultdict(deque), defaultdict(set), {}
    for e in sorted(events, key=lambda x: x["time"]):
        pid = e["pid"]
        window = windows[pid]
        window.append(e)
        while e["time"] - window[0]["time"] > WINDOW:
            window.popleft()
        seen[pid] |= matches(window, e)
        score = sum(RULES[r][0] for r in seen[pid])
        if score >= THRESHOLD and pid not in alerts:
            alerts[pid] = {"pid": pid, "process": e["process"], "time": e["time"],
                           "score": score, "rules": sorted(seen[pid]),
                           "mitre": sorted({RULES[r][1] for r in seen[pid]})}
    return list(alerts.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile")
    args = parser.parse_args()
    with open(args.logfile) as f:
        alerts = detect([json.loads(line) for line in f if line.strip()])
    if not alerts:
        print("No alerts")
    for a in alerts:
        print(json.dumps(a))


if __name__ == "__main__":
    main()
