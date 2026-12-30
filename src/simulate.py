"""Generate SYNTHETIC process telemetry as JSON lines.

Only log records are produced. No user files are read, changed or deleted,
and no commands in the records are ever executed.
"""
import argparse
import json
import random

DOCS = ["report", "invoice", "photo", "notes", "budget", "thesis"]


def event(t, pid, process, action, path="", new_path="", entropy=0.0, command=""):
    return {"time": round(t, 2), "pid": pid, "process": process, "action": action,
            "path": path, "new_path": new_path, "entropy": entropy, "command": command}


def doc(i, ext="docx"):
    return f"/sim/docs/{DOCS[i % len(DOCS)]}_{i}.{ext}"


def office(rng):
    return [event(i * rng.uniform(4, 9), 100, "editor.exe", "write", doc(i),
                  entropy=rng.uniform(3.5, 5.5)) for i in range(20)]


def backup(rng):
    # Benign but noisy: many high-entropy (compressed) writes.
    return [event(i * 0.3, 200, "backup.exe", "write", f"/sim/backup/part_{i}.zip",
                  entropy=rng.uniform(7.6, 7.99)) for i in range(60)]


def bulk_rename(rng):
    # Benign: a photo tool renaming files but keeping their extension.
    return [event(i * 0.2, 300, "photos.exe", "rename", doc(i, "jpg"),
                  f"/sim/docs/holiday_{i}.jpg") for i in range(40)]


def _encryptor(rng, pid, gap, recovery_tamper=True, canary=True):
    events, t = [], 0.0
    if recovery_tamper:
        events.append(event(t, pid, "unknown.exe", "command",
                            command="vssadmin delete shadows /all /quiet"))
    for i in range(40):
        t += gap * rng.uniform(0.8, 1.2)
        path = "/sim/docs/_canary.docx" if canary and i == 5 else doc(i)
        events.append(event(t, pid, "unknown.exe", "write", path,
                            entropy=rng.uniform(7.7, 7.99)))
        events.append(event(t + 0.01, pid, "unknown.exe", "rename", path, path + ".locked"))
    return events


def fast_ransomware(rng):
    return _encryptor(rng, 400, gap=0.1)


def slow_ransomware(rng):
    # Evasive: slow, no canary touched, no recovery tampering.
    return _encryptor(rng, 500, gap=15, recovery_tamper=False, canary=False)


SCENARIOS = {
    "office": (office, False),
    "backup": (backup, False),
    "bulk_rename": (bulk_rename, False),
    "fast_ransomware": (fast_ransomware, True),
    "slow_ransomware": (slow_ransomware, True),
}


def generate(name, seed=42):
    return SCENARIOS[name][0](random.Random(seed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=SCENARIOS)
    parser.add_argument("--out", default="data/events.jsonl")
    args = parser.parse_args()
    with open(args.out, "w") as f:
        for e in generate(args.scenario):
            f.write(json.dumps(e) + "\n")
    print(f"Wrote synthetic '{args.scenario}' events to {args.out}")


if __name__ == "__main__":
    main()
