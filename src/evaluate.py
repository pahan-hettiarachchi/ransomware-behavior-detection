"""Run every scenario and compare detector output with the true label."""
from src.detect import detect
from src.simulate import SCENARIOS, generate


def main():
    print(f"{'scenario':18}{'malicious':11}{'alerted':9}result")
    for name, (_, malicious) in SCENARIOS.items():
        alerted = bool(detect(generate(name)))
        result = "correct" if alerted == malicious else "MISSED" if malicious else "FALSE ALARM"
        print(f"{name:18}{str(malicious):11}{str(alerted):9}{result}")


if __name__ == "__main__":
    main()
