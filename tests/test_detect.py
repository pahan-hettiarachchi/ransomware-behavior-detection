import unittest

from src.detect import detect
from src.simulate import generate


class DetectorTests(unittest.TestCase):
    def test_fast_ransomware_is_detected(self):
        alerts = detect(generate("fast_ransomware"))
        self.assertEqual(len(alerts), 1)
        self.assertIn("T1490", alerts[0]["mitre"])

    def test_benign_activity_is_quiet(self):
        for name in ("office", "backup", "bulk_rename"):
            with self.subTest(name):
                self.assertEqual(detect(generate(name)), [])

    def test_slow_ransomware_is_a_known_gap(self):
        self.assertEqual(detect(generate("slow_ransomware")), [])


if __name__ == "__main__":
    unittest.main()
