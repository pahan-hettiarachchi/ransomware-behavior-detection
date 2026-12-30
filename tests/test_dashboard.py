import unittest

from src.dashboard import analyse, build


class DashboardTests(unittest.TestCase):
    def test_statuses(self):
        self.assertEqual(analyse("fast_ransomware")["status"], "Alert")
        self.assertEqual(analyse("slow_ransomware")["status"], "Missed")
        self.assertEqual(analyse("office")["status"], "Clear")

    def test_page_builds(self):
        self.assertIn("Ransomware Detection Dashboard", build())


if __name__ == "__main__":
    unittest.main()
