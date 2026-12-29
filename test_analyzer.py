import unittest
from datetime import datetime
from main import is_brute_force


class TestBruteForceDetection(unittest.TestCase):
    def test_fewer_than_three_attempts(self):
        timestamps = [
            datetime(2026, 12, 1, 9, 15, 0),
            datetime(2026, 12, 1, 9, 15, 30),
        ]
        self.assertFalse(is_brute_force(timestamps, 300))

    def test_burst_within_window(self):
        timestamps = [
            datetime(2026, 12, 1, 9, 15, 0),
            datetime(2026, 12, 1, 9, 16, 0),
            datetime(2026, 12, 1, 9, 17, 0),
        ]
        self.assertTrue(is_brute_force(timestamps, 300))

    def test_slow_attack_outside_window(self):
        timestamps = [
            datetime(2026, 12, 1, 9, 0, 0),
            datetime(2026, 12, 1, 9, 4, 0),
            datetime(2026, 12, 1, 9, 10, 0),
        ]
        self.assertFalse(is_brute_force(timestamps, 300))


if __name__ == "__main__":
    unittest.main()