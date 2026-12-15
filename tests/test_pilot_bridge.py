"""Run with python3 -m unittest discover -s tests."""
import unittest

from dashboard.server import _motion_command


class PilotBridgeTest(unittest.TestCase):
    def test_optional_binary_boost(self):
        axes = [1, -1, 0, 0, .5]
        legacy = 'pilot=1.000,-1.000,0.000,0.000,0.500'
        self.assertEqual(_motion_command('pilot', axes), legacy)
        for boost in (0, 1):
            expected = f'{legacy},{boost}.000'
            self.assertEqual(_motion_command('pilot', axes + [boost]), expected)
            self.assertEqual(_motion_command('pilot', expected[6:]), expected)

    def test_reject_invalid_packet(self):
        for suffix in ([-1], [.5], [2], [True], [float('nan')], [1, 1]):
            self.assertIsNone(_motion_command('pilot', [0] * 5 + suffix))
        self.assertIsNone(_motion_command('pilot', [1.1, 0, 0, 0, 0, 1]))
