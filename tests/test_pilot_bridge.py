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

    def test_neutral_respawn_is_atomic_for_strings_and_arrays(self):
        import io
        import json
        from unittest.mock import patch
        from dashboard.server import Handler

        def post(**data):
            handler = object.__new__(Handler)
            handler.path = '/api/cmd'
            raw = json.dumps(data).encode()
            handler.headers = {'Content-Length': str(len(raw))}
            handler.rfile = io.BytesIO(raw)
            with patch('dashboard.server._ctrl_sock') as udp, patch.object(Handler, '_send_bytes'):
                handler.do_POST()
                return [call.args[0].decode() for call in udp.sendto.call_args_list]

        for neutral in ([0]*5, [0]*6, '0,0,0,0,0', '0,0,0,0,0,0'):
            for key, value in [('scenario', 0), ('vehicle', 1), ('reset', 1)]:
                self.assertEqual(post(pilot=neutral, **{key: value}), [f'free:{key}={value}'])
        self.assertEqual(post(reset=0, pilot=[0]*5)[-1], _motion_command('pilot', [0]*5))
        self.assertEqual(post(vehicle=1, pilot='off'), ['vehicle=1', 'pilot=off'])
