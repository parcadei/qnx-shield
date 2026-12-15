"""Exercise the real plant/Shield pair without touching a running cockpit."""
import json
import math
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest


class PlantStateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        work = Path(tmp.name)
        # Keep the host Unix socket and CPU control file private to this run.
        for name in ('cbf_shield_resmgr', 'plant_sim'):
            src = (root / 'src' / (name + '.c')).read_text().replace('"/tmp/', '"./')
            subprocess.run(['cc', '-std=c99', '-O2', '-Iinclude', '-Isrc', '-x', 'c', '-',
                            'src/cbf_qp_core.c', '-lm', '-lpthread', '-o', work / name],
                           cwd=root, input=src, text=True, check=True)

        def launch(name, *args):
            proc = subprocess.Popen([work / name, *args], cwd=work, stdout=subprocess.PIPE)
            cls.addClassCleanup(proc.stdout.close)
            cls.addClassCleanup(proc.wait)
            cls.addClassCleanup(proc.kill)
            if not any(b'ONLINE' in line for line in proc.stdout):
                raise RuntimeError(name)

        launch('cbf_shield_resmgr')
        cls.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cls.addClassCleanup(cls.sock.close)
        cls.sock.bind(('127.0.0.1', 0))
        cls.sock.settimeout(2)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
            control.bind(('127.0.0.1', 0))
            cls.dest = control.getsockname()
        launch('plant_sim', '127.0.0.1', str(cls.sock.getsockname()[1]), str(cls.dest[1]))

    def send(self, msg):
        self.sock.sendto(msg.encode(), self.dest)

    def until(self, predicate, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            frame = json.loads(self.sock.recv(8192))
            if predicate(frame):
                return frame
        self.fail(f'no matching frame; last: {frame}')

    def test_capture_and_reset(self):
        for vehicle in (0, 1):
            for manual in (0, 1):
                with self.subTest(vehicle=vehicle, manual=manual):
                    self.send(f'vehicle={vehicle}')
                    start = self.until(lambda f: f'vehicle={vehicle}' in f['ev'])
                    self.assertEqual((start['captures'], start['rawCaptures']), (0, 0))
                    self.assertEqual(start['capture'], [0, 0, 0])
                    self.assertEqual(start['drops'], [])
                    self.assertEqual(start['s_hp'], 100)
                    if manual:
                        # Take over on the approach, outside even the FREE ring.
                        self.until(lambda f: f['shield']['x'] > -16)
                        self.send('pilot=1,0,0,0,0,0')
                    f = self.until(lambda f: f['captures'] > 0)
                    radius = (1.15 if manual else .32) if vehicle else 1.45
                    self.assertEqual((f['manual'], f['captureRadius']), (manual, radius))
                    self.assertEqual((f['captures'], f['shield']['hits']), (1, 0))
                    self.assertEqual(f['goal'][0], 12)
                    self.assertAlmostEqual(math.dist(f['capture'], start['goal']), radius, delta=.08)

    def test_lease_neutral_then_auto(self):
        self.send('free:vehicle=0')
        self.until(lambda f: f['veh'] == 0 and f['manual'])
        self.send('pilot=1,0,0,0,0,1')
        self.until(lambda f: f['shield']['raw_ax'] > 9)
        neutral = self.until(lambda f: f['shield']['raw_ax'] < 0)
        self.assertTrue(neutral['manual'])
        self.assertIn('heading', neutral['shield'])
        auto = self.until(lambda f: not f['manual'])
        self.assertNotIn('heading', auto['shield'])
        self.assertGreater(auto['shield']['raw_ax'], 0)

    def test_scenario_uses_current_mode_and_preserves_estop(self):
        self.send('vehicle=0')
        self.until(lambda f: 'vehicle=0' in f['ev'])
        self.send('mode=1')
        self.until(lambda f: f['mode'] == 1)
        self.send('scenario=1')
        start = self.until(lambda f: f['scen'] == 1)
        self.assertEqual(start['mode'], 0)
        # First published request targets 8 m/s, never the old 12 m/s.
        self.assertAlmostEqual(start['shield']['raw_ax'], 3.2 * 8, delta=.5)
        self.send('mode=2')
        self.until(lambda f: f['mode'] == 2)
        self.send('scenario=5')
        stopped = self.until(lambda f: f['scen'] == 5)
        self.assertEqual((stopped['mode'], stopped['shield']['vx']), (2, 0))
        self.send('mode=0')
        self.until(lambda f: f['mode'] == 0)
