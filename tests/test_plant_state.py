"""Exercise the real plant/Shield pair without touching a running cockpit."""
import json
import math
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest


class PlantPair(unittest.TestCase):
    accelerated = False

    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        work = Path(tmp.name)
        # Keep the host Unix socket and CPU control file private to this run.
        for name in ('cbf_shield_resmgr', 'plant_sim'):
            src = (root / 'src' / (name + '.c')).read_text().replace('"/tmp/', '"./')
            if cls.accelerated and name == 'plant_sim':
                # Skip only wall-clock pacing. Retain 5 ms physics, both IPC
                # peers, signed warrants, collision handling and telemetry.
                src = src.replace('nanosleep(&slp, NULL);', '(void)slp;')
                # Publish by simulated time so the injection lands on approach.
                src = src.replace('seq % 2u == 0 && tick_ns >= next_publish_ns', 'seq % 10u == 0')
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


class PlantStateTest(PlantPair):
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
                    radius = (1.15 if manual else 1.05) if vehicle else 1.45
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
        # Pincer now approaches the aperture on a slight diagonal.
        request = start['shield']
        self.assertGreater(request['raw_ax'], 0)
        self.assertAlmostEqual(math.hypot(request['raw_ax'], request['raw_ay']), 3.2 * 8, delta=.5)
        self.send('mode=2')
        self.until(lambda f: f['mode'] == 2)
        self.send('scenario=5')
        stopped = self.until(lambda f: f['scen'] == 5)
        self.assertEqual((stopped['mode'], stopped['shield']['vx']), (2, 0))
        self.send('mode=0')
        self.until(lambda f: f['mode'] == 0)


class MissionContrastTest(PlantPair):
    accelerated = True

    def test_auto_contrast(self):
        for vehicle in (0, 1):
            self.send(f'vehicle={vehicle}')
            self.until(lambda f: f'vehicle={vehicle}' in f['ev'])
            for mission in range(6):
                with self.subTest(vehicle=vehicle, mission=mission):
                    self.send(f'scenario={mission}')
                    start = self.until(lambda f: f'scenario={mission}' in f['ev'])
                    self.assertEqual((start['veh'], start['scen'], start['fault']), (vehicle, mission, 0))
                    epoch = start['epoch']
                    early = self.until(lambda f: f['seq'] - epoch >= 4 * 200)
                    self.assertLess(early['u_hp'], 100)
                    self.assertGreaterEqual(early['unfiltered']['hits'], 1)
                    # Include the capped phase, not just the first pass.
                    end = self.until(lambda f: f['seq'] - epoch >= 30 * 200, timeout=15)
                    self.assertEqual((end['epoch'], end['fault'], end['manual']), (epoch, 0, 0))
                    self.assertEqual((end['s_hp'], end['shield']['hits'], end['stats']['violations']),
                                     (100, 0, 0))
                    self.assertGreater(end['captures'], early['captures'])
                    if mission == 0:
                        # Reflections change the sign but not the sweep speed.
                        elapsed = (early['seq'] - epoch + 1) / 200
                        self.assertAlmostEqual(abs(early['obs'][0][4]), 2.5 * (1 + elapsed / 20), places=5)
                        self.assertAlmostEqual(abs(end['obs'][0][4]), 2.5 * 1.65, places=5)

    def test_poison_hits_sooner(self):
        for vehicle in (0, 1):
            with self.subTest(vehicle=vehicle):
                self.send(f'vehicle={vehicle}')
                self.until(lambda f: f'vehicle={vehicle}' in f['ev'])
                self.until(lambda f: f['seq'] - f['epoch'] >= 80)
                self.send('fault=1')
                start = self.until(lambda f: f['fault'] == 1)
                impact = self.until(lambda f: f['unfiltered']['hits'] > 0)
                self.assertLess(impact['seq'] - start['epoch'], 2 * 200)
                wreck = self.until(lambda f: f['seq'] - start['epoch'] >= 5 * 200)
                self.assertEqual((wreck['u_hp'], wreck['s_hp'], wreck['shield']['hits']), (0, 100, 0))
