#!/usr/bin/env python3
"""A busy manager must prevent restart/uninstall without being force-killed."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).with_name("meridian.sh").read_text(encoding="utf-8")


class ShutdownTests(unittest.TestCase):
    def test_busy_manager_preserves_files_and_rejects_followup_actions(self):
        for action in ("stop", "restart", "uninstall"):
            with self.subTest(action=action), tempfile.TemporaryDirectory(prefix="meridian-stop-test-") as name:
                root = Path(name)
                service_dir = root / "service"
                service_dir.mkdir()
                binary = root / "meridian"
                binary.write_text("fixture executable", encoding="utf-8")
                proc = root / "proc/2147483647"
                proc.mkdir(parents=True)
                (proc / "exe").symlink_to(binary)
                fakebin = root / "bin"
                fakebin.mkdir()
                sleep = fakebin / "sleep"
                sleep.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                sleep.chmod(0o700)
                script = SOURCE.replace('DIR="/Plugin/meridian"', 'DIR="' + str(service_dir) + '"').replace('BIN="/mnt/usb1_1/meridian/meridian"', 'BIN="' + str(binary) + '"')
                script = script.replace('WD_PID="/var/meridian-wd.pid"', 'WD_PID="' + str(root / "watchdog.pid") + '"').replace('STOP_FLAG="/var/meridian.stop"', 'STOP_FLAG="' + str(root / "stop") + '"')
                script = script.replace("/proc/[0-9]*", str(root / "proc/[0-9]*"))
                # Record signals without touching a real process.
                script = script.replace("#!/bin/sh", "#!/bin/sh\nkill() { printf '%s\\n' \"$*\" >> '" + str(root / "signals") + "'; return 1; }", 1)
                file = root / "meridian.sh"
                file.write_text(script, encoding="utf-8")
                file.chmod(0o700)
                result = subprocess.run(["sh", str(file), action], env={**os.environ, "PATH": str(fakebin) + os.pathsep + os.environ["PATH"]}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(b"stop is unconfirmed", result.stdout)
                self.assertEqual(binary.read_text(encoding="utf-8"), "fixture executable")
                self.assertTrue(service_dir.is_dir())
                signals = (root / "signals").read_text(encoding="utf-8")
                self.assertIn("-TERM", signals)
                self.assertNotIn("-KILL", signals)


if __name__ == "__main__":
    unittest.main()
