#!/usr/bin/env python3
"""Exercise the router service's live log rotation and retention locally."""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "scripts" / "meridian.sh"
MAX_LOG_BYTES = 5 * 1024 * 1024


def wait_until(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


def main():
    with tempfile.TemporaryDirectory(prefix="meridian-log-test-") as temporary:
        root = Path(temporary) / "router"
        logs = root / "logs"
        logs.mkdir(parents=True)
        script = Path(temporary) / "meridian.sh"
        source = SERVICE.read_text(encoding="utf-8")
        source = source.replace('DIR="/Plugin/meridian"', f'DIR="{root}"', 1)
        source = source.replace(
            'LOG_DIR="/mnt/usb1_1/meridian/logs"', f'LOG_DIR="{logs}"', 1
        )
        script.write_text(source, encoding="utf-8")
        script.chmod(0o755)

        writer = subprocess.Popen(
            ["/bin/sh", str(script), "_log_writer"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        assert writer.stdin is not None
        line = b"x" * 65_536 + b"\n"
        for _ in range(81):
            writer.stdin.write(line)
        writer.stdin.close()
        assert writer.wait(timeout=10) == 0, writer.stderr.read().decode(errors="replace")

        output_files = sorted(logs.glob("meridian-*.log*"))
        assert len(output_files) == 2, [p.name for p in output_files]
        assert all(path.stat().st_size <= MAX_LOG_BYTES for path in output_files)
        assert sum(path.stat().st_size for path in output_files) == len(line) * 81

        expired = logs / "meridian-2000-01-01.log.1"
        expired.write_bytes(b"expired")
        old_time = (datetime.now(timezone.utc) - timedelta(days=32)).timestamp()
        os.utime(expired, (old_time, old_time))
        retained = logs / "meridian-2000-01-02.log"
        retained.write_bytes(b"recent")
        recent_time = (datetime.now(timezone.utc) - timedelta(days=29)).timestamp()
        os.utime(retained, (recent_time, recent_time))
        unrelated = logs / "another-program.log"
        unrelated.write_bytes(b"unrelated")
        os.utime(unrelated, (old_time, old_time))
        cleaner = subprocess.Popen(
            ["/bin/sh", str(script), "_log_cleanup"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            assert wait_until(lambda: not expired.exists()), "expired file was not pruned"
            assert retained.read_bytes() == b"recent", "recent Meridian log was pruned"
            assert unrelated.read_bytes() == b"unrelated", "unrelated log was pruned"
        finally:
            cleaner.terminate()
            cleaner.wait(timeout=5)

    print("live log rotation and scoped 30-day pruning passed")


if __name__ == "__main__":
    main()
