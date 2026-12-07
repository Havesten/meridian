#!/usr/bin/env python3
"""Local Linux launcher checks. Pass a compiled native/musl login-shell path.

No router access or build is performed. Example after a separate native build:
  python3 test_launcher.py /absolute/path/to/login-shell
"""
import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import signal
import subprocess
import sys
import termios
import time


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    check(len(sys.argv) == 2, "Supply exactly one compiled launcher path")
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    environment = {"PATH": "/usr/bin:/bin", "TERM": "xterm", "HOME": "/tmp",
                   "SSH_CONNECTION": "127.0.0.1 40000 127.0.0.1 22"}
    denied = subprocess.run([binary], env=environment, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3)
    check(denied.returncode == 126, "Valid connection without a PTY must be denied")
    print("PASS: non-PTY invocation denied")

    master, slave = pty.openpty()
    output = bytearray()

    def blocked_parent():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGPIPE})

    process = subprocess.Popen([binary], env=environment, stdin=slave, stdout=slave,
                               stderr=slave, close_fds=True, preexec_fn=blocked_parent)
    os.close(slave)

    def write(text):
        data = text.encode()
        while data:
            data = data[os.write(master, data):]

    def wait(predicate, seconds=4):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            decoded = output.decode(errors="replace").replace("\r", "")
            if predicate(decoded):
                return decoded
            readable, _, _ = select.select([master], [], [], 0.1)
            if readable:
                try:
                    data = os.read(master, 8192)
                except OSError as error:
                    if error.errno == errno.EIO:
                        break
                    raise
                if not data:
                    break
                output.extend(data)
                check(len(output) < 131072, "Unexpectedly large local shell output")
        raise AssertionError("Local launcher shell check timed out or closed")

    try:
        # Builtin read/printf queries the shell itself without a fork or an awk
        # child. Adjacent quotes prevent terminal echo from matching the marker.
        write("while IFS= read -r line; do case \"$line\" in SigBlk:*) printf 'MA''SK=%s\\n' \"$line\";; SigIgn:*) printf 'IG''N=%s\\n' \"$line\";; esac; done < /proc/$$/status\n")
        observed = wait(lambda text: re.search(r"MASK=SigBlk:\s*([0-9a-fA-F]+)", text)
                        and re.search(r"IGN=SigIgn:\s*([0-9a-fA-F]+)", text))
        blocked = int(re.search(r"MASK=SigBlk:\s*([0-9a-fA-F]+)", observed).group(1), 16)
        ignored = int(re.search(r"IGN=SigIgn:\s*([0-9a-fA-F]+)", observed).group(1), 16)
        check(blocked == 0, "Interactive shell inherited a blocked signal mask")
        check(not ignored & (1 << (signal.SIGINT - 1)), "Interactive shell still ignores SIGINT")
        print("PASS: inherited SIGINT/SIGPIPE block cleared; SIGINT ignore reset")

        nonce = os.urandom(8).hex()
        write("printf 'RE''ADY_%s\\n' '" + nonce + "'; sleep 10; printf 'DO''NE_%s\\n' '" + nonce + "'\n")
        wait(lambda text: "READY_" + nonce in text)
        write("\x03")
        time.sleep(0.2)
        write("printf 'INT''ERRUPTED_%s\\n' '" + nonce + "'\n")
        observed = wait(lambda text: "INTERRUPTED_" + nonce in text, seconds=3)
        check("DONE_" + nonce not in observed, "SIGINT did not interrupt sleep")
        print("PASS: Ctrl+C interrupts a real foreground sleep")
        write("exit\n")
        process.wait(timeout=3)
    finally:
        os.close(master)
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=1)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=2)


if __name__ == "__main__":
    main()

