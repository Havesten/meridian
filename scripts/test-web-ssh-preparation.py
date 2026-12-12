#!/usr/bin/env python3
"""Local integrity and forced-command checks; no router access is performed."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pty
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("preparation", ROOT / "scripts/prepare-web-ssh-client.py")
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)
OWN = ROOT.parent / "OwnDing-zte-sr7410"


def refused(action, message):
    try:
        action()
    except ValueError:
        return
    raise AssertionError(message)


with tempfile.TemporaryDirectory(prefix="meridian-web-ssh-") as folder:
    temp = Path(folder)
    fixture = temp / "own"
    cache = fixture / ".cache/entware"
    cache.mkdir(parents=True)
    lock = OWN / "entware.lock.json"
    shutil.copyfile(lock, fixture / lock.name)
    cached = cache / prepare.FILENAME
    shutil.copyfile(OWN / ".cache/entware" / prepare.FILENAME, cached)
    output = temp / "prepared"
    manifest = prepare.prepare(fixture, output)
    assert manifest["dbclient_sha256"] == hashlib.sha256((output / "dbclient").read_bytes()).hexdigest()
    original_lock = json.loads(lock.read_text())
    for name, base_url, upstream_base_url in (
        ("legacy", prepare.ENTWARE_BASE, None),
        ("legacy-provenance", prepare.ENTWARE_BASE, prepare.ENTWARE_BASE),
        ("reviewed-mirror", prepare.REVIEWED_MIRROR_BASE, prepare.ENTWARE_BASE),
    ):
        approved = dict(original_lock, base_url=base_url)
        approved.pop("upstream_base_url", None)
        if upstream_base_url is not None:
            approved["upstream_base_url"] = upstream_base_url
        (fixture / lock.name).write_text(json.dumps(approved))
        prepared = prepare.prepare(fixture, temp / name)
        assert prepared["dbclient_sha256"] == prepare.CLIENT_SHA256
        assert prepared["entware_base"] == base_url
    for name, base_url, upstream_base_url in (
        ("unknown-base", "https://unreviewed.example/packages/", prepare.ENTWARE_BASE),
        ("mirror-missing-upstream", prepare.REVIEWED_MIRROR_BASE, None),
        ("mirror-unknown-upstream", prepare.REVIEWED_MIRROR_BASE, "https://unreviewed.example/packages/"),
        ("legacy-unknown-upstream", prepare.ENTWARE_BASE, "https://unreviewed.example/packages/"),
    ):
        rejected = dict(original_lock, base_url=base_url)
        rejected.pop("upstream_base_url", None)
        if upstream_base_url is not None:
            rejected["upstream_base_url"] = upstream_base_url
        (fixture / lock.name).write_text(json.dumps(rejected))
        destination = temp / name
        refused(lambda: prepare.prepare(fixture, destination), "Unreviewed package source accepted")
        assert not destination.exists()
    shutil.copyfile(lock, fixture / lock.name)
    print("PASS: legacy and reviewed mirror sources accepted; unreviewed or missing provenance refused")
    original = cached.read_bytes()
    damaged = bytearray(original)
    damaged[-1] ^= 1
    cached.write_bytes(damaged)
    refused(lambda: prepare.prepare(fixture, temp / "damaged"), "Tampered package accepted")
    assert not (temp / "damaged").exists()
    cached.write_bytes(original)
    changed_lock = json.loads(lock.read_text())
    changed_lock["packages"][0]["sha256"] = "0" * 64
    (fixture / lock.name).write_text(json.dumps(changed_lock))
    refused(lambda: prepare.prepare(fixture, temp / "changed-lock"), "Changed package lock accepted")
    shutil.copyfile(lock, fixture / lock.name)
    sentinel = temp / "sentinel"
    sentinel.write_text("preserve")
    (output / "dbclient").unlink()
    (output / "dbclient").symlink_to(sentinel)
    refused(lambda: prepare.prepare(fixture, output), "Output symlink accepted")
    assert sentinel.read_text() == "preserve"
    print("PASS: verified package, ELF relocation, tampered package, changed lock, output symlink")

    setup = (ROOT / "scripts/setup-web-ssh.sh").read_text()
    subprocess.run(["sh", "-n", str(ROOT / "scripts/setup-web-ssh.sh")], check=True)
    guard = setup.split("<<'LOCAL_SHELL'\n", 1)[1].split("\nLOCAL_SHELL", 1)[0]
    expected_exec = "exec /Plugin/sr7410-ssh/web-ssh/login-shell"
    assert guard.endswith(expected_exec)
    guard = guard.removesuffix(expected_exec) + "printf '__ALLOWED__'\n"
    guard_file = temp / "guard.sh"
    guard_file.write_text(guard)

    def check(connection, allowed=False, original_command=None, tty=True, tty_var=True):
        master, slave = pty.openpty()
        env = {"PATH": "/usr/bin:/bin", "SSH_CONNECTION": connection}
        if tty_var:
            env["SSH_TTY"] = os.ttyname(slave)
        if original_command is not None:
            env["SSH_ORIGINAL_COMMAND"] = original_command
        try:
            result = subprocess.run(["sh", str(guard_file)], env=env,
                                    stdin=slave if tty else subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3)
            assert (result.returncode == 0 and result.stdout == b"__ALLOWED__") == allowed, (connection, result)
        finally:
            os.close(master)
            os.close(slave)

    check("127.0.0.1 40000 127.0.0.1 22", allowed=True)
    check("::1 40000 ::1 22", allowed=True)
    for invalid in (
        "203.0.113.7 40000 127.0.0.1 22", "127.0.0.1 40000 192.0.2.4 22",
        "127.0.0.1 40000 127.0.0.1 2222", "",
        "127.0.0.1 40000 127.0.0.1 22 extra", "127.0.0.1 * 127.0.0.1 22",
        "127.0.0.1 bad 127.0.0.1 22", "127.0.0.1 1;id 127.0.0.1 22",
    ):
        check(invalid)
    check("127.0.0.1 40000 127.0.0.1 22", original_command="id")
    check("127.0.0.1 40000 127.0.0.1 22", tty=False)
    check("127.0.0.1 40000 127.0.0.1 22", tty_var=False)
    print("PASS: shell syntax, loopback PTY allowed, remote peer/target/port/exec/non-PTY/malformed connection refused")
