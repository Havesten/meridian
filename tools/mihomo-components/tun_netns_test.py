"""Run TUN route/mark/cleanup checks inside a disposable Linux net namespace."""
import argparse
import json
import os
from pathlib import Path
import socket
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request


MARK = "0x4d52"
PREF = "18990"
TUN_PREF = "19000"
TABLE = "18088"
TUN_RULE_LAST = int(TUN_PREF) + 10


def tun_rules():
    # sing-tun reserves offsets within this block; with index=19000 the
    # usual rules have priorities 19001, 19002 (possibly repeated), 19010.
    return [line for line in run("ip", "-4", "rule", "show").stdout.splitlines()
            if int(TUN_PREF) <= int(line.split(":", 1)[0]) <= TUN_RULE_LAST]


def run(*args, check=True):
    return subprocess.run(args, check=check, text=True, capture_output=True)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def inside(artifact_dir, report):
    run("ip", "link", "set", "lo", "up")
    run("ip", "link", "add", "lan0", "type", "dummy")
    run("ip", "link", "set", "lan0", "up")
    run("ip", "route", "add", "default", "dev", "lan0")
    run("ip", "route", "add", "203.0.113.0/24", "dev", "lo", "table", "main")
    run("ip", "rule", "add", "pref", PREF, "fwmark", MARK, "lookup", "main")
    results = []
    for stack in ("system", "gvisor", "mixed"):
        api, port = free_port(), free_port()
        with tempfile.TemporaryDirectory(prefix="meridian-tun-netns-") as td:
            root = Path(td)
            home = root / "home"
            home.mkdir()
            cfg = {
                "mode": "rule", "log-level": "warning", "external-controller": f"127.0.0.1:{api}",
                "dns": {"enable": False}, "rules": ["MATCH,DIRECT"],
                "proxies": [{"name": "base-socks", "type": "socks5", "server": "127.0.0.1", "port": port, "routing-mark": 19794}],
                "tun": {"enable": True, "device": "meridian0", "stack": stack, "auto-route": True,
                        "auto-detect-interface": False, "auto-redirect": False,
                        "inet4-address": ["198.18.0.1/30"], "route-address": ["203.0.113.0/24"],
                        "iproute2-table-index": int(TABLE), "iproute2-rule-index": int(TUN_PREF)},
            }
            config = home / "config.json"
            config.write_text(json.dumps(cfg))
            log = open(root / "core.log", "wb")
            proc = subprocess.Popen([str(artifact_dir / "meridian-tun-linux-amd64"), "-d", str(home), "-f", str(config)], stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        raise RuntimeError((root / "core.log").read_text(errors="replace"))
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{api}/version", timeout=1) as response:
                            if json.load(response).get("component_ready"):
                                break
                    except Exception:
                        time.sleep(.1)
                else:
                    raise TimeoutError("TUN core did not become ready")
                device_result = run("ip", "link", "show", "meridian0", check=False)
                link_deadline = time.monotonic() + 5
                while device_result.returncode != 0 and time.monotonic() < link_deadline and proc.poll() is None:
                    time.sleep(.05)
                    device_result = run("ip", "link", "show", "meridian0", check=False)
                if device_result.returncode != 0:
                    links = run("ip", "-brief", "link").stdout
                    raise RuntimeError("TUN device missing; links=" + links + "\n" + (root / "core.log").read_text(errors="replace"))
                device = device_result.stdout
                assert "meridian0" in device
                marked = run("ip", "route", "get", "203.0.113.9", "mark", MARK).stdout
                unmarked = run("ip", "route", "show", "table", TABLE, check=False).stdout
                assert "dev lo" in marked, marked
                rule = run("ip", "rule", "show").stdout
                tun_table = run("ip", "route", "show", "table", TABLE, check=False).stdout
                assert "dev meridian0" in unmarked, "unmarked=" + unmarked + " rules=" + run("ip", "rule", "show").stdout + " table=" + tun_table + "\n" + (root / "core.log").read_text(errors="replace")
                assert tun_rules() and TABLE in rule, rule
                results.append({"stack": stack, "ok": True, "marked_route": marked.strip(), "unmarked_route": unmarked.strip(), "tun_rule": rule.strip()})
            finally:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
                log.close()
            residual_rule = tun_rules()
            residual_table = run("ip", "route", "show", "table", TABLE).stdout.strip()
            # The host manager owns exact cleanup of this policy rule/table;
            # verify that fallback path in the disposable namespace as well.
            for line in residual_rule:
                run("ip", "-4", "rule", "del", "pref", line.split(":", 1)[0])
            if residual_table:
                run("ip", "route", "flush", "table", TABLE, check=False)
            assert tun_rules() == []
            assert run("ip", "route", "show", "table", TABLE, check=False).stdout.strip() == ""
            assert run("ip", "link", "show", "meridian0", check=False).returncode != 0
            results[-1]["cleanup"] = "TUN device and reserved rules 19000..19010/table 18088 absent; isolated test fallback is not the manager implementation"
            results[-1]["core_residual_rules"] = residual_rule
            results[-1]["core_residual_table"] = residual_table
            results[-1]["core_residual_before_manager_cleanup"] = bool(residual_rule or residual_table)
    run("ip", "rule", "del", "pref", PREF, "fwmark", MARK, "lookup", "main")
    assert run("ip", "rule", "show", "pref", PREF, check=False).stdout.strip() == ""
    Path(report).write_text(json.dumps({"ok": True, "network_namespace": "disposable; host untouched", "tests": results}, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--inside", action="store_true")
    args = parser.parse_args()
    if args.inside:
        inside(args.artifacts, args.report)
        return
    script = Path(__file__).resolve()
    subprocess.run(["unshare", "-n", "--", sys.executable, str(script), "--inside", "--artifacts", str(args.artifacts), "--report", str(args.report)], check=True)


if __name__ == "__main__":
    main()
