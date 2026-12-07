"""Exercise real TUN -> base SOCKS -> TCP/UDP traffic in disposable netns."""
import argparse
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

from test_components import Processes, TCPHandler, TCPServer, UDPHandler, port, read_exact, wait_http


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def server():
    class UDPServer(socketserver.ThreadingUDPServer):
        max_packet_size = 65535
        daemon_threads = True
    tcp = TCPServer(("203.0.113.9", 0), TCPHandler)
    udp = UDPServer(("203.0.113.9", 0), UDPHandler)
    for listener in (tcp, udp):
        threading.Thread(target=listener.serve_forever, daemon=True).start()
    print(json.dumps({"tcp": tcp.server_address[1], "udp": udp.server_address[1]}), flush=True)
    signal.pause()


def policy_rules():
    return [line for line in run("ip", "-4", "rule", "show").splitlines()
            if 19000 <= int(line.split(":", 1)[0]) <= 19010]


def inside(artifacts, report):
    run("ip", "link", "set", "lo", "up")
    peer = subprocess.Popen(["unshare", "-n", "--", "sleep", "120"])
    echo = None
    results = []
    try:
        deadline = time.monotonic() + 3
        while os.readlink(f"/proc/{peer.pid}/ns/net") == os.readlink("/proc/self/ns/net"):
            assert time.monotonic() < deadline
            time.sleep(.02)
        run("ip", "link", "add", "wan0", "type", "veth", "peer", "name", "peer0")
        run("ip", "link", "set", "peer0", "netns", str(peer.pid))
        run("ip", "addr", "add", "198.51.100.1/30", "dev", "wan0")
        run("ip", "link", "set", "wan0", "up")
        run("ip", "route", "add", "default", "via", "198.51.100.2", "dev", "wan0")
        for command in (("ip", "link", "set", "lo", "up"),
                        ("ip", "addr", "add", "203.0.113.9/32", "dev", "lo"),
                        ("ip", "addr", "add", "198.51.100.2/30", "dev", "peer0"),
                        ("ip", "link", "set", "peer0", "up")):
            run("nsenter", "-t", str(peer.pid), "-n", "--", *command)
        echo = subprocess.Popen(["nsenter", "-t", str(peer.pid), "-n", "--", sys.executable, str(Path(__file__).resolve()),
                                 "--server"], stdout=subprocess.PIPE, text=True)
        endpoints = json.loads(echo.stdout.readline())
        run("ip", "rule", "add", "pref", "18990", "fwmark", "0x4d52", "lookup", "main")
        with tempfile.TemporaryDirectory(prefix="meridian-tun-forward-") as td:
            root = Path(td)
            processes = Processes(root)
            try:
                socks, api = port(), port()
                processes.start(artifacts / "meridian-base-linux-amd64", {
                    "socks-port": socks, "external-controller": f"127.0.0.1:{api}",
                    "log-level": "warning", "routing-mark": 19794,
                    "dns": {"enable": False}, "rules": ["MATCH,DIRECT"]}, label="base")
                wait_http(api, "base")
                for stack in ("system", "gvisor", "mixed"):
                    api = port()
                    core = processes.start(artifacts / "meridian-tun-linux-amd64", {
                        "external-controller": f"127.0.0.1:{api}", "log-level": "warning",
                        "dns": {"enable": False},
                        "proxies": [{"name": "base", "type": "socks5", "server": "127.0.0.1", "port": socks, "udp": True}],
                        "rules": ["MATCH,base"],
                        "tun": {"enable": True, "device": "meridian0", "stack": stack, "auto-route": True,
                                "auto-detect-interface": False, "strict-route": True, "auto-redirect": False,
                                "inet4-address": ["198.18.0.1/30"], "route-address": ["203.0.113.0/24"],
                                "iproute2-table-index": 18088, "iproute2-rule-index": 19000}}, label=stack)
                    wait_http(api, "tun")
                    with socket.socket() as client:
                        client.settimeout(10)
                        client.bind(("198.18.0.1", 0))
                        client.connect(("203.0.113.9", endpoints["tcp"]))
                        payload = os.urandom(64 * 1024)
                        client.sendall(payload)
                        assert read_exact(client, len(payload)) == payload
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                        client.settimeout(10)
                        client.bind(("198.18.0.1", 0))
                        for size in (1, 1200, 8192):
                            payload = os.urandom(size)
                            client.sendto(payload, ("203.0.113.9", endpoints["udp"]))
                            assert client.recvfrom(65535)[0] == payload
                    core.kill()
                    core.wait(timeout=5)
                    residual = policy_rules()
                    # This fixture models crash cleanup only in its private
                    # namespace. The real manager has separate tests.
                    for line in residual:
                        run("ip", "-4", "rule", "del", "pref", line.split(":", 1)[0])
                    assert policy_rules() == []
                    assert subprocess.run(["ip", "link", "show", "meridian0"], capture_output=True).returncode != 0
                    results.append({"stack": stack, "ok": True, "tcp_bytes": 65536, "udp_payload_sizes": [1, 1200, 8192],
                                    "path": "client -> real TUN -> base SOCKS -> veth peer echo; base mark bypasses TUN",
                                    "sigkill_residual_rules": residual, "isolated_fallback_cleanup": True})
            except Exception:
                for _, _, label in processes.items:
                    print(label, (root / (label + ".log")).read_text(errors="replace")[-10000:])
                raise
            finally:
                processes.close()
        report.write_text(json.dumps({"ok": True, "network_namespace": "two disposable namespaces; host network untouched",
                                      "tests": results}, indent=2) + "\n")
    finally:
        if echo is not None:
            echo.terminate()
            echo.wait(timeout=5)
        peer.terminate()
        peer.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--inside", action="store_true")
    parser.add_argument("--server", action="store_true")
    args = parser.parse_args()
    if args.server:
        server()
    elif args.inside:
        inside(args.artifacts, args.report)
    else:
        subprocess.run(["unshare", "-n", "--", sys.executable, str(Path(__file__).resolve()), "--inside",
                        "--artifacts", str(args.artifacts.resolve()), "--report", str(args.report.resolve())], check=True)


if __name__ == "__main__":
    main()
