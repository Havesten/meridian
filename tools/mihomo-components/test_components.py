"""Offline Linux integration tests for the three real component executables."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request


SECRET = "ab" * 32  # Public test fixture, never a deployment credential.
UUID = "a0730b8d-4c92-44a7-9bba-f610b60077f6"


def port(udp=False):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise AssertionError("Unexpected EOF")
        data.extend(chunk)
    return bytes(data)


def encode_addr(host, target_port):
    try:
        address = b"\x01" + socket.inet_aton(host)
    except OSError:
        name = host.encode("idna")
        assert 0 < len(name) <= 255
        address = b"\x03" + bytes([len(name)]) + name
    return address + struct.pack("!H", target_port)


def read_addr(sock):
    family = read_exact(sock, 1)
    if family == b"\x01":
        host = socket.inet_ntoa(read_exact(sock, 4))
    elif family == b"\x03":
        host = read_exact(sock, read_exact(sock, 1)[0]).decode()
    elif family == b"\x04":
        host = socket.inet_ntop(socket.AF_INET6, read_exact(sock, 16))
    else:
        raise AssertionError("Invalid SOCKS address")
    return host, struct.unpack("!H", read_exact(sock, 2))[0]


def socks_connect(listen, host, target, command=1, username=None, password=None):
    conn = socket.create_connection(("127.0.0.1", listen), timeout=8)
    conn.settimeout(8)
    if username is None:
        conn.sendall(b"\x05\x01\x00")
        assert read_exact(conn, 2) == b"\x05\x00"
    else:
        conn.sendall(b"\x05\x01\x02")
        assert read_exact(conn, 2) == b"\x05\x02"
        u, p = username.encode(), password.encode()
        conn.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        result = read_exact(conn, 2)
        if result != b"\x01\x00":
            conn.close()
            raise PermissionError("SOCKS authentication rejected")
    conn.sendall(b"\x05" + bytes([command, 0]) + encode_addr(host, target))
    assert read_exact(conn, 3) == b"\x05\x00\x00"
    return conn, read_addr(conn)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            try:
                data = self.request.recv(65535)
            except OSError:
                return
            if not data:
                return
            self.request.sendall(data)


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Processes:
    def __init__(self, root):
        self.root = root
        self.items = []

    def start(self, binary, config, env=None, label="core"):
        home = self.root / (label + "-home")
        home.mkdir()
        path = home / "config.json"
        path.write_text(json.dumps(config))
        log = open(self.root / (label + ".log"), "wb")
        process = subprocess.Popen([str(binary), "-d", str(home), "-f", str(path)], env=env, stdout=log, stderr=subprocess.STDOUT)
        self.items.append((process, log, label))
        return process

    def close(self):
        for process, _, _ in reversed(self.items):
            if process.poll() is None:
                process.terminate()
        for process, log, _ in reversed(self.items):
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
            log.close()


def wait_http(listen, component=None, bridge=False, timeout=25):
    deadline = time.monotonic() + timeout
    error = None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    while time.monotonic() < deadline:
        try:
            with opener.open("http://127.0.0.1:%d/version" % listen, timeout=1) as response:
                value = json.load(response)
                if component and value.get("component_id") != component:
                    raise AssertionError(value)
                if component and not value.get("component_ready"):
                    raise AssertionError(value)
                if bridge and not value.get("bridge_ready"):
                    raise AssertionError(value)
                return value
        except Exception as caught:
            error = caught
            time.sleep(.1)
    raise AssertionError("Core readiness timed out: %r" % error)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--in-network-namespace", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    # Host firewall filters can silently drop loopback UDP above ordinary MTU
    # sizes. A fresh namespace gives the test a controlled, offline network and
    # leaves host routing and firewall state untouched.
    if not args.in_network_namespace:
        if sys.platform != "linux" or os.geteuid() != 0:
            parser.error("Run as Linux root so integration tests can create a private network namespace")
        os.execvp("unshare", ["unshare", "--net", sys.executable, str(Path(__file__).resolve()), *sys.argv[1:], "--in-network-namespace"])
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    binaries = {role: args.artifacts / ("meridian-" + role + "-linux-amd64") for role in ("base", "quic", "tun")}
    for binary in list(binaries.values()) + [args.reference]:
        binary.chmod(binary.stat().st_mode | 0o111)
    results = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(2)
        for size in (1, 1200, 4000, 8192):
            payload = os.urandom(size)
            sender.sendto(payload, receiver.getsockname())
            assert receiver.recvfrom(65535)[0] == payload, "Native loopback UDP baseline failed"
    results.append({"test": "isolated-native-udp-baseline", "ok": True, "payload_sizes": [1, 1200, 4000, 8192]})
    with tempfile.TemporaryDirectory(prefix="meridian-components-") as temp:
        root = Path(temp)
        procs = Processes(root)
        environment = dict(os.environ, MERIDIAN_QUIC_BRIDGE_PORT=str(port()), MERIDIAN_QUIC_BRIDGE_SECRET=SECRET)
        try:
            for role, binary in binaries.items():
                info = json.loads(subprocess.check_output([str(binary), "--component-info"], text=True))
                assert info["id"] == role and info["version"].endswith("-" + role)
                results.append({"test": "identity-" + role, "ok": True, "info": info})

            def validate(role, label, extra, valid, env=None, contains=None):
                home = root / ("validate-" + label)
                home.mkdir()
                config = {"mode": "rule", "log-level": "warning", "dns": {"enable": False}, "rules": ["MATCH,DIRECT"], **extra}
                cfg = home / "config.json"
                cfg.write_text(json.dumps(config))
                result = subprocess.run([str(binaries[role]), "-t", "-d", str(home), "-f", str(cfg)], env=env, capture_output=True, text=True, timeout=20)
                assert (result.returncode == 0) == valid, (label, result.stdout, result.stderr)
                if contains:
                    assert contains in result.stdout + result.stderr, (label, result.stdout, result.stderr)
                results.append({"test": label, "ok": True})

            hy = {"name": "fixture", "type": "hysteria2", "server": "127.0.0.1", "port": 443, "password": UUID, "skip-cert-verify": True}
            for role in binaries:
                validate(role, "minimal-" + role, {}, True, environment)
            validate("base", "disabled-quic-preserves-config", {"proxies": [hy]}, True)
            validate("base", "quic-bridge-config", {"proxies": [hy]}, True, environment)
            validate("base", "base-rejects-tun", {"tun": {"enable": True}}, False, contains="TUN")
            validate("quic", "quic-rejects-tun", {"tun": {"enable": True}}, False, environment, "TUN")
            validate("tun", "tun-rejects-quic", {"proxies": [hy]}, False, environment, "hysteria2")
            validate("base", "reject-unsupported-protocol", {"proxies": [{"name": "unknown", "type": "wireguard"}]}, False, environment, "wireguard")
            validate("quic", "mixed-inline-provider", {"proxy-providers": {"fixture": {"type": "inline", "payload": [hy, {"name": "base-only", "type": "socks5", "server": "127.0.0.1", "port": 9}]}}}, True, environment)
            validate("quic", "empty-quic-subset", {"proxy-providers": {"fixture": {"type": "inline", "payload": [{"name": "base-only", "type": "socks5", "server": "127.0.0.1", "port": 9}]}}}, True, environment)

            cert, key = root / "cert.pem", root / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
            server_controller, hy_port, tuic_port = port(), port(True), port(True)
            server_cfg = {"log-level": "warning", "external-controller": "127.0.0.1:%d" % server_controller,
                          "dns": {"enable": False}, "rules": ["MATCH,DIRECT"], "listeners": [
                              {"name": "fixture-hy2", "type": "hysteria2", "listen": "127.0.0.1", "port": hy_port, "users": {"fixture": UUID}, "certificate": cert.read_text(), "private-key": key.read_text()},
                              {"name": "fixture-tuic", "type": "tuic", "listen": "127.0.0.1", "port": tuic_port, "users": {UUID: UUID}, "certificate": cert.read_text(), "private-key": key.read_text(), "alpn": ["h3"], "congestion-controller": "cubic"}]}
            procs.start(args.reference, server_cfg, label="reference")
            wait_http(server_controller)
            provider_hy = {**hy, "name": "same-visible-name", "port": hy_port}
            provider_tuic = {"name": "same-visible-name", "type": "tuic", "server": "127.0.0.1", "port": tuic_port, "uuid": UUID, "password": UUID, "skip-cert-verify": True, "alpn": ["h3"], "congestion-controller": "cubic", "udp-relay-mode": "native"}
            providers = {"hy-provider": {"type": "inline", "payload": [provider_hy, {"name": "non-quic", "type": "socks5", "server": "127.0.0.1", "port": 9}]}, "tuic-provider": {"type": "inline", "payload": [provider_tuic]}}
            helper_controller = port()
            helper_cfg = {"log-level": "warning", "external-controller": "127.0.0.1:%d" % helper_controller, "dns": {"enable": False}, "proxy-providers": providers, "rules": ["MATCH,REJECT"]}
            procs.start(binaries["quic"], helper_cfg, environment, "quic")
            wait_http(helper_controller, "quic", True)
            base_controller, hy_socks, tuic_socks = port(), port(), port()
            base_cfg = {"log-level": "warning", "external-controller": "127.0.0.1:%d" % base_controller, "dns": {"enable": False}, "proxy-providers": providers,
                        "proxy-groups": [{"name": "HY", "type": "select", "use": ["hy-provider"], "filter": "^same-visible-name$"}, {"name": "TUIC", "type": "select", "use": ["tuic-provider"]}],
                        "listeners": [{"name": "hy-loopback", "type": "socks", "listen": "127.0.0.1", "port": hy_socks, "proxy": "HY", "udp": True}, {"name": "tuic-loopback", "type": "socks", "listen": "127.0.0.1", "port": tuic_socks, "proxy": "TUIC", "udp": True}], "rules": ["MATCH,REJECT"]}
            procs.start(binaries["base"], base_cfg, environment, "base")
            wait_http(base_controller, "base")
            tcp = TCPServer(("127.0.0.1", 0), TCPHandler)
            udp = socketserver.ThreadingUDPServer(("127.0.0.1", 0), UDPHandler)
            udp.daemon_threads = True
            for server in [tcp, udp]:
                threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                disabled_controller, disabled_socks = port(), port()
                disabled_cfg = {"log-level": "warning", "external-controller": "127.0.0.1:%d" % disabled_controller,
                                "dns": {"enable": False}, "proxies": [{**hy, "port": hy_port}],
                                "listeners": [{"name": "disabled-quic", "type": "socks", "listen": "127.0.0.1",
                                               "port": disabled_socks, "proxy": "fixture", "udp": True}],
                                "rules": ["MATCH,DIRECT"]}
                disabled_environment = {k: v for k, v in os.environ.items() if not k.startswith("MERIDIAN_QUIC_BRIDGE_")}
                procs.start(binaries["base"], disabled_cfg, disabled_environment, "disabled-quic")
                wait_http(disabled_controller, "base")
                conn, _ = socks_connect(disabled_socks, "127.0.0.1", tcp.server_address[1])
                with conn:
                    conn.sendall(b"must-not-fall-back-to-direct")
                    try:
                        assert conn.recv(64) == b"", "Disabled QUIC unexpectedly forwarded TCP"
                    except ConnectionResetError:
                        pass
                control, bound = socks_connect(disabled_socks, "0.0.0.0", 0, command=3)
                with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(.4)
                    client.sendto(b"\0\0\0" + encode_addr("127.0.0.1", udp.server_address[1]) + b"must-reject", bound)
                    try:
                        client.recvfrom(1024)
                        raise AssertionError("Disabled QUIC unexpectedly forwarded UDP")
                    except socket.timeout:
                        pass
                results.append({"test": "disabled-quic-tcp-udp-fail-closed-with-direct-rule", "ok": True})
                for label, listen in [("hy2", hy_socks), ("tuic", tuic_socks)]:
                    conn, _ = socks_connect(listen, "127.0.0.1", tcp.server_address[1])
                    with conn:
                        payload = ("Meridian real " + label + " TCP").encode() * 300
                        conn.sendall(payload)
                        assert read_exact(conn, len(payload)) == payload
                    results.append({"test": label + "-real-tcp-through-base-and-helper", "ok": True})
                    conn, _ = socks_connect(listen, "localhost", tcp.server_address[1])
                    with conn:
                        payload = os.urandom(65536)
                        conn.sendall(payload)
                        assert read_exact(conn, len(payload)) == payload
                    results.append({"test": label + "-domain-target-tcp-through-base-and-helper", "ok": True, "payload_bytes": 65536})
                    control, bound = socks_connect(listen, "0.0.0.0", 0, command=3)
                    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                        client.bind(("127.0.0.1", 0))
                        client.settimeout(8)
                        # The pinned sing-quic HY2 implementation explicitly
                        # caps UDP payloads at 4096 bytes. Verify its exact
                        # boundary and TUIC fragmentation above ordinary MTU.
                        udp_sizes = (1, 1200, 4000, 4096) if label == "hy2" else (1, 1200, 4000, 8192)
                        for size in udp_sizes:
                            print("Testing", label, "UDP payload", size, flush=True)
                            payload = os.urandom(size)
                            client.sendto(b"\0\0\0" + encode_addr("127.0.0.1", udp.server_address[1]) + payload, bound)
                            packet, _ = client.recvfrom(65535)
                            assert packet[10:] == payload
                    results.append({"test": label + "-real-udp-through-base-and-helper", "ok": True, "payload_sizes": list(udp_sizes)})
                digest = hashlib.sha256(("hy-provider\0same-visible-name").encode()).hexdigest()
                for label, user, password in [("wrong-secret", digest, "cd" * 32), ("unknown-node", "0" * 64, SECRET), ("provider-namespace-isolation", hashlib.sha256(("wrong-provider\0same-visible-name").encode()).hexdigest(), SECRET)]:
                    try:
                        socks_connect(int(environment["MERIDIAN_QUIC_BRIDGE_PORT"]), "127.0.0.1", tcp.server_address[1], username=user, password=password)
                        raise AssertionError("Unauthorized bridge request accepted")
                    except PermissionError:
                        results.append({"test": label, "ok": True})
                association, endpoint = socks_connect(int(environment["MERIDIAN_QUIC_BRIDGE_PORT"]), "0.0.0.0", 0, command=3, username=digest, password=SECRET)
                association.close()
                time.sleep(.2)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(.3)
                    client.sendto(b"\0\0\0" + encode_addr("127.0.0.1", udp.server_address[1]) + b"closed", endpoint)
                    try:
                        client.recvfrom(1024)
                        raise AssertionError("Closed association remained active")
                    except socket.timeout:
                        pass
                results.append({"test": "udp-association-closes-with-control", "ok": True})
            finally:
                for server in [tcp, udp]:
                    server.shutdown()
                    server.server_close()
            # Read memory only after the real mixed-protocol traffic completed.
            memory = {}
            for process, _, label in procs.items:
                lines = Path("/proc/%d/status" % process.pid).read_text().splitlines()
                memory[label] = {line.split(":", 1)[0]: line.split(":", 1)[1].strip() for line in lines if line.startswith(("VmRSS:", "VmHWM:", "Threads:"))}
            results.append({"test": "loaded-process-memory-snapshot", "ok": True, "processes": memory})
        except Exception:
            for _, _, label in procs.items:
                log = root / (label + ".log")
                print("LOG", label, log.read_text(errors="replace")[-12000:])
            raise
        finally:
            procs.close()
    report = {"ok": True, "tests": results, "test_count": len(results), "network": "private network namespace; loopback only; no router or internet access", "scope": "Real amd64 core integration; arm64 ELF and catalog checked separately",
              "protocol_limits": {"hysteria2_udp_payload_bytes": 4096, "reason": "Pinned sing-quic hysteria2/internal/protocol.MaxUDPSize"}}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
