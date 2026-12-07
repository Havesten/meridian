"""Offline real-core regression. Run on Linux/WSL with the patched Linux core."""
import argparse
import contextlib
import http.client
import json
import pathlib
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time


class EchoTCP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            while True:
                data = self.request.recv(65536)
                if not data:
                    return
                self.request.sendall(data)
        except (OSError, TimeoutError):
            pass


class EchoUDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, connection = self.request
        connection.sendto(data, self.client_address)


class TCPEchoServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=3)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def free_port():
    with socket.socket() as connection:
        connection.bind(("127.0.0.1", 0))
        return connection.getsockname()[1]


def receive_exact(connection, count):
    data = b""
    while len(data) < count:
        part = connection.recv(count - len(data))
        if not part:
            raise EOFError("local SOCKS connection closed")
        data += part
    return data


def receive_socks_address(connection):
    header = receive_exact(connection, 4)
    if header[:3] != b"\x05\x00\x00":
        raise AssertionError("local SOCKS handshake refused")
    if header[3] == 1:
        address = socket.inet_ntoa(receive_exact(connection, 4))
    elif header[3] == 4:
        address = socket.inet_ntop(socket.AF_INET6, receive_exact(connection, 16))
    else:
        address = receive_exact(connection, receive_exact(connection, 1)[0]).decode()
    return address, struct.unpack("!H", receive_exact(connection, 2))[0]


def socks(port, host, destination, command=1):
    connection = socket.create_connection(("127.0.0.1", port), timeout=3)
    connection.sendall(b"\x05\x01\x00")
    assert receive_exact(connection, 2) == b"\x05\x00"
    name = host.encode("ascii")
    connection.sendall(bytes([5, command, 0, 3, len(name)]) + name + struct.pack("!H", destination))
    bound = receive_socks_address(connection)
    return connection, bound


def tcp_roundtrip(port, host, destination, data):
    connection, _ = socks(port, host, destination)
    with connection:
        connection.sendall(data)
        assert receive_exact(connection, len(data)) == data, "forwarded TCP payload changed"


def wait_forwarding(port, host, destination):
    # Upstream binds listeners before provider initialization and runtime.GC.
    # One successful real request establishes Running; actual checks never retry.
    deadline = time.monotonic() + 8
    while True:
        try:
            tcp_roundtrip(port, host, destination, b"ready")
            return
        except (OSError, EOFError):
            assert time.monotonic() < deadline, "core listener never became routable"
            time.sleep(0.03)


def udp_roundtrip(port, host, destination, data, rejected=False):
    control, bound = socks(port, "0.0.0.0", 0, command=3)
    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(0.35 if rejected else 3)
        name = host.encode("ascii")
        packet = bytes([0, 0, 0, 3, len(name)]) + name + struct.pack("!H", destination) + data
        udp.sendto(packet, ("127.0.0.1", bound[1]))
        try:
            response = udp.recv(65536)
        except socket.timeout:
            assert rejected, "forwarded UDP timed out"
            return
        assert not rejected, "rejected UDP reached echo server"
        assert response[:3] == b"\x00\x00\x00"
        length = {1: 4, 4: 16}.get(response[3])
        offset = 4 + length + 2 if length else 5 + response[4] + 2
        assert response[offset:] == data, "forwarded UDP payload changed"


@contextlib.contextmanager
def running_core(binary, home, config, ready_port):
    home.mkdir()
    path = home / "config.json"
    path.write_text(json.dumps(config))
    with (home / "core.log").open("wb") as log:
        process = subprocess.Popen([str(binary), "-d", str(home), "-f", str(path)], stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 10
            while True:
                if process.poll() is not None:
                    raise AssertionError("isolated core failed: " + (home / "core.log").read_text()[-2000:])
                try:
                    with socket.create_connection(("127.0.0.1", ready_port), timeout=0.1):
                        break
                except OSError:
                    assert time.monotonic() < deadline, "core startup timed out"
                    time.sleep(0.03)
            try:
                yield process
            except BaseException:
                log.flush()
                print("Isolated test core log: " + (home / "core.log").read_text()[-3000:], flush=True)
                raise
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=pathlib.Path)
    arguments = parser.parse_args()
    binary = arguments.binary.resolve(strict=True)
    tcp = TCPEchoServer(("127.0.0.1", 0), EchoTCP)
    udp = socketserver.ThreadingUDPServer(("127.0.0.1", 0), EchoUDP)
    udp.daemon_threads = True
    for server in [tcp, udp]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix="zxtraffic-loopback-") as temporary:
            root = pathlib.Path(temporary)
            upstream, mixed = free_port(), free_port()
            control = root / "control.sock"
            hosts = {name + ".traffic.test": "127.0.0.1" for name in ["direct", "proxy", "reject", "drop"]}
            common = {"bind-address": "127.0.0.1", "allow-lan": False, "mode": "rule", "log-level": "debug", "ipv6": False, "hosts": hosts, "udp-timeout": 1}
            upstream_config = dict(common, **{"mixed-port": upstream, "rules": ["MATCH,DIRECT"]})
            config = dict(common, **{
                "mixed-port": mixed, "external-controller-unix": str(control),
                # Misleading user names must not influence classification.
                "proxies": [{"name": "DIRECT", "type": "socks5", "server": "127.0.0.1", "port": upstream, "udp": True}, {"name": "custom-direct-adapter", "type": "direct"}],
                "proxy-groups": [{"name": "proxy-group", "type": "select", "proxies": ["DIRECT"]}, {"name": "proxy-named-direct-group", "type": "select", "proxies": ["custom-direct-adapter"]}],
                "rules": ["DOMAIN,proxy.traffic.test,proxy-group", "DOMAIN,direct.traffic.test,proxy-named-direct-group", "DOMAIN,reject.traffic.test,REJECT", "DOMAIN,drop.traffic.test,REJECT-DROP", "MATCH,REJECT"]
            })
            # Mihomo reserves DIRECT, so the real proxy gets a misleading DIRECT-like name.
            config["proxies"][0]["name"] = "DIRECT misleading actual proxy"
            config["proxy-groups"][0]["proxies"] = ["DIRECT misleading actual proxy"]

            def request(method="GET", path="/connections"):
                connection = UnixHTTPConnection(control)
                try:
                    connection.request(method, path)
                    response = connection.getresponse()
                    payload = response.read()
                    assert response.status in (200, 204), "controller request failed"
                    return json.loads(payload) if payload else None
                finally:
                    connection.close()

            keys = ["uploadTotal", "downloadTotal", "proxyUploadTotal", "proxyDownloadTotal", "directUploadTotal", "directDownloadTotal"]

            def settled(expected):
                deadline = time.monotonic() + 4
                while True:
                    snapshot = request()
                    actual = {key: snapshot[key] for key in expected}
                    if actual == expected:
                        return snapshot
                    assert time.monotonic() < deadline, f"traffic counters mismatch: expected {expected}, got {actual}"
                    time.sleep(0.03)

            def run_checks():
                assert {key: request()[key] for key in keys} == dict.fromkeys(keys, 0)
                wait_forwarding(mixed, "direct.traffic.test", tcp.server_address[1])
                request("DELETE")
                expected = {key: request()[key] for key in keys}
                assert expected["proxyUploadTotal"] == expected["proxyDownloadTotal"] == 0
                for category in ["direct", "proxy"]:
                    for length in [1, 257, 4097, 61]:
                        data = bytes((i % 251 for i in range(length)))
                        tcp_roundtrip(mixed, category + ".traffic.test", tcp.server_address[1], data)
                        expected["uploadTotal"] += length
                        expected["downloadTotal"] += length
                        expected[category + "UploadTotal"] += length
                        expected[category + "DownloadTotal"] += length
                    snapshot = settled(expected)
                    deadline = time.monotonic() + 4
                    while snapshot["connections"]:
                        assert time.monotonic() < deadline, "closed TCP connections lingered"
                        time.sleep(0.03)
                        snapshot = request()
                    assert all(snapshot[key] == expected[key] for key in keys), "close lost TCP totals"
                    print("PASS short TCP cumulative " + category, flush=True)
                    for length in [7, 129, 997]:
                        udp_roundtrip(mixed, category + ".traffic.test", udp.server_address[1], bytes([37]) * length)
                        expected["uploadTotal"] += length
                        expected["downloadTotal"] += length
                        expected[category + "UploadTotal"] += length
                        expected[category + "DownloadTotal"] += length
                    settled(expected)
                    request("DELETE")
                    snapshot = settled(expected)
                    assert not snapshot["connections"], "forced UDP close left trackers"
                    print("PASS UDP cumulative, close retention and type classification " + category, flush=True)
                classified = {key: value for key, value in expected.items() if key not in ("uploadTotal", "downloadTotal")}
                for category in ["reject", "drop"]:
                    connection, _ = socks(mixed, category + ".traffic.test", tcp.server_address[1])
                    with connection:
                        connection.settimeout(0.2)
                        try:
                            connection.sendall(b"rejected-never-echo")
                            assert not connection.recv(64), "rejected TCP reached echo"
                        except (OSError, TimeoutError):
                            pass
                    udp_roundtrip(mixed, category + ".traffic.test", udp.server_address[1], b"rejected-udp", rejected=True)
                request("DELETE")
                settled(classified)
                print("PASS REJECT and REJECT-DROP excluded from proxy/direct totals", flush=True)
                print("PASS Unix /connections exposes additive classified counters", flush=True)

            with running_core(binary, root / "upstream", upstream_config, upstream):
                wait_forwarding(upstream, "127.0.0.1", tcp.server_address[1])
                with running_core(binary, root / "tested", config, mixed):
                    run_checks()
    finally:
        tcp.shutdown()
        udp.shutdown()
        tcp.server_close()
        udp.server_close()


if __name__ == "__main__":
    main()
