"""Offline real-core checks for bounded summaries and domain evaluation."""
import argparse
import json
import pathlib
import tempfile
import threading
import time
from urllib.parse import quote

from test_loopback import (EchoTCP, TCPEchoServer, UnixHTTPConnection, free_port,
                           running_core, socks, wait_forwarding)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=pathlib.Path)
    binary = parser.parse_args().binary.resolve(strict=True)
    echo = TCPEchoServer(("127.0.0.1", 0), EchoTCP)
    threading.Thread(target=echo.serve_forever, daemon=True).start()
    connections = []
    try:
        with tempfile.TemporaryDirectory(prefix="meridian-core-management-") as temporary:
            root = pathlib.Path(temporary)
            control = root / "controller.sock"
            port = free_port()
            hosts = {f"active-{i}.traffic.test": "127.0.0.1" for i in range(80)}
            config = {"mixed-port": port, "bind-address": "127.0.0.1",
                      "external-controller-unix": str(control), "allow-lan": False,
                      "log-level": "warning", "mode": "rule", "ipv6": False,
                      "hosts": hosts, "rule-providers": {
                          "fixture-domain": {"type": "inline", "behavior": "domain",
                                               "payload": ["+.blocked.example"]}},
                      "rules": ["IP-CIDR,198.51.100.0/24,DIRECT,no-resolve",
                                "RULE-SET,fixture-domain,REJECT",
                                "DOMAIN-SUFFIX,example.net,DIRECT", "MATCH,DIRECT"]}

            def request(path):
                connection = UnixHTTPConnection(control)
                try:
                    connection.request("GET", path)
                    response = connection.getresponse()
                    raw = response.read()
                    return response.status, json.loads(raw), len(raw)
                finally:
                    connection.close()

            with running_core(binary, root / "core", config, port):
                wait_forwarding(port, "active-0.traffic.test", echo.server_address[1])
                before = request("/rules")[1]
                status, result, _ = request("/rules/inspect?domain=sub.blocked.example")
                assert status == 200 and result["mode"] == "configuration"
                assert result["matches"][0]["rule"] == "RuleSet,fixture-domain"
                assert result["matches"][0]["policy"] == "REJECT"
                assert result["matches"][0]["unresolved_before"] == 1
                assert result["complete"] is False and result["skipped_count"] == 1
                assert request("/rules")[1] == before, "inspection changed rule hit statistics"
                for invalid in ["../host", "-bad.example", "bad..example", "host:443", "bad\nhost"]:
                    assert request("/rules/inspect?domain=" + quote(invalid))[0] == 400
                for i in range(60):
                    connection, _ = socks(port, f"active-{i}.traffic.test", echo.server_address[1])
                    connection.sendall(b"x")
                    assert connection.recv(1) == b"x"
                    connections.append(connection)
                full = request("/connections")
                status, summary, compact_bytes = request("/connections/summary?limit=30")
                assert status == 200 and summary["connectionCount"] >= 60
                assert len(summary["connections"]) == 30
                assert all(set(record) == {"metadata", "rule", "rulePayload", "chains"}
                           for record in summary["connections"])
                assert compact_bytes < full[2] / 2, "summary was not materially bounded"
                for field in ["uploadTotal", "downloadTotal", "proxyUploadTotal",
                              "proxyDownloadTotal", "directUploadTotal", "directDownloadTotal"]:
                    assert summary[field] == full[1][field], field
                count_only = request("/connections/summary?limit=0")[1]
                assert count_only["connections"] == [] and count_only["connectionCount"] >= 60
                for value in ["31", "-1", "bad"]:
                    assert request("/connections/summary?limit=" + value)[0] == 400
                print(json.dumps({"ok": True, "active_connections": summary["connectionCount"],
                                  "retained_details": len(summary["connections"]),
                                  "full_bytes": full[2], "summary_bytes": compact_bytes,
                                  "domain_rule_set": True, "side_effect_free": True}))
    finally:
        for connection in connections:
            connection.close()
        echo.shutdown()
        echo.server_close()


if __name__ == "__main__":
    main()
