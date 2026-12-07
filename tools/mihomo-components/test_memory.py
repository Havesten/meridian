"""Record a comparable idle RSS snapshot; this is not a throughput benchmark."""
import argparse
import json
import os
from pathlib import Path
import tempfile
import time

from test_components import Processes, SECRET, port, wait_http


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    scenarios = {}
    for scenario, roles in (("full", ["reference"]), ("base", ["base"]), ("base_and_quic", ["quic", "base"])):
        with tempfile.TemporaryDirectory(prefix="meridian-memory-") as td:
            processes = Processes(Path(td))
            try:
                environment = dict(os.environ, MERIDIAN_QUIC_BRIDGE_PORT=str(port()), MERIDIAN_QUIC_BRIDGE_SECRET=SECRET)
                for role in roles:
                    api = port()
                    binary = args.reference if role == "reference" else args.artifacts / ("meridian-" + role + "-linux-amd64")
                    processes.start(binary, {"mode": "rule", "log-level": "warning",
                                           "external-controller": f"127.0.0.1:{api}", "dns": {"enable": False},
                                           "rules": ["MATCH,DIRECT"]}, environment, role)
                    wait_http(api, None if role == "reference" else role, role == "quic")
                time.sleep(1)
                readings = {}
                for process, _, label in processes.items:
                    values = {}
                    for line in Path(f"/proc/{process.pid}/status").read_text().splitlines():
                        if line.startswith(("VmRSS:", "VmHWM:", "Threads:")):
                            key, value = line.split(":", 1)
                            values[key] = int(value.strip().split()[0])
                    readings[label] = values
                scenarios[scenario] = {"process_count": len(readings), "rss_kib": sum(v["VmRSS"] for v in readings.values()),
                                       "processes": readings}
            finally:
                processes.close()
    report = {"ok": True, "scope": "WSL Linux amd64; same empty configuration; idle one second after readiness; no traffic",
              "note": "One process RSS snapshot; shared pages may be counted repeatedly; router memory and throughput not measured",
              "scenarios": scenarios}
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
