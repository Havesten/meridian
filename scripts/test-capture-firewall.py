#!/usr/bin/env python3
"""Model service cleanup with fake iptables only; never touches a real firewall."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FAKE = r'''#!/usr/bin/python3
import json,sys
from pathlib import Path
root=Path(__file__).resolve().parent
path=root/'firewall.json'
db=json.loads(path.read_text())
args=sys.argv[1:]
table='filter'
if args[:1]==['-t']: table=args[1]; args=args[2:]
op=args[0]
chains=db[table]
if op=='-S':
 names=[args[1]] if len(args)>1 else list(chains)
 for name in names:
  if name not in chains: sys.exit(1)
  print(('-P '+name+' ACCEPT') if name in ['PREROUTING','FORWARD','INPUT'] else '-N '+name)
  for rule in chains[name]: print('-A '+name+' '+' '.join(rule))
 sys.exit(0)
chain=args[1]; rule=args[2:]
if chain not in chains: sys.exit(1)
if op=='-D':
 if rule not in chains[chain]: sys.exit(1)
 chains[chain].remove(rule)
elif op=='-F':
 assert chain in ['MERIDIAN_NAT','MERIDIAN_QUIC','MERIDIAN_NATIVE'], 'Unrelated chain flush'
 chains[chain]=[]
elif op=='-X':
 assert chain in ['MERIDIAN_NAT','MERIDIAN_QUIC','MERIDIAN_NATIVE'], 'Unrelated chain delete'
 if chains[chain]: sys.exit(1)
 for values in chains.values():
  for value in values:
   if any(value[i] in ['-j','-g'] and value[i+1]==chain for i in range(len(value)-1)): sys.exit(1)
 del chains[chain]
else: raise AssertionError(args)
path.write_text(json.dumps(db))
'''


def main():
    with tempfile.TemporaryDirectory(prefix="meridian-capture-model-") as temporary:
        root = Path(temporary)
        fake = root / "iptables"
        fake.write_text(FAKE)
        fake.chmod(0o700)
        source = (ROOT / "scripts/meridian.sh").read_text(encoding="utf-8")
        assert 'MERIDIAN_LAN_IF:-br0' in source
        assert '--lan-if "$LAN_IF"' in source
        anchor = 'case "$1" in\n    _log_writer)'
        assert source.count(anchor) == 1
        source = source.replace(anchor, '''case "$1" in
    _test-cleanup) cleanup_mihomo_redirect ;;
    _test-native) cleanup_tproxy ;;
    _test-validate) valid_capture_interface "$2" ;;
    _log_writer)''')
        script = root / "service.sh"
        script.write_text(source, encoding="utf-8")
        subprocess.run(["/bin/sh", "-n", script], check=True)
        # The router does not provide head. Expose only the external tools
        # used by these service actions, so a new dependency fails here.
        for command in ("awk", "readlink", "tr"):
            executable = shutil.which(command)
            assert executable, f"Missing test prerequisite: {command}"
            (root / command).symlink_to(executable)
        environment = {**os.environ, "PATH": str(root), "LC_ALL": "C"}
        assert subprocess.run(["/bin/sh", "-c", "command -v head"],
                              env=environment, capture_output=True).returncode != 0
        database = root / "firewall.json"

        def run(action, *args, success=True):
            result = subprocess.run(["/bin/sh", script, action, *args], env=environment,
                                    capture_output=True, text=True, timeout=15)
            assert (result.returncode == 0) == success, result.stderr
            return result.stdout

        def old_rule(interface):
            return ["-i", interface, "!", "-o", interface, "-p", "udp", "-m", "udp",
                    "--dport", "443", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"]

        unrelated_rule = old_rule("foreign-lan")
        conditional_rule = ["-s", "192.168.100.2/32", *old_rule("old-lan")]
        native_rule = ["-d", "198.19.240.0/20", "-i", "legacy-lan", "-p", "udp", "-m", "udp",
                       "--dport", "443", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"]
        quoted_rule = ["-m", "comment", "--comment", '"$(touch injected) MERIDIAN_NAT"', "-j", "OTHER_APP"]
        db = {
            "nat": {
                "PREROUTING": [
                    ["-i", "old-lan", "-j", "MERIDIAN_NAT"],
                    ["-i", "old-lan", "-j", "MERIDIAN_NAT"],
                    ["-i", "eth0.3", "-j", "MERIDIAN_NAT"],
                    ["-i", "legacy-lan", "-j", "MERIDIAN_NATIVE"],
                    ["-i", "foreign-lan", "-j", "OTHER_APP"],
                    quoted_rule,
                ],
                "CUSTOM": [["-i", "br-other", "-g", "MERIDIAN_NAT"]],
                "MERIDIAN_NAT": [["-p", "tcp", "-j", "REDIRECT", "--to-ports", "12346"]],
                "MERIDIAN_NATIVE": [],
                "OTHER_APP": [],
                "MERIDIAN_NAT_EXTRA": [["-j", "RETURN"]],
            },
            "filter": {
                "INPUT": [["-j", "SMARTHOME"], ["-j", "MERIDIAN_ACCESS"]],
                "FORWARD": [old_rule("old-lan"), old_rule("old-lan"), old_rule("eth0.3"),
                            unrelated_rule, conditional_rule, native_rule,
                            ["-i", "orphan-lan", "!", "-o", "orphan-lan", "-j", "MERIDIAN_QUIC"]],
                "CUSTOM": [["-g", "MERIDIAN_QUIC"]],
                "MERIDIAN_QUIC": [["-p", "udp", "--dport", "443", "-j", "REJECT"]],
                "SMARTHOME": [["-i", "br0", "-j", "ACCEPT"]],
                "MERIDIAN_ACCESS": [["-i", "br0", "-j", "RETURN"]],
            },
        }
        database.write_text(json.dumps(db))
        output = run("status")
        assert "mihomo transparent: ENABLED" in output
        assert "tproxy: ENABLED" in output
        run("_test-cleanup")
        cleaned = json.loads(database.read_text())
        assert "MERIDIAN_NAT" not in cleaned["nat"]
        assert "MERIDIAN_QUIC" not in cleaned["filter"]
        assert cleaned["nat"]["CUSTOM"] == []
        assert cleaned["filter"]["CUSTOM"] == []
        assert cleaned["filter"]["FORWARD"] == [unrelated_rule, conditional_rule, native_rule]
        assert cleaned["filter"]["INPUT"] == db["filter"]["INPUT"]
        assert cleaned["filter"]["SMARTHOME"] == db["filter"]["SMARTHOME"]
        assert cleaned["filter"]["MERIDIAN_ACCESS"] == db["filter"]["MERIDIAN_ACCESS"]
        assert cleaned["nat"]["MERIDIAN_NAT_EXTRA"] == db["nat"]["MERIDIAN_NAT_EXTRA"]
        assert cleaned["nat"]["PREROUTING"] == db["nat"]["PREROUTING"][3:]
        assert not (root / "injected").exists()
        run("_test-cleanup")
        assert json.loads(database.read_text()) == cleaned
        run("_test-native")
        native_cleaned = json.loads(database.read_text())
        assert "MERIDIAN_NATIVE" not in native_cleaned["nat"]
        assert native_cleaned["filter"]["FORWARD"] == [unrelated_rule, conditional_rule]
        assert "mihomo transparent: disabled" in run("status")
        print("PASS: cleanup works without head; old interfaces and owned QUIC orphans cleaned; unrelated rules preserved")

        # A bare REJECT with no owned NAT evidence belongs to an unknown policy.
        native_cleaned["filter"]["FORWARD"].append(old_rule("orphan-lan"))
        database.write_text(json.dumps(native_cleaned))
        run("_test-cleanup")
        assert json.loads(database.read_text()) == native_cleaned
        for name in ["br0", "br-lan", "eth0.100", "_lan", "123456789012345"]:
            run("_test-validate", name)
        for name in ["", "lo", ".", "..", ".lan", "-lan", "br+", "br*", "br 0", "br\t0", "eth0:1", "../br0", "桥0", "1234567890123456"]:
            run("_test-validate", name, success=False)
        print("PASS: unowned legacy policy retained; concrete interface grammar and default fallback verified")


if __name__ == "__main__":
    main()
