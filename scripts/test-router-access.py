#!/usr/bin/env python3
"""Isolated Linux firewall model tests. Never invokes the host firewall/router."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FAKE = r'''#!/usr/bin/python3
import json,sys
from pathlib import Path
root=Path(__file__).resolve().parent
family=Path(sys.argv[0]).name
path=root/(family+'.json')
db=json.loads(path.read_text()) if path.exists() else {'filter':{'INPUT':[]},'nat':{'PREROUTING':[]}}
a=sys.argv[1:]; table='filter'
if a[:1]==['-t']: table=a[1]; a=a[2:]
op,chain=a[:2]; rules=a[2:]; chains=db[table]
if (root/'fail-ip6').exists() and family=='ip6tables' and op=='-A' and chain.startswith('MERIDIAN_AC_'): sys.exit(1)
if op=='-N':
 if chain in chains: sys.exit(1)
 chains[chain]=[]
elif chain not in chains: sys.exit(1)
elif op=='-S':
 print('\n'.join('-A '+chain+' '+ ' '.join(r) for r in chains[chain])); sys.exit(0)
elif op=='-F':
 if not chain.startswith('MERIDIAN_AC_'): raise AssertionError('Refusing non-owned flush')
 chains[chain]=[]
elif op=='-C': sys.exit(0 if rules in chains[chain] else 1)
elif op=='-A': chains[chain].append(rules)
elif op=='-I':
 pos=int(rules[0])-1; chains[chain].insert(pos,rules[1:])
elif op=='-R':
 pos=int(rules[0])-1
 if pos>=len(chains[chain]): sys.exit(1)
 chains[chain][pos]=rules[1:]
elif op=='-D':
 if rules not in chains[chain]: sys.exit(1)
 chains[chain].remove(rules)
else: raise AssertionError(op)
path.write_text(json.dumps(db))
'''


def check(value, message):
    if not value:
        raise AssertionError(message)


with tempfile.TemporaryDirectory(prefix="meridian-access-model-") as temporary:
    root = Path(temporary)
    for folder in ["bin", "base", "proc", "proc/123"]:
        (root / folder).mkdir()
    for name in ["iptables", "ip6tables"]:
        target = root / "bin" / name
        target.write_text(FAKE)
        target.chmod(0o700)
    (root / "base/settings.conf").write_text("SSH_LAN_IP='192.168.5.1'\nSSH_PORT='22'\n")
    (root / "ssh.pid").write_text("123\n")

    def process(key_only=True):
        args = [str(root / "base/sbin/dropbear"), "-F", "-E"]
        if key_only:
            args += ["-s"]
        args += ["-p", "192.168.5.1:22", "-p", "127.0.0.1:22"]
        (root / "proc/123/cmdline").write_bytes(b"\0".join(a.encode() for a in args) + b"\0")

    def configuration(auth=True, port=2335, bypass=None):
        value = {"mixed-port": port, "redir-port": 12346, "dns": {"listen": "0.0.0.0:15354"}}
        if auth:
            value["authentication"] = ["remote-user:ExampleStrongPass123!"]
            value["skip-auth-prefixes"] = ["127.0.0.0/8", "::1/128"] if bypass is None else bypass
        (root / "config.yaml").write_text(json.dumps(value, indent=2) + "\n")

    def policy(ssh=True, proxy=False):
        (root / "access.conf").write_text(f"version=1\nssh_wan_enabled={int(ssh)}\nproxy_wan_enabled={int(proxy)}\n")

    source = (ROOT / "scripts/router-access.sh").read_text()
    replacements = {
        "PATH=/bin:/sbin:/usr/bin:/usr/sbin": f"PATH={root}/bin:/bin:/sbin:/usr/bin:/usr/sbin",
        "BASE=/Plugin/sr7410-ssh": f"BASE={root}/base",
        "POLICY=/Plugin/meridian/access.conf": f"POLICY={root}/access.conf",
        "CONFIG=/Plugin/meridian/mihomo/config.yaml": f"CONFIG={root}/config.yaml",
        "PIDFILE=/var/sr7410-access.pid": f"PIDFILE={root}/watcher.pid",
        "LOCK=/var/sr7410-access.apply.lock": f"LOCK={root}/lock",
        "PAUSED=/var/meridian-proxy-wan.paused": f"PAUSED={root}/paused",
        "PROC=/proc": f"PROC={root}/proc",
        "SSH_PID=/var/sr7410-ssh/dropbear.pid": f"SSH_PID={root}/ssh.pid",
        '[ "$(id -u)" = 0 ] || fail': ': # root is not needed for model tests',
    }
    for old, new in replacements.items():
        check(source.count(old) == 1, "Safety rewrite anchor changed")
        source = source.replace(old, new)
    script = root / "guard.sh"
    script.write_text(source)
    script.chmod(0o700)
    subprocess.run(["sh", "-n", script], check=True)

    def run(action="apply", success=True):
        result = subprocess.run([script, action], capture_output=True, text=True, timeout=30)
        check((result.returncode == 0) == success, f"Unexpected {action} exit: {result.returncode} {result.stderr}")
        return json.loads(result.stdout) if success else None

    def database(family="iptables"):
        return json.loads((root / "bin" / (family + ".json")).read_text())

    def verdict(family, interface, protocol, port):
        db = database(family)["filter"]
        chain = db["MERIDIAN_ACCESS"][0][-1]
        for rule in db[chain]:
            def argument(name):
                return rule[rule.index(name) + 1] if name in rule else None
            if argument("-i") not in [None, interface] or argument("-p") not in [None, protocol]:
                continue
            if argument("--dport") not in [None, str(port)]:
                continue
            ports = argument("--dports")
            if ports is not None and str(port) not in ports.split(","):
                continue
            return argument("-j")
        return "RETURN"

    process()
    configuration(False)
    first = run()
    check(first["ssh_wan_effective"] and not first["proxy_wan_effective"], "Defaults changed")
    check(first["ipv4_guarded"] and first["ipv6_guarded"], "Both IP families must be guarded")
    db = database()
    db["filter"]["INPUT"].insert(0,["-p","tcp","--dport","4443","-j","ACCEPT"])
    db["filter"]["UNRELATED"]=[["-p","tcp","--dport","8443","-j","ACCEPT"]]
    (root / "bin/iptables.json").write_text(json.dumps(db))
    check(not run("status")["ipv4_guarded"], "Guard below another rule must not claim precedence")
    check(run()["ipv4_guarded"], "Watcher should restore guard precedence")
    check(database()["filter"]["UNRELATED"]==db["filter"]["UNRELATED"], "Unrelated chains changed")
    check(verdict("iptables", "ppp0", "tcp", 22) == "ACCEPT", "IPv4 key SSH should remain reachable")
    check(verdict("ip6tables", "ppp0", "tcp", 22) == "DROP", "No IPv6 SSH listener is exposed")
    for family in ["iptables", "ip6tables"]:
        for interface in ["lo", "br0"]:
            check(verdict(family, interface, "tcp", 2335) == "RETURN", "LAN/loopback must be preserved")
        check(verdict(family, "ppp0", "tcp", 2335) == "DROP", "Unauthenticated WAN proxy exposed")
    print("PASS: defaults, dual-stack guard, LAN and local SSH preserved")

    policy(False, False)
    closed = run()
    check(not closed["ssh_wan_effective"] and not closed["proxy_wan_effective"], "Independent close failed")
    policy(True, True)
    check(not run()["proxy_wan_effective"], "Missing authentication must fail closed")
    configuration(True)
    opened = run()
    check(opened["proxy_wan_effective"], "Authenticated mixed proxy did not open")
    for family in ["iptables", "ip6tables"]:
        check(verdict(family, "ppp0", "tcp", 2335) == "ACCEPT", "Requested mixed TCP not open")
        for interface, protocol, port in [("ppp0", "udp", 2335), ("ppp0", "tcp", 12346), ("ppp0", "udp", 15354), ("eth9", "tcp", 2335)]:
            check(verdict(family, interface, protocol, port) == "DROP", "Unexpected WAN service exposure")
    print("PASS: proxy requires authentication and exposes only the fixed WAN mixed TCP port")

    check(run("pause-proxy")["proxy_paused"], "Pause flag missing")
    check(not run("status")["proxy_wan_effective"], "Pause must close active WAN proxy")
    configuration(True, bypass=["0.0.0.0/0"])
    check(not run("resume-proxy")["proxy_wan_effective"], "Broad authentication bypass accepted")
    configuration(True)
    check(run("resume-proxy")["proxy_wan_effective"], "Valid authentication did not restore desired policy")
    before4 = database()["filter"]["MERIDIAN_ACCESS"]
    before6 = database("ip6tables")["filter"]["MERIDIAN_ACCESS"]
    (root / "bin/fail-ip6").touch()
    policy(False, False)
    run(success=False)
    check(database()["filter"]["MERIDIAN_ACCESS"] == before4 and database("ip6tables")["filter"]["MERIDIAN_ACCESS"] == before6,
          "Partial preparation must not change either active chain")
    (root / "bin/fail-ip6").unlink()
    print("PASS: transition pause, bypass rejection and preparation failure preserve active policy")

    (root / "access.conf").write_text("version=1\nssh_wan_enabled=1\nproxy_wan_enabled=$(touch injected)\n")
    corrupt = run()
    check(not corrupt["policy_valid"] and not corrupt["ssh_wan_effective"] and not corrupt["proxy_wan_effective"], "Corrupt policy must fail closed")
    check(not (root / "injected").exists(), "Configuration was evaluated")
    policy(True, False)
    process(False)
    check(not run()["ssh_wan_effective"], "Password-capable SSH must never open")
    print("PASS: corrupt config is never executed; non-key-only SSH remains closed")
