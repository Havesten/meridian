"""Build isolated Meridian components from the pinned, reviewed Mihomo tree."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
SUPPORT = Path(__file__).resolve().parent
UPSTREAM_COMMIT = "0455d0d28c4526937380505153e65a843d8612e8"
CORE_VERSION = "v1.19.34-meridian.4"
RELEASE_VERSION = "1.2"
TAGS = ["with_low_memory", "no_tailscale", "no_easytier", "no_zerotier", "no_fake_tcp"]
COMMON = {"socks5", "http", "direct", "dns", "reject", "rematch"}
PROTOCOLS = {"base": COMMON | {"ss", "vmess", "vless", "trojan", "anytls"},
             "quic": COMMON | {"hysteria2", "tuic"}, "tun": {"socks5", "direct", "reject"}}
CAPABILITIES = {
    "base": ["http", "socks5", "redirect", "dns", "rules", "ss", "vmess", "vless", "trojan", "anytls", "quic-bridge-client-v1", "low-memory"],
    "quic": ["hysteria2", "tuic", "quic-bridge-server-v1", "tcp", "udp", "low-memory"],
    "tun": ["tun", "tun-system", "tun-gvisor", "tun-mixed", "socks5", "direct", "reject", "low-memory"],
}
OUTBOUND_FILES = {
    "ss": "shadowsocks.go", "vmess": "vmess.go", "vless": "vless.go", "trojan": "trojan.go", "anytls": "anytls.go",
    "hysteria2": "hysteria2.go", "tuic": "tuic.go", "socks5": "socks5.go", "http": "http.go",
    "direct": "direct.go", "dns": "dns.go", "reject": "reject.go", "rematch": "rematch.go",
}
OUTBOUND_SUPPORT = {"base.go", "util.go", "singmux.go", "ech.go", "reality.go", "jls.go", "restls.go", "shadowtls.go", "tlsmirror.go"}
INBOUND_SUPPORT = {"base.go", "auth.go", "http.go", "mixed.go", "socks.go", "redir.go", "tproxy.go", "tunnel.go", "reality.go"}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise RuntimeError("Source pin drift at: " + old[:90])
    return text.replace(old, new, 1)


def edit(path, function):
    path.write_text(function(path.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")


def filter_switch(text, allow):
    start = text.index("\tswitch proxyType {")
    stop = text.index("\n\tdefault:", start)
    body = text[start:stop]
    matches = list(re.finditer(r'(?m)^\tcase "([^"]+)":', body))
    kept = body[:matches[0].start()]
    for i, match in enumerate(matches):
        if match.group(1) in allow:
            kept += body[match.start():matches[i + 1].start() if i + 1 < len(matches) else len(body)]
    return text[:start] + kept + text[stop:]


def replace_function(text, name, body):
    match = re.search(r'(?m)^func ' + re.escape(name) + r'\([^\n]+\{', text)
    if not match:
        raise RuntimeError("Missing function " + name)
    # Top-level function endings have no indentation in pinned gofmt source.
    end = text.index("\n}", match.end()) + 2
    return text[:match.start()] + body + text[end:]


def copy_source(original, dest):
    if dest.exists():
        if not (dest / ".meridian-component-source").is_file():
            raise RuntimeError("Refusing an unowned component source directory")
        # Delete only the exact generated, marker-owned source directory.
        if dest.resolve().parent != (ROOT / "target/mihomo-components-build").resolve():
            raise RuntimeError("Generated source escaped component workspace")
        shutil.rmtree(dest)
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=original).decode().split("\0")
    additions = ["tunnel/statistic/connection_summary.go", "tunnel/statistic/connection_summary_test.go",
                 "tunnel/statistic/traffic_totals_test.go", "hub/route/meridian_routes.go",
                 "hub/route/meridian_routes_test.go", "component/ca/embedded_ca_test.go"]
    for relative in set(tracked + additions):
        if not relative or relative.startswith(".git/"):
            continue
        source = original / relative
        if source.is_file():
            output = dest / relative
            output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, output)
    (dest / ".meridian-component-source").write_text(UPSTREAM_COMMIT + "\n")


def transform(source, role):
    # Low-memory TCP buffers stay at 16 KiB. Retain the standard 16 KiB UDP
    # buffer because SOCKS encapsulation truncates 8192-byte datagrams at 8 KiB.
    edit(source / "common/pool/buffer_low_memory.go", lambda text: replace_once(text, "UDPBufferSize = 8 * 1024", "UDPBufferSize = 16 * 1024"))
    protocols = PROTOCOLS[role]
    edit(source / "adapter/parser.go", lambda text: filter_switch(text, protocols))
    wanted = OUTBOUND_SUPPORT | {OUTBOUND_FILES[p] for p in protocols}
    for file in (source / "adapter/outbound").glob("*.go"):
        if file.name not in wanted:
            file.unlink()
    inbound = INBOUND_SUPPORT | ({"tun.go"} if role == "tun" else set())
    for file in (source / "listener/inbound").glob("*.go"):
        if file.name not in inbound:
            file.unlink()
    listeners = {"socks", "http", "mixed", "redir", "tproxy", "tunnel"} if role != "tun" else {"tun"}
    edit(source / "listener/parse.go", lambda text: filter_switch(text, listeners))
    def trim_legacy_listeners(text):
        for package in ["shadowsocks", "sing_shadowsocks", "sing_vmess", "tuic"]:
            text = re.sub(r'(?m)^.*"github.com/metacubex/mihomo/listener/' + package + r'"\n', "", text)
        text = text.replace("*sing_vmess.Listener", "C.MultiAddrListener")
        text = text.replace("*tuic.Listener", "C.MultiAddrListener")
        text = replace_function(text, "GetTuicConf", "func GetTuicConf() LC.TuicServer { return LC.TuicServer{Enable: false} }")
        text = replace_function(text, "ReCreateShadowSocks", 'func ReCreateShadowSocks(value string, tunnel C.Tunnel) { if value != "" { log.Errorln("SS server is unavailable in Meridian components") } }')
        text = replace_function(text, "ReCreateVmess", 'func ReCreateVmess(value string, tunnel C.Tunnel) { if value != "" { log.Errorln("VMess server is unavailable in Meridian components") } }')
        return replace_function(text, "ReCreateTuic", 'func ReCreateTuic(value LC.TuicServer, tunnel C.Tunnel) { if value.Enable { log.Errorln("TUIC server is unavailable in Meridian components") } }')
    edit(source / "listener/listener.go", trim_legacy_listeners)
    if role != "tun":
        for file in (source / "listener/sing_tun").glob("*.go"):
            file.unlink()
        shutil.copyfile(SUPPORT / "tun_stub.go.txt", source / "listener/sing_tun/meridian_stub.go")
    for relative in ["component/meridian/component.go", "listener/socks/meridian_bridge.go", "tunnel/meridian_lookup.go", "config/meridian_component.go"]:
        output = source / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        content = (SUPPORT / (Path(relative).name + ".txt")).read_text(encoding="utf-8")
        info = {"id": role, "version": CORE_VERSION + "-" + role, "capabilities": CAPABILITIES[role]}
        output.write_text(content.replace("@ROLE@", role).replace("@VERSION@", CORE_VERSION + "-" + role).replace("@INFO_JSON@", json.dumps(json.dumps(info))), encoding="utf-8")
    if role == "base":
        shutil.copyfile(SUPPORT / "outbound_bridge.go.txt", source / "adapter/outbound/meridian_bridge.go")
        def add_bridge(text):
            text = text.replace('"github.com/metacubex/mihomo/common/structure"', '"github.com/metacubex/mihomo/common/structure"\n\t"github.com/metacubex/mihomo/component/meridian"')
            needle = '\tvar (\n\t\tproxy outbound.ProxyAdapter'
            prefix = '\tif proxyType == "hysteria2" || proxyType == "tuic" {\n\t\tname, _ := mapping["name"].(string)\n\t\tbridge, err := outbound.NewMeridianQUIC(name, opt.ProviderName, proxyType, basicOption)\n\t\tif err != nil { return nil, err }; return NewProxy(bridge), nil\n\t}\n\tif err := meridian.ValidateBaseProxy(mapping); err != nil { return nil, err }\n\n'
            return replace_once(text, needle, prefix + needle)
        edit(source / "adapter/parser.go", add_bridge)
    # Helper providers select their own protocol family before parsing. An empty
    # QUIC subset is valid: a provider can legitimately contain only base nodes.
    def provider_filter(text):
        text = text.replace('"github.com/metacubex/mihomo/adapter"', '"github.com/metacubex/mihomo/adapter"\n\t"github.com/metacubex/mihomo/component/meridian"')
        needle = '\t\t\tfor idx, mapping := range schema.Proxies {\n'
        text = replace_once(text, needle, needle + '\t\t\t\tif !meridian.IncludeProviderProxy(mapping) { continue }\n')
        return text.replace('\t\tif len(proxies) == 0 {', '\t\tif len(proxies) == 0 && meridian.ID != "quic" {')
    edit(source / "adapter/provider/provider.go", provider_filter)
    def raw_validation(text):
        needle = 'func ParseRawConfig(rawCfg *RawConfig) (*Config, error) {\n'
        return replace_once(text, needle, needle + '\tif err := validateMeridianComponent(rawCfg); err != nil { return nil, err }\n')
    edit(source / "config/config.go", raw_validation)
    def special_proxy(text):
        text = replace_once(text, 'import (', 'import (\n\t"github.com/metacubex/mihomo/component/meridian"')
        needle = '\tif metadata.SpecialProxy != "" {\n'
        return replace_once(text, needle, needle + '\t\tif p, ok := meridian.LookupSpecial(metadata.SpecialProxy); ok { return p, nil, nil }\n')
    edit(source / "tunnel/tunnel.go", special_proxy)
    def main_flags(text):
        text = text.replace('"github.com/metacubex/mihomo/common/cmd"', '"github.com/metacubex/mihomo/common/cmd"\n\t"github.com/metacubex/mihomo/component/meridian"\n\t"github.com/metacubex/mihomo/listener/socks"\n\tT "github.com/metacubex/mihomo/tunnel"')
        text = text.replace('\tversion                       bool', '\tcomponentInfo                 bool\n\tversion                       bool')
        text = text.replace('\tflag.Parse()', '\tflag.BoolVar(&componentInfo, "component-info", false, "show Meridian component identity")\n\tflag.Parse()')
        text = text.replace('func main() {', 'func main() {\n\tif componentInfo { fmt.Println(meridian.InfoJSON); return }')
        needle = '\tif updater.GeoAutoUpdate() {'
        bridge = '\tif meridian.ID == "quic" {\n\t\tbridge, err := socks.StartMeridianBridge(T.Tunnel)\n\t\tif err != nil { log.Fatalln("QUIC bridge startup failed: %s", err) }; defer bridge.Close()\n\t}\n\tmeridian.ComponentReady.Store(true)\n\tdefer meridian.ComponentReady.Store(false)\n\n'
        return replace_once(text, needle, bridge + needle)
    edit(source / "main.go", main_flags)
    def version_endpoint(text):
        text = text.replace('"github.com/metacubex/mihomo/constant"', '"github.com/metacubex/mihomo/constant"\n\t"github.com/metacubex/mihomo/component/meridian"')
        return replace_once(text, 'render.M{"meta": C.Meta, "version": C.Version}', 'render.M{"meta": C.Meta, "version": C.Version, "component_id": meridian.ID, "bridge_ready": meridian.BridgeReady.Load(), "component_ready": meridian.ComponentReady.Load()}')
    edit(source / "hub/route/server.go", version_endpoint)
    # A callback lets the authenticated bridge find current provider nodes
    # without creating a listener -> tunnel package import cycle.
    socks = source / "transport/socks5/socks5.go"
    def handshake_reply(text):
        needle = 'func ServerHandshake(rw net.Conn, authenticator auth.Authenticator) (addr Addr, command Command, user string, err error) {'
        replacement = 'func ServerHandshake(rw net.Conn, authenticator auth.Authenticator) (addr Addr, command Command, user string, err error) { return ServerHandshakeWithReply(rw, authenticator, nil) }\n\nfunc ServerHandshakeWithReply(rw net.Conn, authenticator auth.Authenticator, reply func(Command, string) (net.Addr, error)) (addr Addr, command Command, user string, err error) {'
        text = replace_once(text, needle, replacement)
        needle = '\t\tlocalAddr := ParseAddrToSocksAddr(rw.LocalAddr())'
        replacement = '\t\tbound := rw.LocalAddr()\n\t\tif reply != nil { bound, err = reply(command, user); if err != nil { return } }\n\t\tlocalAddr := ParseAddrToSocksAddr(bound)'
        return replace_once(text, needle, replacement)
    edit(socks, handshake_reply)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT / "target/mihomo-traffic-build")
    parser.add_argument("--output", type=Path, default=ROOT / f".local/releases/meridian-{RELEASE_VERSION}-components/components/{RELEASE_VERSION}")
    parser.add_argument("--roles", nargs="+", choices=list(PROTOCOLS), default=list(PROTOCOLS))
    parser.add_argument("--arch", nargs="+", choices=["amd64", "arm64"], default=["amd64", "arm64"])
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--build-existing", action="store_true")
    args = parser.parse_args()
    original = args.source.resolve()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=original, text=True).strip()
    if revision != UPSTREAM_COMMIT:
        raise SystemExit("Pinned source commit mismatch")
    compiler = original / "toolchain/go/bin/go.exe"
    if not compiler.is_file():
        raise SystemExit("Pinned Go distribution is unavailable")
    environment = dict(os.environ, GOTOOLCHAIN="local", CGO_ENABLED="0", HTTP_PROXY="http://127.0.0.1:10808", HTTPS_PROXY="http://127.0.0.1:10808")
    version = subprocess.check_output([str(compiler), "version"], env=environment, text=True).strip()
    if version.split()[2] != "go1.26.11":
        raise SystemExit("Unreviewed Go toolchain")
    args.output.mkdir(parents=True, exist_ok=True)
    catalog_path = args.output / "catalog.json"
    catalog = json.loads(catalog_path.read_text()) if catalog_path.is_file() else {"schema_version": 1, "version": RELEASE_VERSION, "artifacts": []}
    if catalog.get("schema_version") != 1 or catalog.get("version") != RELEASE_VERSION:
        raise SystemExit("Component catalog release version mismatch")
    for role in args.roles:
        source = ROOT / "target/mihomo-components-build" / role
        if not args.build_existing:
            copy_source(original, source)
            transform(source, role)
            subprocess.run([str(compiler.with_name("gofmt.exe")), "-w", "adapter", "listener", "tunnel", "config", "component/meridian", "main.go", "hub/route/server.go", "transport/socks5/socks5.go"], cwd=source, check=True)
        if args.prepare_only:
            continue
        tags = TAGS + (["with_gvisor"] if role == "tun" else [])
        for arch in args.arch:
            target = args.output / ("meridian-" + role + "-linux-" + arch)
            build_env = dict(environment, GOOS="linux", GOARCH=arch)
            command = [str(compiler), "build", "-tags", ",".join(tags), "-trimpath", "-ldflags", "-X github.com/metacubex/mihomo/constant.Version=" + CORE_VERSION + "-" + role + " -s -w -buildid=", "-o", str(target), "."]
            print("Building", role, arch, flush=True)
            subprocess.run(command, cwd=source, env=build_env, check=True)
            artifact = {"id": role, "arch": arch, "file": target.name, "size_bytes": target.stat().st_size, "sha256": sha256(target), "core_version": CORE_VERSION + "-" + role, "capabilities": CAPABILITIES[role], "tags": tags}
            catalog["artifacts"] = [a for a in catalog["artifacts"] if (a["id"], a["arch"]) != (role, arch)] + [artifact]
            catalog_path.write_text(json.dumps(catalog, indent=2) + "\n")
            print(json.dumps(artifact), flush=True)
    (args.output / "SHA256SUMS").write_text("".join(a["sha256"] + "  " + a["file"] + "\n" for a in sorted(catalog["artifacts"], key=lambda a: a["file"])))


if __name__ == "__main__":
    main()
