"""Rebuild the pinned upstream Mihomo plus additive traffic-counter patch."""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess

UPSTREAM = "https://github.com/MetaCubeX/mihomo.git"
TAG = "v1.19.34"
COMMIT = "0455d0d28c4526937380505153e65a843d8612e8"
GO_VERSION = "go1.26.11"
VERSION = "v1.19.34-meridian.3"
CA_SHA256 = "6d84ab71cb726c0641b0af84303c316e3fa50db941dc8507d09045eb2fa5d238"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", type=pathlib.Path, required=True, help="fresh build directory; its source child must not exist")
    parser.add_argument("--go", default="go", help="Go 1.26.11 executable; this build uses the go.dev distribution")
    parser.add_argument("--proxy", default="http://127.0.0.1:10808")
    arguments = parser.parse_args()
    support = pathlib.Path(__file__).resolve().parent
    work = arguments.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    source = work / "source"
    if source.exists():
        raise SystemExit("Refusing an existing source directory; select a fresh work directory")
    environment = os.environ.copy()
    for key in ["GOOS", "GOARCH", "GOARM", "GOAMD64"]:
        environment.pop(key, None)
    environment.update(HTTP_PROXY=arguments.proxy, HTTPS_PROXY=arguments.proxy, CGO_ENABLED="0", GOTOOLCHAIN="local")
    compiler = subprocess.check_output([arguments.go, "version"], env=environment, text=True).strip()
    if compiler.split()[2] != GO_VERSION:
        raise SystemExit("Use Go 1.26.11 from the recorded go.dev distribution")
    subprocess.run(["git", "-c", "http.proxy=" + arguments.proxy, "clone", "--depth", "1", "--branch", TAG, UPSTREAM, str(source)], check=True, env=environment)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source, text=True).strip()
    if revision != COMMIT:
        raise SystemExit("Official tag commit differs from the reviewed source pin")
    patch = support / "traffic-totals.patch"
    subprocess.run(["git", "apply", "--check", str(patch)], cwd=source, check=True)
    subprocess.run(["git", "apply", str(patch)], cwd=source, check=True)
    management_patch = support / "management-routes.patch"
    subprocess.run(["git", "apply", "--check", str(management_patch)], cwd=source, check=True)
    subprocess.run(["git", "apply", str(management_patch)], cwd=source, check=True)
    additions = {"connection_summary.go": "tunnel/statistic/connection_summary.go",
                 "connection_summary_test.go": "tunnel/statistic/connection_summary_test.go",
                 "meridian_routes.go": "hub/route/meridian_routes.go",
                 "meridian_routes_test.go": "hub/route/meridian_routes_test.go"}
    for name, destination in additions.items():
        shutil.copyfile(support / name, source / destination)
    shutil.copyfile(support / "traffic_totals_test.go", source / "tunnel" / "statistic" / "traffic_totals_test.go")
    # Upstream CI populates this zero-byte source placeholder before compilation.
    # Pin a public Mozilla bundle so CA-less router firmware can verify TLS peers.
    bundle = support / "ca-certificates.crt"
    if sha256(bundle) != CA_SHA256 or bundle.read_bytes().count(b"-----BEGIN CERTIFICATE-----") != 146:
        raise SystemExit("Pinned public root CA bundle is missing or has changed")
    shutil.copyfile(bundle, source / "component" / "ca" / "ca-certificates.crt")
    shutil.copyfile(support / "embedded_ca_test.go", source / "component" / "ca" / "embedded_ca_test.go")
    subprocess.run([arguments.go, "test", "./tunnel/statistic", "./component/ca", "./hub/route", "-count=1", "-timeout=90s"], cwd=source, env=environment, check=True)
    outputs = {}
    for architecture in ["amd64", "arm64"]:
        output = work / ("mihomo-linux-" + architecture)
        build_environment = dict(environment, GOOS="linux", GOARCH=architecture)
        subprocess.run([arguments.go, "build", "-tags", "with_gvisor", "-trimpath", "-ldflags", "-X github.com/metacubex/mihomo/constant.Version=" + VERSION + " -s -w -buildid=", "-o", str(output), "."], cwd=source, env=build_environment, check=True)
        outputs[output.name] = {"sha256": sha256(output), "bytes": output.stat().st_size}
    subprocess.run([arguments.go, "mod", "verify"], cwd=source, env=environment, check=True)
    manifest = {"upstream": UPSTREAM, "tag": TAG, "commit": COMMIT, "version": VERSION, "compiler": compiler, "patch_sha256": sha256(patch), "test_sha256": sha256(support / "traffic_totals_test.go"), "ca_sha256": sha256(bundle), "ca_test_sha256": sha256(support / "embedded_ca_test.go"), "tags": ["with_gvisor"], "cgo_enabled": False, "outputs": outputs}
    manifest["management_patch_sha256"] = sha256(management_patch)
    manifest["management_sources"] = {name: sha256(support / name) for name in additions}
    (work / "build-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest, indent=2))
    print("Run test_loopback.py with the Linux amd64 output on Linux/WSL before deployment.")


if __name__ == "__main__":
    main()
