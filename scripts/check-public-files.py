#!/usr/bin/env python3
"""Check release candidates; never print matched contents or read Git objects.

The default candidate list is git ls-files --cached --others --exclude-standard,
so tracked ignored files are still checked. Only working-tree bytes are checked,
not staged snapshots/history. Publish a reviewed fresh export, not old Git data.
Use --root dist/public-source --all-files for an export without Git metadata.
Reusable API: scan_paths(root, relative_paths, allow_hosts=()) -> list[Finding].
Findings contain only path, line, rule and a fixed description. This guard cannot
prove the absence of every possible secret; review all publication candidates.
"""
import argparse
from dataclasses import asdict, dataclass
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from typing import Iterable
from urllib.parse import parse_qsl, urlsplit

MAX_FILE_BYTES = 4 * 1024 * 1024
PRIVATE_DIRS = {".git", ".local", "local", "private", "backup", "backups", "target", "dist", ".ssh"}
FIXTURE_DIRS = {"fixtures", "testdata", "examples", "example"}
STATE_NAMES = {"state.json", "import.json", "sing-box-config.json", "config.json",
               "config.yaml", "config.yml", "settings.json", "subscriptions.json", "mihomo-settings.json",
               "mihomo-subscriptions.json", "quanx-cache.json", "traffic.json", "traffic-history.json"}
ARCHIVE_RE = re.compile(r"(?i)\.(?:zip|7z|rar|tar(?:\.(?:gz|xz|zst))?|tgz|txz|bak|backup|orig|rej)$")
DATABASE_RE = re.compile(r"(?i)\.(?:db|sqlite|sqlite3)(?:-(?:journal|shm|wal))?$")
PRIVATE_NAME_RE = re.compile(
    r"(?i)^(?:id_(?:rsa|dsa|ecdsa|ed25519)|ssh_host_.*_key|authorized_keys|known_hosts|\.env(?:\..*)?)$"
    r"|\.(?:key|p12|pfx|jks|keystore)$|(?:[-_]private|[-_]key)\.pem$")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|PuTTY-User-Key-File-[23]:")
TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}"
    r"|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{20,}"
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}|sk-(?:proj-)?[A-Za-z0-9_-]{24,})")
CREDENTIAL_RE = re.compile(
    r"(?i)\b[\"']?(?:[a-z][a-z0-9]*_)*(?:password|passwd|token|secret|api_key|apikey|client_secret|authorization)"
    r"[\"']?\s*[:=]\s*(?P<quote>[\"'])(?P<value>[^\"'\r\n]{4,})(?P=quote)")
UNQUOTED_CREDENTIAL_RE = re.compile(
    r"(?im)^\s*(?:export\s+)?(?:[a-z][a-z0-9]*_)*(?:password|passwd|token|secret|api_key|apikey|client_secret)"
    r"\s*[:=]\s*(?P<value>[^\s\"'#$;]{4,})\s*(?:#.*)?$")
BEARER_RE = re.compile(r"(?i)\bBearer +(?P<value>[A-Za-z0-9._~-]{16,})")
USER_PATH_RE = re.compile(
    r"(?i)(?<![a-z0-9_}/$.-])(?:[a-z]:[\\/]+Users[\\/]+|/(?:home|Users)/|/mnt/[a-z]/Users/)"
    r"(?P<name>[a-z0-9_%$*][^\\/\s'\"<>]*)")
URL_RE = re.compile(r"(?i)\b(?:https?|wss?|ssh)://[^\s\"'<>`\\]+")
IP_RE = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w.])")
IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F]{0,4}(?![\w:])")
DEVICE_HOST_RE = re.compile(
    r"(?i)\b(?:router_(?:host|ip|addr|url)|ssh_host|device_(?:host|ip|url)|production_(?:host|ip|url)|deploy_host)"
    r"[\"']?\s*[:=]\s*[\"']?(?P<value>[a-z0-9][a-z0-9.:-]+)")
SHARE_URL_RE = re.compile(r"(?i)\b(?:vmess|vless|trojan|ss|ssr|hysteria2|hy2|tuic)://(?P<value>[^\s\"'<>`]{12,})")
PLACEHOLDER_RE = re.compile(
    r"(?i)(?:^|[^a-z0-9])(?:test|fixture|dummy|example|sample|placeholder|changeme|change-me|change_me|"
    r"replace|your|redacted|invalid)(?:$|[^a-z0-9])|<[^>]+>|\$[({]?[A-Za-z_]")
EXAMPLE_HOSTS = {"localhost", "example.com", "example.net", "example.org"}
EXAMPLE_NETS = tuple(ipaddress.ip_network(value) for value in (
    "0.0.0.0/8", "127.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24",
    "203.0.113.0/24", "198.18.0.0/15", "224.0.0.0/4", "255.255.255.255/32"))
STANDARD_NETWORKS = {"10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "240.0.0.0/4"}
# Deliberate public DNS defaults, not a blanket allowance for private networks.
PUBLIC_SERVICE_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9",
                      "149.112.112.112", "223.5.5.5", "223.6.6.6", "119.29.29.29", "114.114.114.114"}
PUBLIC_HOSTS = {"github.com", "api.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
                "registry.npmjs.org", "go.dev", "bin.entware.net", "launchpad.net",
                "crates.io", "static.crates.io", "index.crates.io", "www.w3.org"}


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    message: str


def is_fixture(path: PurePosixPath) -> bool:
    return any(part.lower() in FIXTURE_DIRS or part.lower().endswith("_fixtures") for part in path.parts)


def is_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER_RE.search(value)) or value in {"...", "*", "user", "username", "USER", "$USER", "$HOME", "%USERNAME%"}


def test_value(value: str, sample: bool) -> bool:
    """Allow readable test cases, never recognizable opaque service tokens."""
    return is_placeholder(value) or (sample and (value in {"secret", "pass", "password", "token", "admin", "short", "incorrect"}
            or bool(re.match(r"(?i)^(?:wrong|secret|fake|new|old|not)[-_]", value))))


def safe_host(host: str, allow_hosts: set[str], fixture: bool = False) -> bool:
    host = host.lower().rstrip(".")
    if not host or any(char in host for char in "{}$<>"):
        return True  # Runtime interpolation is not an embedded endpoint.
    if host in EXAMPLE_HOSTS or host.endswith((".example", ".invalid", ".test", ".localhost")):
        return True
    if any(host.endswith("." + value) for value in ("example.com", "example.net", "example.org")):
        return True
    if host in PUBLIC_HOSTS or host in allow_hosts:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if address.version == 6:
        return address.is_loopback or address.is_unspecified or address in ipaddress.ip_network("2001:db8::/32")
    return (any(address in network for network in EXAMPLE_NETS) or host in PUBLIC_SERVICE_IPS
            or (fixture and address.is_private))


def filename_findings(path: PurePosixPath) -> list[tuple[str, str]]:
    name, fixture, result = path.name.lower(), is_fixture(path), []
    if any(part.lower() in PRIVATE_DIRS for part in path.parts):
        result.append(("private-artifact", "local, build, backup or repository metadata must not be published"))
    if name not in {".env.example", ".env.sample"} and PRIVATE_NAME_RE.search(name):
        result.append(("credential-file", "credential or private-key filename requires removal"))
    if not fixture and (DATABASE_RE.search(name) or re.search(r"\.log(?:\.[0-9]+)?$", name)):
        result.append(("runtime-artifact", "runtime database, journal or log is not public source"))
    if not fixture and (name in STATE_NAMES or path.parts[0].lower() in {"data", "logs", "proxy_providers", "rule_providers"}):
        result.append(("device-state", "device configuration or subscription state requires a sanitized example"))
    if not fixture and ARCHIVE_RE.search(name):
        result.append(("backup-archive", "archive or backup file requires explicit source review"))
    if len(path.parts) == 1 and (name == "meridian.md" or re.match(r"(?:deployment|privacy|wifi)-.*\.md$", name)):
        result.append(("deployment-notes", "device deployment or audit notes belong outside public source"))
    return result


def content_findings(path: PurePosixPath, content: str, allow_hosts: set[str]) -> list[Finding]:
    findings: set[Finding] = set()
    fixture = is_fixture(path) or path.name.startswith("test") or "_tests." in path.name
    public_metadata = ("license" in path.name.lower() or "copyright" in path.name.lower()
                       or "vendor" in path.parts or path.name.endswith("PROVENANCE.json"))
    test_indent = None
    pending_test = False
    for number, line in enumerate(content.splitlines(), 1):
        if path.suffix == ".rs" and re.match(r"\s*#\[cfg\(test\)\]\s*$", line):
            pending_test = True
        elif pending_test and re.match(r"\s*(?:pub(?:\([^)]*\))?\s+)?(?:mod|fn)\b", line):
            test_indent = len(line) - len(line.lstrip())
            pending_test = False
        sample = fixture or test_indent is not None

        def add(rule: str, message: str) -> None:
            findings.add(Finding(path.as_posix(), number, rule, message))

        if PRIVATE_KEY_RE.search(line):
            add("private-key", "private-key material or key-file header detected")
        if TOKEN_RE.search(line):
            add("service-token", "recognizable service credential detected")
        for match in CREDENTIAL_RE.finditer(line):
            value = match.group("value")
            if not test_value(value, sample):
                add("credential-literal", "literal credential requires removal or an explicit placeholder")
        if path.suffix.lower() in {".sh", ".json", ".yaml", ".yml", ".toml", ".env"} or path.name.startswith(".env"):
            for match in UNQUOTED_CREDENTIAL_RE.finditer(line):
                if not test_value(match.group("value"), sample):
                    add("credential-literal", "unquoted credential requires removal or a placeholder")
        for match in BEARER_RE.finditer(line):
            if not is_placeholder(match.group("value")):
                add("bearer-token", "literal bearer credential detected")
        for match in USER_PATH_RE.finditer(line):
            if not is_placeholder(match.group("name")):
                add("local-user-path", "absolute local user directory must be generalized")
        for match in SHARE_URL_RE.finditer(line):
            # An example hostname must not hide a real credential before '@'.
            credential = match.group("value").split("@", 1)[0]
            example_uuid = False
            if sample and credential == "00000000-0000-0000-0000-000000000000":
                try:
                    host = (urlsplit(match.group()).hostname or "").lower().rstrip(".")
                    example_uuid = (bool(host) and not any(char in host for char in "{}$<>")
                                    and host not in PUBLIC_HOSTS and host not in PUBLIC_SERVICE_IPS
                                    and safe_host(host, set(), False))
                except ValueError:
                    pass
            if not (test_value(credential, sample) or example_uuid):
                add("proxy-share-link", "proxy share URI may embed subscription credentials")
        for match in URL_RE.finditer(line):
            try:
                url = urlsplit(match.group().rstrip(").,;]}"))
                host = url.hostname or ""
                if (url.username is not None or url.password is not None) and not (
                    test_value(url.username or "", sample) and (url.password is None or test_value(url.password, sample))
                    and safe_host(host, allow_hosts, sample)):
                    add("url-credentials", "URL embeds authentication information")
                for key, value in parse_qsl(url.query):
                    if re.search(r"(?i)(token|secret|password|api.?key|auth)", key) and value and not test_value(value, sample):
                        add("url-token", "URL query embeds an authentication value")
                # Intentional upstream URLs occur throughout code. IP literals
                # and strong device assignments are still checked in all code.
                if not public_metadata and path.suffix.lower() in {".md", ".json", ".yaml", ".yml", ".toml", ".sh", ".env"} and not safe_host(host, allow_hosts, sample):
                    add("unreviewed-endpoint", "endpoint requires replacement or an approved public upstream")
            except ValueError:
                pass
        if not public_metadata:
            for match in IP_RE.finditer(line):
                try:
                    address = ipaddress.IPv4Address(match.group())
                except ipaddress.AddressValueError:
                    continue
                cidr = re.match(r"/[0-9]{1,2}(?![0-9])", line[match.end():])
                standard_network = cidr is not None and match.group() + cidr.group() in STANDARD_NETWORKS
                # Single annotated vector entries may describe invalid versions
                # or deliberately rejected network classes. No file-wide bypass.
                entry = r'\s*"' + re.escape(match.group()) + r'"\s*,?\s*//\s*public-check: '
                version_case = sample and re.fullmatch(entry + r'version-test\s*', line) is not None
                network_case = (sample and not address.is_global
                                and re.fullmatch(entry + r'nonpublic-address-test\s*', line) is not None)
                if not (standard_network or version_case or network_case) and not safe_host(match.group(), allow_hosts, sample):
                    add("device-address", "non-example IP address requires review")
            for match in IPV6_RE.finditer(line):
                try:
                    ipaddress.IPv6Address(match.group())
                except ipaddress.AddressValueError:
                    continue
                if not safe_host(match.group(), allow_hosts, sample):
                    add("device-address", "non-example IP address requires review")
            for match in DEVICE_HOST_RE.finditer(line):
                if not is_placeholder(match.group("value")) and not safe_host(match.group("value"), allow_hosts, sample):
                    add("device-endpoint", "embedded device or deployment endpoint requires removal")
        if test_indent is not None and line == " " * test_indent + "}":
            test_indent = None
    return sorted(findings, key=lambda item: (item.path, item.line, item.rule))


def git_candidates(root: Path) -> list[str]:
    """Read index/worktree path names, including tracked ignored files."""
    completed = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return sorted({os.fsdecode(value) for value in completed.stdout.split(b"\0") if value})


def is_link(path: Path) -> bool:
    """Include Windows junction/reparse points without following their target."""
    if path.is_symlink():
        return True
    try:
        return bool(getattr(path.lstat(), "st_file_attributes", 0) & 0x400)
    except FileNotFoundError:
        return False


def tree_candidates(root: Path) -> list[str]:
    """Enumerate an export; report but never descend into Git metadata."""
    result = []

    def raise_walk_error(error: OSError) -> None:
        raise error

    for directory, dirs, files in os.walk(root, followlinks=False, onerror=raise_walk_error):
        base = Path(directory)
        for name in list(dirs):
            child = base / name
            if name.lower() == ".git" or is_link(child):
                result.append(child.relative_to(root).as_posix())
                dirs.remove(name)
        result.extend((base / name).relative_to(root).as_posix() for name in files)
    return sorted(result)


def scan_paths(root: Path, relative_paths: Iterable[str], allow_hosts: Iterable[str] = ()) -> list[Finding]:
    root, approved, findings = Path(root).resolve(), {host.lower().rstrip(".") for host in allow_hosts}, []
    for relative in sorted(set(relative_paths)):
        path = PurePosixPath(relative.replace("\\", "/"))
        if path.is_absolute() or ".." in path.parts or not path.parts or re.match(r"^[A-Za-z]:", relative):
            findings.append(Finding("<invalid-path>", 0, "unsafe-path", "candidate is not a repository-relative path"))
            continue
        findings.extend(Finding(path.as_posix(), 0, rule, message) for rule, message in filename_findings(path))
        if any(part.lower() == ".git" for part in path.parts):
            continue  # Never read metadata, even if a caller explicitly supplies it.
        candidate = root.joinpath(*path.parts)
        try:
            if any(is_link(parent) for parent in (candidate, *candidate.parents) if parent != root and root in parent.parents):
                findings.append(Finding(path.as_posix(), 0, "symlink", "symlink candidate requires review and is not followed"))
                continue
            if not candidate.exists() or candidate.is_dir():
                continue  # Worktree deletions are not copied into a fresh export.
            if candidate.stat().st_size > MAX_FILE_BYTES:
                findings.append(Finding(path.as_posix(), 0, "oversized-file", "file exceeds review limit; inspect it before publishing"))
                continue
            content = candidate.read_bytes().decode("utf-8", errors="replace")
            findings.extend(content_findings(path, content, approved))
        except OSError:
            findings.append(Finding(path.as_posix(), 0, "unreadable-file", "candidate could not be read safely"))
    return sorted(set(findings), key=lambda item: (item.path, item.line, item.rule))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1], help="repository or exported source root")
    parser.add_argument("--all-files", action="store_true", help="scan an export without consulting Git or ignores")
    parser.add_argument("--allow-host", action="append", default=[], metavar="HOST", help="approve a public upstream; cannot suppress credential checks")
    parser.add_argument("--json", action="store_true", help="structured findings without matched contents")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    if not root.is_dir():
        parser.error("root must be an existing directory")
    try:
        paths = tree_candidates(root) if args.all_files else git_candidates(root)
        findings = scan_paths(root, paths, args.allow_host)
    except (OSError, subprocess.CalledProcessError):
        print("Unable to list candidates; use --all-files for an exported tree.", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"checked": len(paths), "findings": [asdict(item) for item in findings]}, ensure_ascii=True, indent=2))
    else:
        for item in findings:
            print(f"{json.dumps(item.path, ensure_ascii=True)}:{item.line}: {item.rule}: {item.message}")
        print(f"Checked {len(paths)} candidates; {len(findings)} publication risk(s).")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
