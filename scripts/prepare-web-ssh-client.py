#!/usr/bin/env python3
"""Prepare the existing, hash-pinned Entware multi binary as dbclient.

This only writes local review artifacts. It never downloads, connects to a
router, extracts an archive to disk, or handles an SSH private key.
See tools/web-ssh-shell/README.md for the locked client and shell build steps.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import tarfile

VERSION = "2025.89-1"
FILENAME = "dropbear_2025.89-1_aarch64-3.10.ipk"
PACKAGE_SHA256 = "00b2005611370cc20b432292dc06e0bce6b4d666b62e78ca96242d5bfa0bd6a4"
ORIGINAL_SHA256 = "25ea272775127222a6106aee59e712e1a9b20a70e53a25e612a50dedeae39de4"
CLIENT_SHA256 = "0409c20503b0448cf84d0db2db7cb13e41945422bd1fea6ff6158890da465077"
MAX_PACKAGE = 8 * 1024 * 1024
SOURCE = "https://github.com/mkj/dropbear/tree/DROPBEAR_2025.89"
ENTWARE_BASE = "http://bin.entware.net/aarch64-k3.10/"
REVIEWED_MIRROR_BASE = "https://github.com/OwnDing/zte-sr7410/releases/download/ssh-deps-v1/"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def member(archive: tarfile.TarFile, name: str) -> tarfile.TarInfo:
    matches = [entry for entry in archive if entry.name.removeprefix("./") == name]
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one archive member: {name}")
    return matches[0]


def read_regular(archive: tarfile.TarFile, entry: tarfile.TarInfo) -> bytes:
    if not entry.isfile() or not 0 < entry.size <= MAX_PACKAGE:
        raise ValueError(f"Unexpected archive member type or size: {entry.name}")
    stream = archive.extractfile(entry)
    if stream is None:
        raise ValueError(f"Cannot read member: {entry.name}")
    return stream.read(MAX_PACKAGE + 1)


def interpreter(binary: bytes) -> str:
    if binary[:6] != b"\x7fELF\x02\x01" or binary[18:20] != b"\xb7\x00":
        raise ValueError("Expected a little-endian AArch64 ELF64 binary")
    phoff = struct.unpack_from("<Q", binary, 32)[0]
    phsize, phnum = struct.unpack_from("<HH", binary, 54)
    if phsize != 56 or phnum > 64 or phoff + phsize * phnum > len(binary):
        raise ValueError("Invalid ELF program header table")
    found = []
    for index in range(phnum):
        offset = phoff + index * phsize
        kind, _, start, _, _, size = struct.unpack_from("<IIQQQQ", binary, offset)
        if kind == 3:
            if not 0 < size < 128 or start + size > len(binary):
                raise ValueError("Invalid ELF interpreter")
            found.append(binary[start:start + size].rstrip(b"\0").decode("ascii"))
    if len(found) != 1:
        raise ValueError("Expected exactly one ELF interpreter")
    return found[0]


def prepare(own_root: Path, output: Path) -> dict:
    lock = json.loads((own_root / "entware.lock.json").read_text(encoding="utf-8"))
    packages = [p for p in lock["packages"] if p["name"] == "dropbear"]
    base_url = lock.get("base_url")
    upstream_base_url = lock.get("upstream_base_url")
    approved_source = (
        base_url == ENTWARE_BASE and upstream_base_url in (None, ENTWARE_BASE)
    ) or (
        base_url == REVIEWED_MIRROR_BASE and upstream_base_url == ENTWARE_BASE
    )
    if len(packages) != 1 or packages[0] != {
        "name": "dropbear", "version": VERSION,
        "filename": FILENAME, "sha256": PACKAGE_SHA256,
    } or not approved_source:
        raise ValueError("The Entware lock does not match the reviewed package")
    package = (own_root / ".cache" / "entware" / FILENAME).read_bytes()
    if len(package) > MAX_PACKAGE or digest(package) != PACKAGE_SHA256:
        raise ValueError("Cached Entware package SHA256 mismatch")
    with tarfile.open(fileobj=io.BytesIO(package), mode="r:gz") as ipk:
        payload = read_regular(ipk, member(ipk, "data.tar.gz"))
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        client = member(archive, "opt/bin/dbclient")
        if not client.issym() or client.linkname != "../sbin/dropbear":
            raise ValueError("The reviewed dbclient multi-binary link is missing")
        binary = read_regular(archive, member(archive, "opt/sbin/dropbear"))
    if digest(binary) != ORIGINAL_SHA256:
        raise ValueError("Upstream multi-binary SHA256 mismatch")
    for original, replacement in ((b"/opt/lib", b"/var/zsl"), (b"/opt/etc", b"/var/zse")):
        if len(original) != len(replacement) or binary.count(original) != 3:
            raise ValueError("Unexpected relocation occurrence count")
        binary = binary.replace(original, replacement)
    if digest(binary) != CLIENT_SHA256:
        raise ValueError("Prepared dbclient SHA256 mismatch")
    loader = interpreter(binary)
    if loader != "/var/zsl/ld-linux-aarch64.so.1":
        raise ValueError(f"Unexpected relocated loader: {loader}")
    for marker in (b"Dropbear SSH client", b"StrictHostKeyChecking", b"BatchMode"):
        if marker not in binary:
            raise ValueError("The multi-binary lacks an expected client feature")
    manifest = {
        "format": 1, "package": FILENAME, "package_sha256": PACKAGE_SHA256,
        "upstream_binary_sha256": ORIGINAL_SHA256,
        "dbclient_sha256": CLIENT_SHA256, "dbclient_bytes": len(binary),
        "architecture": "aarch64", "elf_interpreter": loader,
        "relocation": {"/opt/lib -> /var/zsl": 3, "/opt/etc -> /var/zse": 3},
        "source": SOURCE, "entware_base": lock["base_url"],
        "runtime_dependency": "Existing OwnDing /Plugin/sr7410-ssh/lib runtime and relocation links",
        "home": "/Plugin/sr7410-ssh/web-ssh/home",
        "known_hosts": "/Plugin/sr7410-ssh/web-ssh/home/.ssh/known_hosts",
        "notes": [
            "Call the output with basename dbclient to select the multi-binary client.",
            "Dropbear 2025.89 supports StrictHostKeyChecking=yes and BatchMode=yes.",
            "UserKnownHostsFile and authorized_keys from= are unsupported in this version.",
            "Pin through an isolated HOME; protect the key through the forced localhost-only command.",
            "This artifact was prepared locally; no router installation or connection was performed.",
        ],
    }
    output.mkdir(parents=True, exist_ok=True)
    destination = output / "dbclient"
    if destination.is_symlink() or (output / "manifest.json").is_symlink():
        raise ValueError("Refusing symlinked output files")
    destination.write_bytes(binary)
    destination.chmod(0o700)
    (output / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ownding-root", type=Path, default=Path(__file__).resolve().parents[2] / "OwnDing-zte-sr7410")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parents[1] / "target" / "web-ssh-client")
    args = parser.parse_args()
    try:
        manifest = prepare(args.ownding_root, args.output)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, struct.error) as exc:
        parser.exit(1, f"Preparation failed: {exc}\n")
    print(json.dumps({"output": str(args.output), "sha256": manifest["dbclient_sha256"],
                      "bytes": manifest["dbclient_bytes"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
