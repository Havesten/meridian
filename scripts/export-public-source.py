#!/usr/bin/env python3
"""Create an inspected source-only snapshot; never commit, push, or deploy."""
from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_ROOT_FILES = {"README.md", "LICENSE", "Cargo.toml", "Cargo.lock", ".gitignore"}
OPTIONAL_PUBLIC_ROOT_FILES = {"LICENSE-MIT"}
PUBLIC_DIRECTORIES = {"src", "scripts", "tools"}


def load_checker():
    spec = importlib.util.spec_from_file_location("meridian_public_check", ROOT / "scripts/check-public-files.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Public-file checker is unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def approved_path(name: str) -> bool:
    path = Path(name)
    return (name in PUBLIC_ROOT_FILES or name in OPTIONAL_PUBLIC_ROOT_FILES or name == ".cargo/config.toml" or
            (bool(path.parts) and path.parts[0] in PUBLIC_DIRECTORIES))


def is_link(path: Path) -> bool:
    """Reject symlinks, dangling links and Windows directory junctions."""
    if path.is_symlink():
        return True
    try:
        return bool(getattr(path.lstat(), "st_file_attributes", 0) & 0x400)
    except FileNotFoundError:
        return False


def output_path(value: str) -> Path:
    """Validate before resolving: a linked dist must never redefine the root."""
    requested = ROOT / value
    try:
        relative = requested.relative_to(ROOT)
    except ValueError:
        raise ValueError("Output must be a new directory inside dist/") from None
    if len(relative.parts) < 2 or relative.parts[0] != "dist" or ".." in relative.parts:
        raise ValueError("Output must be a new directory inside dist/")
    current = ROOT
    for part in relative.parts:
        current /= part
        if is_link(current):
            raise ValueError("Output directory and its parents must not be links or junctions")
    if requested.exists():
        raise ValueError("Output already exists; choose a new directory")
    return requested


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="New source folder inside dist/")
    args = parser.parse_args()
    try:
        destination = output_path(args.output)
    except (ValueError, OSError) as error:
        parser.error(str(error) if isinstance(error, ValueError) else "Unable to inspect output directory safely")
    dist = ROOT / "dist"
    checker = load_checker()
    candidates = sorted(set(checker.git_candidates(ROOT)))
    findings = checker.scan_paths(ROOT, candidates)
    if findings:
        print("Source export refused: public-file inspection failed. Run scripts/check-public-files.py for locations.", file=sys.stderr)
        return 1
    files = []
    for name in candidates:
        path = ROOT / name
        if not path.exists():
            continue
        if not approved_path(name):
            print(f"Source export refused: path needs explicit review: {name}", file=sys.stderr)
            return 1
        if any(is_link(parent) for parent in (path, *path.parents) if parent != ROOT and ROOT in parent.parents) or not path.resolve().is_relative_to(ROOT) or not path.is_file():
            print("Source export refused: unexpected filesystem entry", file=sys.stderr)
            return 1
        files.append(name)
    if not PUBLIC_ROOT_FILES.issubset(files):
        print("Source export refused: required project files are missing", file=sys.stderr)
        return 1
    dist.mkdir(exist_ok=True)
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".source-staging-", dir=dist))
    try:
        for name in files:
            source = ROOT / name
            if any(is_link(parent) for parent in (source, *source.parents) if parent != ROOT and ROOT in parent.parents):
                raise OSError("Source became a link")
            target = staging / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        staged_paths = checker.tree_candidates(staging)
        if set(staged_paths) != set(files) or checker.scan_paths(staging, staged_paths):
            print("Source export refused: copied files failed inspection; staging remains isolated in dist/.", file=sys.stderr)
            return 1
        # mkdir is an exclusive reservation. On Unix, rename alone could replace
        # a concurrently-created empty directory after the initial check.
        if output_path(args.output) != destination:
            raise OSError("Output path changed")
        destination.mkdir()
        for entry in staging.iterdir():
            entry.rename(destination / entry.name)
        staging.rmdir()
    except (OSError, ValueError):
        print("Source export refused: filesystem changed or copy failed; existing files were preserved. Inspect dist/ before retrying.", file=sys.stderr)
        return 1
    print(f"Prepared {len(files)} inspected source files in {destination.relative_to(ROOT).as_posix()}; no Git history, build outputs, device data, or uploads.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
