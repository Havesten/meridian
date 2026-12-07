#!/usr/bin/env python3
"""Verify local source export boundaries with temporary, synthetic repositories."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1]


class PublicExportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="meridian-export-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        subprocess.run(["git", "init", "--quiet", str(self.root)], check=True, capture_output=True)
        for name in ("scripts/check-public-files.py", "scripts/export-public-source.py"):
            destination = self.root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SOURCE / name, destination)
        for name in ("README.md", "LICENSE", "Cargo.toml", "Cargo.lock"):
            (self.root / name).write_text("Synthetic export fixture\n", encoding="utf-8")
        (self.root / ".gitignore").write_text("/dist/\n/.local/\n/target/\n__pycache__/\n", encoding="utf-8")
        (self.root / "src").mkdir()
        (self.root / "src/main.rs").write_text("fn main() {}\n", encoding="utf-8")

    def export(self, output="dist/source"):
        return subprocess.run(
            [sys.executable, str(self.root / "scripts/export-public-source.py"), "--output", output],
            cwd=self.root, capture_output=True, text=True,
        )

    def test_export_contains_source_and_excludes_local_data_and_git_history(self):
        for folder in (".local", "target"):
            (self.root / folder).mkdir()
            (self.root / folder / "fixture-private.txt").write_text("Local fixture", encoding="utf-8")
        result = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        exported = self.root / "dist/source"
        self.assertTrue((exported / "src/main.rs").is_file())
        for name in (".git", ".local", "target", "dist"):
            self.assertFalse((exported / name).exists())
        self.assertEqual((exported / "README.md").read_bytes(), (self.root / "README.md").read_bytes())

    def test_export_refuses_unreviewed_top_level_file(self):
        (self.root / "internal-notes.md").write_text("Synthetic fixture", encoding="utf-8")
        result = self.export()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "dist/source").exists())

    def test_export_preserves_optional_upstream_mit_license_verbatim(self):
        upstream_notice = b"MIT License\r\n\r\nCopyright (c) 2026 Synthetic upstream\r\n"
        (self.root / "LICENSE-MIT").write_bytes(upstream_notice)
        result = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "dist/source/LICENSE-MIT").read_bytes(), upstream_notice)

    def test_export_refuses_tracked_files_even_when_ignored(self):
        private = self.root / ".local"
        private.mkdir()
        (private / "fixture.txt").write_text("Synthetic local fixture", encoding="utf-8")
        subprocess.run(["git", "add", "-f", ".local/fixture.txt"], cwd=self.root, check=True, capture_output=True)
        result = self.export()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "dist/source").exists())

    def test_export_refuses_sensitive_source_without_echoing_contents(self):
        value = "-----BEGIN " + "PRIVATE KEY-----"
        (self.root / "src/fixture.txt").write_text(value, encoding="utf-8")
        result = self.export()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(value, result.stdout + result.stderr)
        self.assertFalse((self.root / "dist/source").exists())

    def test_export_never_overwrites_an_existing_directory(self):
        destination = self.root / "dist/source"
        destination.mkdir(parents=True)
        marker = destination / "keep.txt"
        marker.write_text("Preserve this fixture", encoding="utf-8")
        result = self.export()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(marker.read_text(encoding="utf-8"), "Preserve this fixture")

    def test_export_refuses_a_destination_outside_dist(self):
        result = self.export("src/exported")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "src/exported").exists())

    def symlink(self, link, target, directory=False):
        try:
            link.symlink_to(target, target_is_directory=directory)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")

    def test_export_refuses_linked_dist_and_writes_nothing_outside(self):
        with tempfile.TemporaryDirectory(prefix="meridian-export-outside-") as outside:
            self.symlink(self.root / "dist", Path(outside), directory=True)
            result = self.export()
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(list(Path(outside).iterdir()), [])

    def test_export_refuses_linked_parent_inside_dist(self):
        (self.root / "dist/real").mkdir(parents=True)
        self.symlink(self.root / "dist/linked", self.root / "dist/real", directory=True)
        result = self.export("dist/linked/source")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "dist/real/source").exists())

    def test_export_refuses_dangling_destination_link(self):
        (self.root / "dist").mkdir()
        self.symlink(self.root / "dist/source", self.root / "dist/other", directory=True)
        result = self.export()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.root / "dist/source").is_symlink())
        self.assertFalse((self.root / "dist/other").exists())

    def test_export_refuses_source_link_to_ignored_private_data(self):
        (self.root / ".local").mkdir()
        private = self.root / ".local/fixture-private.txt"
        private.write_text("Local synthetic fixture", encoding="utf-8")
        self.symlink(self.root / "src/linked.txt", private)
        result = self.export()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "dist/source").exists())

    def test_export_does_not_overwrite_a_directory_created_during_publication(self):
        spec = importlib.util.spec_from_file_location("fixture_export", self.root / "scripts/export-public-source.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        destination = self.root / "dist/source"
        original_mkdir = Path.mkdir

        def racing_mkdir(path, *args, **kwargs):
            if path == destination and not path.exists():
                original_mkdir(path)
                (path / "keep.txt").write_text("Concurrent synthetic fixture", encoding="utf-8")
            return original_mkdir(path, *args, **kwargs)

        with patch.object(sys, "argv", ["export-public-source.py", "--output", "dist/source"]), \
                patch.object(Path, "mkdir", new=racing_mkdir):
            self.assertNotEqual(module.main(), 0)
        self.assertEqual((destination / "keep.txt").read_text(encoding="utf-8"), "Concurrent synthetic fixture")
        self.assertFalse((destination / "README.md").exists())


if __name__ == "__main__":
    unittest.main()
