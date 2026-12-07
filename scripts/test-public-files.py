#!/usr/bin/env python3
"""Regression tests for publication filtering; all test secrets are synthetic."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("check-public-files.py")
SPEC = importlib.util.spec_from_file_location("public_files_check", SCRIPT)
CHECK = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = CHECK
SPEC.loader.exec_module(CHECK)


class PublicationChecks(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="public-files-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if isinstance(value, bytes) else value.encode())
        return path

    def rules(self, *names, **kwargs):
        return {item.rule for item in CHECK.scan_paths(self.root, names, **kwargs)}

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def test_tracked_ignored_state_is_not_hidden(self):
        self.git("init", "--quiet")
        self.write("state.json", '{"test": true}')
        self.git("add", "state.json")
        self.write(".gitignore", "state.json\n.local/\n")
        self.write(".local/private.txt", "private")
        candidates = CHECK.git_candidates(self.root)
        self.assertIn("state.json", candidates)
        self.assertNotIn(".local/private.txt", candidates)
        self.assertIn("device-state", {x.rule for x in CHECK.scan_paths(self.root, candidates)})

    def test_private_keys_and_service_tokens_fail_even_in_fixtures(self):
        header = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
        credential = "ghp_" + "A1b2C3d4E5f6" * 3
        self.write("fixtures/key.txt", header + "\n" + credential)
        self.assertTrue({"private-key", "service-token"} <= self.rules("fixtures/key.txt"))

    def test_private_names_and_state_but_not_public_certificates(self):
        for name in ["state.json", "data/history.sqlite-wal", "backup.tar.gz", "id_ed25519", "key-private.pem"]:
            self.write(name, "x")
            self.assertTrue(self.rules(name), name)
        self.write("tools/ca-certificates.crt", "-----BEGIN CERTIFICATE-----\nPUBLIC\n-----END CERTIFICATE-----")
        self.write("LICENSE", "Public license text at https://author.personal-site.net")
        self.assertFalse(self.rules("tools/ca-certificates.crt", "LICENSE"))

    def test_sanitized_examples_and_deliberate_fixtures_remain_visible(self):
        self.write("fixtures/config.json", '{"token": "fixture-token", "url": "https://rules.example.org"}')
        self.write("src/ad_fixtures/history.db", b"SQLite format 3\0test fixture")
        self.write(".env.example", "API_TOKEN=replace-me\n")
        self.assertFalse(self.rules("fixtures/config.json", "src/ad_fixtures/history.db", ".env.example"))
        self.write("fixtures/link.txt", "vless://" + "00000000-0000-0000-0000-000000000000@proxy.example.org:443")
        self.assertFalse(self.rules("fixtures/link.txt"))
        self.write("fixtures/link.txt", "vless://" + "00000000-0000-0000-0000-000000000000@github.com:443")
        self.assertIn("proxy-share-link", self.rules("fixtures/link.txt"))
        self.write("link.txt", "vless://" + "00000000-0000-0000-0000-000000000000@proxy.example.org:443")
        self.assertIn("proxy-share-link", self.rules("link.txt"))

    def test_module_api_can_be_loaded_without_global_registration(self):
        spec = importlib.util.spec_from_file_location("standalone_public_check", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.write("README.md", "Public source")
        self.assertEqual(module.scan_paths(self.root, ["README.md"]), [])

    def test_literal_credentials_are_not_printed_and_fail_cli(self):
        value = "A8z7B6q5" + "W4e3R2t1"
        self.write("settings.txt", 'password = "' + value + '"\n')
        result = subprocess.run([sys.executable, str(SCRIPT), "--root", str(self.root), "--all-files", "--json"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(value, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["findings"][0]["rule"], "credential-literal")
        self.assertEqual(payload["findings"][0]["line"], 1)

    def test_bearer_url_and_proxy_credentials(self):
        value = "A8z7B6q5" + "W4e3R2t1"
        self.write("config.txt", "Bearer " + value + "\nhttps://user:" + value + "@private.example/\n"
                   + "https://rules.example.org/?to" + "ken=" + value + "\n" + "trojan://" + value + "@proxy.example.org:443")
        self.assertTrue({"bearer-token", "url-credentials", "url-token", "proxy-share-link"} <= self.rules("config.txt"))

    def test_local_user_paths_but_not_service_home_or_templates(self):
        self.write("source.py", '"/Plugin/web-ssh/home/.ssh"\n"{BASE}/home/.ssh"\n"/home/<USER>/project"')
        self.assertFalse(self.rules("source.py"))
        self.write("source.py", '/home/' + 'alice/project\n' + 'C:\\Users\\' + 'alice\\project')
        findings = CHECK.scan_paths(self.root, ["source.py"])
        self.assertEqual([x.line for x in findings if x.rule == "local-user-path"], [1, 2])

    def test_non_example_networks_and_explicit_upstream_approval(self):
        live_ip = "93.184." + "216.34"
        self.write("README.md", "https://router.private-company.net\n" + live_ip)
        self.assertTrue({"unreviewed-endpoint", "device-address"} <= self.rules("README.md"))
        self.write("README.md", "https://upstream.service.net/project")
        self.assertFalse(self.rules("README.md", allow_hosts=["upstream.service.net"]))
        self.write("README.md", "https://user:" + "opaque-password@upstream.service.net/project")
        self.assertIn("url-credentials", self.rules("README.md", allow_hosts=["upstream.service.net"]))

    def test_standard_cidrs_and_public_dns_are_not_device_addresses(self):
        self.write("src/net.rs", '"10.0.0.0/8"; "172.16.0.0/12"; "192.168.0.0/16"; "1.1.1.1"; "192.0.2.1";')
        self.assertFalse(self.rules("src/net.rs"))
        self.write("src/net.rs", '"192.168.' + '47.23"')
        self.assertIn("device-address", self.rules("src/net.rs"))

    def test_rust_test_allowance_does_not_extend_to_later_production_code(self):
        address = "192.168." + "47.23"
        self.write("src/net.rs", '#[cfg(test)]\nmod tests {\n    const HOST: &str = "' + address + '";\n}\nconst HOST: &str = "' + address + '";')
        findings = CHECK.scan_paths(self.root, ["src/net.rs"])
        self.assertEqual([x.line for x in findings if x.rule == "device-address"], [5])

    def test_exact_test_annotations_do_not_allow_production_endpoints(self):
        version = "1.0." + "1.2"
        shared = "100.64." + "0.1"
        global_ip = "93.184." + "216.34"
        self.write("src/parser_tests.rs", '"' + version + '", // public-check: version-test\n'
                   + '"' + shared + '", // public-check: nonpublic-address-test')
        self.assertFalse(self.rules("src/parser_tests.rs"))
        self.write("src/config.rs", '"' + shared + '", // public-check: nonpublic-address-test')
        self.assertIn("device-address", self.rules("src/config.rs"))
        self.write("src/parser_tests.rs", '"' + global_ip + '", // public-check: nonpublic-address-test')
        self.assertIn("device-address", self.rules("src/parser_tests.rs"))

    def test_git_metadata_is_reported_but_never_read(self):
        self.write(".git/objects/private", "never read")
        with patch.object(Path, "read_bytes", side_effect=AssertionError("metadata read")):
            self.assertIn("private-artifact", self.rules(".git/objects/private"))
            self.assertEqual(CHECK.tree_candidates(self.root), [".git"])

    def test_oversize_and_unsafe_candidates_fail_closed(self):
        self.write("blob.bin", b"x" * 20)
        with patch.object(CHECK, "MAX_FILE_BYTES", 10):
            self.assertIn("oversized-file", self.rules("blob.bin"))
        self.assertIn("unsafe-path", self.rules("../outside"))

    def test_symlink_is_never_followed(self):
        self.write("source.txt", "x")
        try:
            (self.root / "link.txt").symlink_to(self.root / "source.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        with patch.object(Path, "read_bytes", side_effect=AssertionError("followed symlink")):
            self.assertIn("symlink", self.rules("link.txt"))

    def test_windows_reparse_point_is_rejected_before_content_read(self):
        self.write("junction/private.txt", "Synthetic private fixture")
        with patch.object(CHECK, "is_link", side_effect=lambda path: path == self.root / "junction"), \
                patch.object(Path, "read_bytes", side_effect=AssertionError("reparse point read")):
            self.assertIn("symlink", self.rules("junction/private.txt"))
            self.assertEqual(CHECK.tree_candidates(self.root), ["junction"])

    def test_gitignore_preserves_code_fixtures_and_public_ca(self):
        self.git("init", "--quiet")
        self.write(".gitignore", SCRIPT.parents[1].joinpath(".gitignore").read_bytes())
        keep = ["src/ad_fixtures/history.db", "src/fixtures/parser.log", "tools/ca-certificates.crt", "LICENSE", ".env.example"]
        ignored = ["target/build", "dist/source", ".local/private-docs/report.md", "subproject/target/build",
                   "state.json", "history.sqlite-wal", "server-private.pem", "backup.tar.gz", ".env"]
        for name in keep + ignored:
            self.write(name, "test fixture")
        candidates = CHECK.git_candidates(self.root)
        self.assertTrue(set(keep) <= set(candidates))
        self.assertFalse(set(ignored) & set(candidates))


if __name__ == "__main__":
    unittest.main()
