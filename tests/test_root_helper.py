from __future__ import annotations

import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

HELPER_PATH = Path(__file__).parents[1] / "root" / "aidt-vpn-root"
loader = importlib.machinery.SourceFileLoader("aidt_vpn_root", str(HELPER_PATH))
spec = importlib.util.spec_from_loader("aidt_vpn_root", loader)
helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)

PROFILE = """\
client
dev tun
proto tcp4-client
remote sslvpn-kr-vpc-02.gov-ncloud.com
port 12361
auth-user-pass
auth-nocache
verb 4       # ( Recommand 3 or 4 )
management 127.0.0.1 7501
remote-cert-tls server
<ca>
-----BEGIN CERTIFICATE-----
c3ludGhldGljLXRlc3QtY2VydGlmaWNhdGU=
-----END CERTIFICATE-----
</ca>
"""
TOKEN = "0123456789abcdef01234567"


BYPASS = PROFILE.replace("<ca>\n", "<ca>\n</ca>x\nscript-security 2\nup /Users/u/evil.sh\n<ca>\n", 1)


class RootHelperTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.run_dir = Path(self.temporary.name) / "run"
        self.run_dir.mkdir()
        profiles = Path(self.temporary.name) / "profiles"
        profiles.mkdir()
        (profiles / "dev.ovpn").write_text(PROFILE)
        self.running = mock.Mock(return_value=False)
        for patch in (mock.patch.object(helper, "RUN_DIR", str(self.run_dir)),
                      mock.patch.object(helper, "PROFILE_DIR", str(profiles)),
                      mock.patch.object(helper, "caller", return_value=(os.getuid(), os.getgid())),
                      mock.patch.object(helper, "check_installation"),
                      mock.patch.object(helper, "protected"),
                      # Test files belong to this user; the root-owner check is exercised by install.
                      mock.patch.object(helper, "read_root_file", side_effect=lambda path, _limit: Path(path).read_text()),
                      mock.patch.object(helper, "launcher_daemon_running", self.running),
                      mock.patch.object(os, "fchown")):
            patch.start()
            self.addCleanup(patch.stop)

    def request(self, **changes):
        data = {"username": "synthetic-user", "secret": "123456", **changes}
        return mock.patch.object(helper.sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(data).encode())))

    def test_system_python_can_parse_the_launcher(self):
        if not Path("/usr/bin/python3").exists():
            self.skipTest("macOS system python is not installed")
        subprocess.run(["/usr/bin/python3", "-I", "-c", "import ast, sys; ast.parse(open(sys.argv[1]).read())",
                        str(HELPER_PATH)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def test_profile_allowlist_reads_blocks_like_openvpn_and_refuses_escalation(self):
        helper.validate_profile(PROFILE)
        replaced = {"remote vpn.example.test", "management 127.0.0.1 7502", "auth-user-pass /etc/master.passwd",
                    "dev tap"}
        unsafe = sorted(replaced) + [
            "plugin /tmp/evil.dylib", "up /tmp/evil.sh", "script-security 2", "log /etc/sudoers",
            "ca /etc/master.passwd", "<key>", "cd /tmp", "config /tmp/other.ovpn", "--up /tmp/evil.sh",
            "\"up\" /tmp/evil.sh", "verb 4\rup /tmp/evil.sh", "verb 4\x00", "verb " + "4" * 300]
        for line in unsafe:
            with self.subTest(line=line), self.assertRaises(helper.Refused):
                if line in replaced:
                    directive = line.split()[0]
                    text = "\n".join(line if other.split()[:1] == [directive] else other
                                     for other in PROFILE.splitlines())
                else:
                    text = PROFILE + line + "\n"
                helper.validate_profile(text)
        # 2026-12-14 review: OpenVPN closes <ca> on any line starting with </ca>, so "</ca>x" hid directives.
        with self.assertRaises(helper.Refused):
            helper.validate_profile(BYPASS)
        # A second block or a bundled CA would differ from the one fingerprint install prints.
        certificate = "-----BEGIN CERTIFICATE-----\nc2Vjb25k\n-----END CERTIFICATE-----\n"
        other = "-----BEGIN X509 CERTIFICATE-----\nc2Vjb25k\n-----END X509 CERTIFICATE-----\n"
        for text in (PROFILE + "<ca>\n" + certificate + "</ca>\n",
                     PROFILE.replace("</ca>\n", certificate + "</ca>\n", 1),
                     PROFILE.replace("</ca>\n", other + "</ca>\n", 1),
                     PROFILE.replace("</ca>\n", "note text\n</ca>\n", 1)):
            with self.subTest(text=text[-120:]), self.assertRaises(helper.Refused):
                helper.validate_profile(text)

    def test_start_uses_only_the_pinned_profile_and_the_installed_openvpn(self):
        execute = mock.Mock()
        with self.request():
            helper.start("dev", TOKEN, execute=execute)
        files = helper.paths(TOKEN)
        execute.assert_called_once_with(
            helper.OPENVPN,
            [helper.OPENVPN, "--config", files["config"], "--auth-user-pass", files["auth"],
             "--daemon", "--log", files["log"]],
            {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})
        self.assertEqual(Path(files["auth"]).read_text(), "synthetic-user\n123456")
        self.assertEqual(Path(files["config"]).read_text(), PROFILE)
        for path in files.values():
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_refused_request_or_failed_exec_leaves_no_files(self):
        refusals = [("dev", {"secret": "1\n2"}), ("dev", {"profile": BYPASS}), ("prod", {}), ("../dev", {})]
        for environment, changes in refusals:
            with self.subTest(environment=environment, changes=changes), self.request(**changes), \
                 self.assertRaises(helper.Refused):
                helper.start(environment, TOKEN, execute=mock.Mock())
        self.running.return_value = True
        with self.request(), self.assertRaises(helper.Refused):
            helper.start("dev", TOKEN, execute=mock.Mock())
        self.running.return_value = False
        with self.request(), self.assertRaises(OSError), \
             mock.patch.object(helper, "remove", side_effect=lambda path, _owner: os.unlink(path)):
            helper.start("dev", TOKEN, execute=mock.Mock(side_effect=OSError("exec failed")))
        self.assertEqual(list(self.run_dir.iterdir()), [])
        with self.assertRaises(helper.Refused):
            helper.paths("../../etc")

    def test_cleanup_removes_only_that_tokens_regular_files(self):
        files = helper.paths(TOKEN)
        for path in files.values():
            Path(path).write_text("x")
        other = self.run_dir / "auth-ffffffffffffffffffffffff.txt"
        other.write_text("keep")
        calls = []
        def remove(path, owner):  # Test files belong to this user; record which owner each must have.
            calls.append((path, owner))
            os.unlink(path)
        with contextlib.redirect_stderr(io.StringIO()), mock.patch.object(helper, "remove", side_effect=remove):
            self.assertEqual(helper.main(["cleanup", TOKEN]), 0)
        self.assertEqual(calls, [(files["auth"], 0), (files["config"], 0), (files["log"], os.getuid())])
        self.assertEqual(list(self.run_dir.iterdir()), [other])
        link = Path(files["auth"])
        link.symlink_to(other)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(helper.main(["forget-auth", TOKEN]), 2)
        self.assertTrue(other.exists())


class ProtectedPathTests(unittest.TestCase):
    """protected() walks to / and must report the checked path itself, not the root directory."""

    def tree(self, **overrides):
        entries = {"/": (stat.S_IFDIR | 0o755, 0), "/usr": (stat.S_IFDIR | 0o755, 0),
                   "/usr/bin": (stat.S_IFDIR | 0o755, 0), "/usr/bin/openvpn": (stat.S_IFREG | 0o755, 0)}
        entries.update(overrides)
        return lambda path: os.stat_result((entries[path][0], 0, 0, 1, entries[path][1], 0, 0, 0, 0, 0))

    def test_returns_metadata_of_the_checked_file(self):
        with mock.patch.object(helper.os, "lstat", self.tree()):
            self.assertTrue(stat.S_ISREG(helper.protected("/usr/bin/openvpn").st_mode))

    def test_refuses_symlink_user_owner_or_writable_parent(self):
        for override in ({"/usr/bin/openvpn": (stat.S_IFLNK | 0o755, 0)},
                         {"/usr/bin/openvpn": (stat.S_IFREG | 0o755, 501)},
                         {"/usr/bin": (stat.S_IFDIR | 0o775, 0)}):
            with mock.patch.object(helper.os, "lstat", self.tree(**override)), self.assertRaises(helper.Refused):
                helper.protected("/usr/bin/openvpn")


if __name__ == "__main__":
    unittest.main()
