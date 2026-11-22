"""Controller boundary tests: private config files and real SSH subprocess plumbing."""

import base64
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import shlex
import stat
import sys
import tempfile
import textwrap
import time
import unittest
from unittest import mock

from vpn_cascade import config, profiles, ssh
from vpn_cascade.errors import SetupError


def fixture():
    return {
        "version": 1,
        "servers": {
            "ru": {"host": "8.8.8.8", "password": "  p'ass\"$()`whoami`;пароль  "},
            "arm": {"host": "1.1.1.1", "password": "another root password"},
        },
    }


class ConfigBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "vpn.cfg"

    def write_raw(self, data, mode=0o600):
        self.path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        self.path.chmod(mode)

    def test_missing_config_is_none(self):
        self.assertIsNone(config.load_config(self.path))

    def test_json_roundtrip_preserves_password_characters_and_whitespace(self):
        data = fixture()
        config.save_config(self.path, data)
        self.assertEqual(config.load_config(self.path), data)
        self.assertEqual(json.loads(self.path.read_text()), data)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_replacing_existing_config_keeps_mode_private(self):
        config.save_config(self.path, fixture())
        changed = fixture()
        changed["servers"]["ru"]["password"] = "changed ; $(not_a_command)"
        config.save_config(self.path, changed)
        self.assertEqual(config.load_config(self.path), changed)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_failed_atomic_replace_preserves_previous_config(self):
        original = fixture()
        config.save_config(self.path, original)
        previous_bytes = self.path.read_bytes()
        changed = fixture()
        changed["servers"]["ru"]["password"] = "replacement"
        with mock.patch.object(config.os, "replace", side_effect=OSError("simulated disk failure")):
            with self.assertRaises(Exception):
                config.save_config(self.path, changed)
        self.assertEqual(self.path.read_bytes(), previous_bytes)
        self.assertEqual(config.load_config(self.path), original)

    def test_world_or_group_readable_config_rejected(self):
        for mode in (0o644, 0o640, 0o604):
            with self.subTest(mode=oct(mode)):
                self.write_raw(fixture(), mode)
                with self.assertRaises(Exception):
                    config.load_config(self.path)

    def test_config_is_data_and_never_shell_source(self):
        marker = self.root / "must-not-exist"
        data = fixture()
        data["servers"]["ru"]["password"] = "$(touch " + shlex.quote(str(marker)) + ");`id`"
        config.save_config(self.path, data)
        self.assertEqual(config.load_config(self.path), data)
        self.assertFalse(marker.exists())

    def test_shell_style_config_rejected_without_executing(self):
        marker = self.root / "must-not-exist"
        self.path.write_text("RU_PASSWORD=$(touch " + shlex.quote(str(marker)) + ")\n")
        self.path.chmod(0o600)
        with self.assertRaises(Exception):
            config.load_config(self.path)
        self.assertFalse(marker.exists())

    def test_load_rejects_symlink(self):
        destination = self.root / "real.cfg"
        destination.write_text(json.dumps(fixture()))
        destination.chmod(0o600)
        self.path.symlink_to(destination)
        with self.assertRaises(Exception):
            config.load_config(self.path)

    def test_save_rejects_symlink_without_overwriting_target(self):
        destination = self.root / "real.cfg"
        destination.write_text("DO NOT OVERWRITE")
        destination.chmod(0o600)
        self.path.symlink_to(destination)
        with self.assertRaises(Exception):
            config.save_config(self.path, fixture())
        self.assertEqual(destination.read_text(), "DO NOT OVERWRITE")

    def test_password_controls_rejected(self):
        for password in ("line\nbreak", "carriage\rreturn", "nul\0value"):
            with self.subTest(password=repr(password)):
                data = fixture()
                data["servers"]["ru"]["password"] = password
                self.write_raw(data)
                with self.assertRaises(Exception):
                    config.load_config(self.path)

    def test_malformed_schema_and_host_rejected(self):
        candidates = [[], {}, {"version": 999, "servers": {}}, fixture(), fixture(), fixture()]
        candidates[3]["servers"]["ru"]["host"] = "8.8.8.8; echo injected"
        candidates[4]["servers"]["ru"]["host"] = "-oProxyCommand=malicious"
        candidates[5]["servers"]["ru"]["password"] = None
        for data in candidates:
            with self.subTest(data=data):
                self.write_raw(data)
                with self.assertRaises(Exception):
                    config.load_config(self.path)

    def test_wrong_owner_rejected(self):
        self.write_raw(fixture())
        with mock.patch.object(config.os, "geteuid", return_value=self.path.stat().st_uid + 1):
            with self.assertRaises(Exception):
                config.load_config(self.path)


class SshOptionsTests(unittest.TestCase):
    def test_root_password_ssh_keeps_host_key_check_and_ignores_local_ssh_config(self):
        known_hosts = Path("/tmp/path with spaces/.vpn-known-hosts")
        options = ssh.ssh_options("8.8.8.8", known_hosts)
        self.assertIsInstance(options, list)
        text = " ".join(options)
        self.assertIn("root@8.8.8.8", options)
        self.assertIn("StrictHostKeyChecking=accept-new", text)
        self.assertNotIn("StrictHostKeyChecking=no", text)
        self.assertIn('UserKnownHostsFile="' + str(known_hosts) + '"', text)
        self.assertNotIn("UserKnownHostsFile=/dev/null", text)
        self.assertNotIn("BatchMode=yes", text)
        self.assertIn("PubkeyAuthentication=no", text)
        self.assertIn("-F", options)
        self.assertEqual(options[options.index("-F") + 1], "/dev/null")
        self.assertIn("-T", options)
        self.assertNotIn("-n", options)


class ExistingProfileCompatibilityTests(unittest.TestCase):
    def test_saves_legacy_installer_username_with_dot_and_up_to_64_characters(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            name = "legacy.user-" + "x" * (64 - len("legacy.user-"))
            profile = {"name": name, "link": "vless://legacy-profile", "config": {"outbounds": []}}
            with contextlib.redirect_stdout(io.StringIO()):
                profiles.save_profiles(root / "vpn.cfg", {"profiles": [profile]})
            self.assertEqual((root / "vpn-clients" / (name + ".txt")).read_text(), profile["link"] + "\n")
            self.assertEqual(stat.S_IMODE((root / "vpn-clients" / (name + ".json")).stat().st_mode), 0o600)

    def test_profile_username_cannot_escape_client_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            profile = {"name": "../escaped", "link": "vless://legacy-profile", "config": {}}
            with self.assertRaises(Exception):
                profiles.save_profiles(root / "vpn.cfg", {"profiles": [profile]})
            self.assertFalse((root / "escaped.txt").exists())


class FakeSshIntegrationTests(unittest.TestCase):
    """A real child process exercises askpass and stdin instead of mocking run()."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="vpn-controller-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cfg = self.root / "vpn.cfg"
        self.data = fixture()
        config.save_config(self.cfg, self.data)
        self.work = self.root / "work with spaces"
        self.work.mkdir(mode=0o700)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.capture = self.root / "ssh-capture.json"
        fake = self.bin / "ssh"
        fake.write_text("#!" + sys.executable + "\n" + textwrap.dedent(r'''
            import base64, json, os, pathlib, subprocess, sys, time
            if sys.argv[1:] == ["-V"]:
                print("OpenSSH_9.2p1", file=sys.stderr)
                raise SystemExit(0)
            payload = sys.stdin.buffer.read()
            result = subprocess.run([os.environ["SSH_ASKPASS"], "root password:"],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    check=False)
            capture = {"argv": sys.argv[1:], "env": dict(os.environ),
                       "stdin": base64.b64encode(payload).decode(),
                       "password": result.stdout.decode().rstrip("\n"),
                       "askpass_returncode": result.returncode,
                       "askpass_stderr": result.stderr.decode()}
            pathlib.Path(os.environ["FAKE_SSH_CAPTURE"]).write_text(json.dumps(capture))
            if os.environ.get("FAKE_SSH_MODE") == "hostkey":
                print("REMOTE HOST IDENTIFICATION HAS CHANGED!", file=sys.stderr)
                raise SystemExit(255)
            if os.environ.get("FAKE_SSH_MODE") == "failure":
                print("remote command failed", file=sys.stderr)
                raise SystemExit(7)
            if os.environ.get("FAKE_SSH_MODE") == "slow":
                time.sleep(30)
            if os.environ.get("FAKE_SSH_MODE") == "eof-slow":
                os.close(1)
                os.close(2)
                time.sleep(30)
            print("FAKE_REMOTE_OK")
        '''), encoding="utf-8")
        fake.chmod(0o755)
        env = {"PATH": str(self.bin) + os.pathsep + os.environ.get("PATH", ""),
               "FAKE_SSH_CAPTURE": str(self.capture)}
        self.patch_env = mock.patch.dict(os.environ, env)
        self.patch_env.start()
        self.addCleanup(self.patch_env.stop)

    def session(self):
        session = ssh.SSHSession(self.data, self.cfg, self.work)
        if hasattr(session, "close"):
            self.addCleanup(session.close)
        return session

    def test_password_askpass_and_remote_json_stdin_are_separate(self):
        payload = json.dumps({"secret": "' ; $(touch never)", "newlines": "one\ntwo"}).encode()
        output = self.session().run("ru", "python3 /tmp/fixed-worker.py", payload, timeout=5)
        self.assertIn("FAKE_REMOTE_OK", output)
        captured = json.loads(self.capture.read_text())
        self.assertEqual(base64.b64decode(captured["stdin"]), payload)
        self.assertEqual(captured["askpass_returncode"], 0, captured["askpass_stderr"])
        self.assertEqual(captured["password"], self.data["servers"]["ru"]["password"])
        self.assertEqual(captured["env"].get("SSH_ASKPASS_REQUIRE"), "force")
        for server in self.data["servers"].values():
            self.assertNotIn(server["password"], json.dumps(captured["argv"], ensure_ascii=False))
            self.assertNotIn(server["password"], json.dumps(captured["env"], ensure_ascii=False))

    def test_selects_foreign_server_password(self):
        self.session().run("arm", "true", timeout=5)
        captured = json.loads(self.capture.read_text())
        self.assertEqual(captured["password"], self.data["servers"]["arm"]["password"])
        self.assertIn("root@1.1.1.1", captured["argv"])

    def test_changed_host_key_fails_without_deleting_known_hosts(self):
        known = self.cfg.parent / "vpn.known_hosts"
        known.write_text("KEPT EXISTING HOST KEY\n")
        known.chmod(0o600)
        with mock.patch.dict(os.environ, {"FAKE_SSH_MODE": "hostkey"}):
            with self.assertRaises(Exception):
                self.session().run("ru", "true", timeout=5)
        self.assertEqual(known.read_text(), "KEPT EXISTING HOST KEY\n")

    def test_failed_remote_command_is_reported_without_password(self):
        output = io.StringIO()
        with mock.patch.dict(os.environ, {"FAKE_SSH_MODE": "failure"}):
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                with self.assertRaises(Exception) as raised:
                    self.session().run("ru", "true", timeout=5)
        for server in self.data["servers"].values():
            self.assertNotIn(server["password"], str(raised.exception) + output.getvalue())

    def test_deadline_stops_silent_ssh_process(self):
        started = time.monotonic()
        with mock.patch.dict(os.environ, {"FAKE_SSH_MODE": "slow"}):
            with self.assertRaises(SetupError):
                self.session().run("ru", "true", timeout=0.2)
        self.assertLess(time.monotonic() - started, 3)

    def test_deadline_after_stdout_eof_reports_setup_error(self):
        started = time.monotonic()
        with mock.patch.dict(os.environ, {"FAKE_SSH_MODE": "eof-slow"}):
            with self.assertRaises(SetupError):
                self.session().run("ru", "true", timeout=0.2)
        self.assertLess(time.monotonic() - started, 3)


if __name__ == "__main__":
    unittest.main()
