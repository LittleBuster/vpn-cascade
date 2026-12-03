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

    def test_domain_destination_is_normalized_and_uses_ipv4_without_dns_lookup(self):
        options = ssh.ssh_options("VPN.Example.COM.", Path("/tmp/known_hosts"))
        self.assertIn("root@vpn.example.com", options)
        self.assertIn("-4", options)
        self.assertIn("StrictHostKeyChecking=accept-new", " ".join(options))

    def test_domain_argument_cannot_inject_ssh_options_or_shell_syntax(self):
        for value in ("-oProxyCommand=malicious", "vpn.example.com;id", "root@vpn.example.com",
                      "https://vpn.example.com", "vpn.example.com:22", "vpn.example.com\n-oProxyCommand=x"):
            with self.subTest(value=value), self.assertRaises(SetupError):
                ssh.ssh_options(value, Path("/tmp/known_hosts"))


class DomainAndPromptTests(unittest.TestCase):
    def test_russian_address_supports_canonical_idna_and_public_ipv4(self):
        self.assertEqual(config.server_address("VPN.Example.COM.", allow_domain=True), "vpn.example.com")
        self.assertEqual(config.server_address("ПРИМЕР.РФ.", allow_domain=True), "xn--e1afmkfd.xn--p1ai")
        self.assertEqual(config.server_address("8.8.8.8", allow_domain=True), "8.8.8.8")
        self.assertEqual(config.domain_name("WWW.Apple.COM."), "www.apple.com")

    def test_addresses_and_sni_reject_ambiguous_or_injected_names(self):
        invalid = ("", "localhost", "https://vpn.example.com", "vpn.example.com/path",
                   "vpn.example.com:443", "root@vpn.example.com", "*.example.com",
                   "-oProxyCommand=x", "vpn.example.com;id", "vpn.example.com\x1b[2J",
                   "vpn.example.com\nother", "999.2.3.4", "1.2.3", "10.0.0.1",
                   "127.0.0.1", "::1", "2001:4860:4860::8888")
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(SetupError):
                config.server_address(value, allow_domain=True)
        for value in (None, 42, [], {}):
            with self.subTest(value=value), self.assertRaises(SetupError):
                config.server_address(value, allow_domain=True)
        for value in ("8.8.8.8", "10.0.0.1", "www.example.com:443", "https://www.example.com"):
            with self.subTest(sni=value), self.assertRaises(SetupError):
                config.domain_name(value)

    def test_legacy_config_without_sni_loads_but_foreign_address_stays_ipv4(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "vpn.cfg"
            data = fixture()
            data["servers"]["ru"]["host"] = "vpn.example.com"
            config.save_config(path, data)
            self.assertEqual(config.load_config(path), data)
            self.assertNotIn("sni", config.load_config(path)["servers"]["ru"])
            data["servers"]["arm"]["host"] = "arm.example.com"
            with self.assertRaises(SetupError):
                config.validate_config(data)

    def test_present_sni_is_checked_and_password_remains_exact(self):
        data = fixture()
        data["servers"]["arm"]["sni"] = "www.apple.com"
        data["servers"]["ru"]["sni"] = "www.cloudflare.com"
        original = copy.deepcopy(data)
        self.assertEqual(config.validate_config(data), original)
        self.assertEqual(data, original)
        for invalid in (None, "", "https://www.apple.com", "8.8.8.8"):
            changed = copy.deepcopy(data)
            changed["servers"]["ru"]["sni"] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(SetupError):
                config.validate_config(changed)

    def test_wizard_collects_distinct_masks_and_domain_before_saving_private_config(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "vpn.cfg"
            events = []
            answers = iter(["1.1.1.1", "", "WWW.Apple.COM.", "VPN.Example.COM.", "", "www.cloudflare.com"])
            passwords = iter(["foreign root secret", "Russian root secret"])

            def typed(prompt):
                events.append(("text", prompt))
                return next(answers)

            def hidden(prompt):
                events.append(("password", prompt))
                return next(passwords)

            with mock.patch("builtins.input", side_effect=typed), \
                 mock.patch.object(config.getpass, "getpass", side_effect=hidden), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                saved = config.prompt_config(path)
            self.assertEqual([kind for kind, _ in events],
                             ["text", "password", "text", "text", "text", "password", "text", "text"])
            self.assertEqual(saved["servers"]["arm"]["sni"], "www.apple.com")
            self.assertEqual(saved["servers"]["ru"]["sni"], "www.cloudflare.com")
            self.assertEqual(saved["servers"]["ru"]["host"], "vpn.example.com")
            self.assertEqual(config.load_config(path), saved)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertNotIn("foreign root secret", output.getvalue())
            self.assertNotIn("Russian root secret", output.getvalue())

    def test_enter_accepts_separate_editable_defaults(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "vpn.cfg"
            with mock.patch("builtins.input", side_effect=["1.1.1.1", "", "", "8.8.8.8", "", ""]) as typed, \
                 mock.patch.object(config.getpass, "getpass", side_effect=["arm secret", "ru secret"]), \
                 contextlib.redirect_stdout(io.StringIO()):
                result = config.prompt_config(path)
            self.assertEqual(result["servers"]["arm"]["sni"], "www.microsoft.com")
            self.assertEqual(result["servers"]["ru"]["sni"], "ya.ru")
            prompts = [call.args[0] for call in typed.call_args_list]
            self.assertIn("www.microsoft.com", prompts[2])
            self.assertIn("ya.ru", prompts[5])

    def test_saved_sni_and_password_are_reused_for_equivalent_domain_spelling(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "vpn.cfg"
            previous = fixture()
            previous["servers"]["arm"]["sni"] = "arm-mask.example.com"
            previous["servers"]["ru"].update(host="VPN.Example.COM", sni="ru-mask.example.net")
            config.save_config(path, previous)
            with mock.patch("builtins.input", side_effect=["", "", "", "vpn.example.com.", "", ""]), \
                 mock.patch.object(config.getpass, "getpass", side_effect=["", ""]), \
                 contextlib.redirect_stdout(io.StringIO()):
                result = config.prompt_config(path)
            for role in ("arm", "ru"):
                self.assertEqual(result["servers"][role]["sni"], previous["servers"][role]["sni"])
                self.assertEqual(result["servers"][role]["password"], previous["servers"][role]["password"])
            self.assertEqual(result["servers"]["ru"]["host"], "vpn.example.com")

    def test_invalid_mask_prompts_again_instead_of_silent_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "vpn.cfg"
            with mock.patch("builtins.input", side_effect=["1.1.1.1", "", "https://bad.example.com", "arm.example.com",
                                                          "8.8.8.8", "", "ru.example.net"]) as typed, \
                 mock.patch.object(config.getpass, "getpass", side_effect=["arm secret", "ru secret"]), \
                 contextlib.redirect_stdout(io.StringIO()):
                result = config.prompt_config(path)
            self.assertEqual(typed.call_count, 7)
            self.assertEqual(result["servers"]["arm"]["sni"], "arm.example.com")
            self.assertEqual(result["servers"]["ru"]["sni"], "ru.example.net")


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

    def test_domain_uses_real_askpass_path_and_retains_domain_in_ssh_argv(self):
        self.data["servers"]["ru"]["host"] = "VPN.Example.COM."
        config.save_config(self.cfg, self.data)
        self.session().run("ru", "true", timeout=5)
        captured = json.loads(self.capture.read_text())
        self.assertIn("root@vpn.example.com", captured["argv"])
        self.assertIn("-4", captured["argv"])
        self.assertEqual(captured["password"], self.data["servers"]["ru"]["password"])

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
