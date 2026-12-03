"""Selected-node setup must preserve peers and support a first foreign-only step."""
import contextlib
import io
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from vpn_cascade import config, ssh
from vpn_cascade.errors import SetupError


def fixture():
    return {"version": 1, "servers": {
        "arm": {"host": "1.1.1.1", "password": "foreign password", "sni": "foreign.example.com"},
        "ru": {"host": "8.8.8.8", "password": "Russian password", "sni": "ru.example.com"},
    }, "note": "Preserve unrelated configuration metadata"}


class ScopedConfigTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="vpn-scoped-config-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.path = self.base / "vpn.cfg"

    def prompt(self, target, answers, passwords):
        typed = mock.patch("builtins.input", side_effect=answers)
        hidden = mock.patch.object(config.getpass, "getpass", side_effect=passwords)
        with typed as text_input, hidden as password_input, contextlib.redirect_stdout(io.StringIO()):
            result = config.prompt_config(self.path, target=target)
        return result, text_input, password_input

    def test_partial_config_roundtrips_with_private_mode(self):
        for role in ("arm", "ru"):
            with self.subTest(role=role):
                value = fixture()
                value["servers"] = {role: value["servers"][role]}
                config.save_config(self.path, value)
                self.assertEqual(config.load_config(self.path), value)
                self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_required_roles_are_checked_separately_from_present_nodes(self):
        value = fixture()
        del value["servers"]["ru"]
        self.assertIs(config.validate_config(value, roles=("arm",)), value)
        self.assertIs(config.validate_config(value, roles="arm"), value)
        with self.assertRaisesRegex(SetupError, "отсутствует сервер ru"):
            config.validate_config(value, roles=("ru", "arm"))

    def test_empty_unknown_and_invalid_required_roles_fail(self):
        for servers in ({}, {"unknown": fixture()["servers"]["ru"]}):
            with self.subTest(servers=servers), self.assertRaises(SetupError):
                config.validate_config({"version": 1, "servers": servers})
        for required in (("unknown",), "unknown", 123):
            with self.subTest(required=required), self.assertRaises(SetupError):
                config.validate_config(fixture(), roles=required)

    def test_optional_ru_egress_requires_public_ipv4(self):
        for value in ("8.8.4.4", " 8.8.4.4 "):
            data = fixture()
            data["ru_egress_ip"] = value
            self.assertIs(config.validate_config(data), data)
        for value in (None, "", "192.168.1.1", "vpn.example.com", "2001:4860:4860::8888"):
            data = fixture()
            data["ru_egress_ip"] = value
            with self.subTest(value=value), self.assertRaises(SetupError):
                config.validate_config(data)

    def test_foreign_only_can_create_config_without_russian_credentials(self):
        result, typed, hidden = self.prompt("arm", ["1.1.1.1", "", "", "8.8.4.4"], ["foreign password"])
        self.assertEqual(set(result["servers"]), {"arm"})
        self.assertEqual(result["servers"]["arm"]["sni"], "www.microsoft.com")
        self.assertEqual(result["ru_egress_ip"], "8.8.4.4")
        self.assertEqual(typed.call_count, 4)
        self.assertEqual(hidden.call_count, 1)
        self.assertEqual(config.load_config(self.path), result)

    def test_foreign_only_preserves_russian_values_and_metadata(self):
        original = fixture()
        original["ru_egress_ip"] = "8.8.4.4"
        original["servers"]["arm"]["custom"] = {"key": "retained"}
        config.save_config(self.path, original)
        result, typed, hidden = self.prompt("arm", ["", "", "new-mask.example.com", ""], [""])
        self.assertEqual(result["servers"]["ru"], original["servers"]["ru"])
        self.assertEqual(result["servers"]["arm"]["password"], original["servers"]["arm"]["password"])
        self.assertEqual(result["servers"]["arm"]["custom"], {"key": "retained"})
        self.assertEqual(result["servers"]["arm"]["sni"], "new-mask.example.com")
        self.assertEqual(result["note"], original["note"])
        self.assertEqual(result["ru_egress_ip"], "8.8.4.4")
        self.assertIn("[8.8.4.4]", typed.call_args_list[-1].args[0])
        self.assertEqual(hidden.call_count, 1)

    def test_foreign_source_defaults_to_saved_ru_ipv4_when_no_observed_egress(self):
        config.save_config(self.path, fixture())
        result, typed, _ = self.prompt("arm", ["", "", "", ""], [""])
        self.assertEqual(result["ru_egress_ip"], "8.8.8.8")
        self.assertIn("[8.8.8.8]", typed.call_args_list[-1].args[0])

    def test_foreign_source_does_not_resolve_or_use_ru_domain_as_ip(self):
        value = fixture()
        value["servers"]["ru"]["host"] = "vpn.example.com"
        config.save_config(self.path, value)
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("unselected DNS lookup")):
            result, typed, _ = self.prompt("arm", ["", "", "", "8.8.4.4"], [""])
        self.assertEqual(result["ru_egress_ip"], "8.8.4.4")
        self.assertNotIn("[vpn.example.com]", typed.call_args_list[-1].args[0])

    def test_foreign_source_reprompts_on_private_ip(self):
        result, typed, _ = self.prompt("arm", ["1.1.1.1", "", "", "192.168.1.1", "8.8.4.4"], ["foreign password"])
        self.assertEqual(result["ru_egress_ip"], "8.8.4.4")
        self.assertEqual(typed.call_count, 5)

    def test_russian_only_preserves_foreign_without_prompting_its_password(self):
        original = fixture()
        config.save_config(self.path, original)
        result, typed, hidden = self.prompt("ru", ["vpn.example.com", "", ""], ["new Russian password"])
        self.assertEqual(result["servers"]["arm"], original["servers"]["arm"])
        self.assertEqual(result["servers"]["ru"]["host"], "vpn.example.com")
        self.assertEqual(result["servers"]["ru"]["password"], "new Russian password")
        self.assertEqual(typed.call_count, 3)
        self.assertEqual(hidden.call_count, 1)
        self.assertNotIn("зарубежного", hidden.call_args.args[0])

    def test_russian_only_prompts_missing_foreign_credentials_but_not_its_mask(self):
        result, typed, hidden = self.prompt("ru", ["vpn.example.com", "", "", "1.1.1.1"],
                                           ["Russian password", "foreign password"])
        self.assertEqual(set(result["servers"]), {"ru", "arm"})
        self.assertEqual(result["servers"]["ru"]["sni"], "ya.ru")
        self.assertNotIn("sni", result["servers"]["arm"])
        self.assertEqual(typed.call_count, 4)
        self.assertEqual(hidden.call_count, 2)

    def test_russian_only_adds_ru_to_foreign_only_config_and_preserves_egress(self):
        original = fixture()
        del original["servers"]["ru"]
        original["ru_egress_ip"] = "8.8.4.4"
        config.save_config(self.path, original)
        result, typed, hidden = self.prompt("ru", ["vpn.example.com", "", ""], ["Russian password"])
        self.assertEqual(result["servers"]["arm"], original["servers"]["arm"])
        self.assertEqual(result["ru_egress_ip"], "8.8.4.4")
        self.assertEqual((typed.call_count, hidden.call_count), (3, 1))

    def test_all_keeps_legacy_prompt_order_and_preserves_metadata(self):
        original = fixture()
        original["ru_egress_ip"] = "8.8.4.4"
        config.save_config(self.path, original)
        result, typed, hidden = self.prompt("all", ["", "", "", "", "", ""], ["", ""])
        self.assertEqual(result, original)
        self.assertIn("IPv4 зарубежного", typed.call_args_list[0].args[0])
        self.assertIn("Адрес российского", typed.call_args_list[3].args[0])
        self.assertEqual(hidden.call_count, 2)

    def test_invalid_target_cannot_prompt_or_write_config(self):
        with mock.patch("builtins.input") as typed, self.assertRaises(SetupError):
            config.prompt_config(self.path, target="unknown")
        typed.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_partial_ssh_askpass_uses_saved_role_and_redacts_its_password(self):
        value = fixture()
        del value["servers"]["ru"]
        config.save_config(self.path, value)
        session = ssh.SSHSession(value, self.path, self.base / "ssh")
        environment = os.environ.copy()
        environment.update(VPN_CONFIG_PATH=str(self.path), VPN_SERVER_ROLE="arm")
        result = subprocess.run([str(session.askpass)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, timeout=5, env=environment, check=True)
        self.assertEqual(result.stdout, value["servers"]["arm"]["password"] + "\n")
        self.assertNotIn(value["servers"]["arm"]["password"], session.redact(result.stdout))
        with mock.patch.object(ssh.subprocess, "Popen") as launch, self.assertRaisesRegex(SetupError, "отсутствует сервер ru"):
            session.run("ru", "true")
        launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
