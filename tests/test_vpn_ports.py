"""Custom VPN ports survive prompts, deployment requests and profile caching."""
import contextlib
import copy
import io
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from vpn_cascade import config, workflows
from vpn_cascade.errors import SetupError


def fixture():
    return {"version": 1, "servers": {
        "arm": {"host": "1.1.1.1", "password": "foreign password", "sni": "foreign.example.com"},
        "ru": {"host": "8.8.8.8", "password": "Russian password", "sni": "ru.example.com"},
    }, "ru_egress_ip": "8.8.4.4", "note": "preserve metadata"}


class PortConfigTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="vpn-port-config-")
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "vpn.cfg"

    def test_port_bounds_and_decimal_normalization(self):
        for value, expected in ((1, 1), (443, 443), (65535, 65535), ("8443", 8443),
                                (" 10443 ", 10443), ("00443", 443)):
            with self.subTest(value=value):
                self.assertEqual(config.port_number(value), expected)
                self.assertIs(type(config.port_number(value)), int)

    def test_port_rejects_non_decimal_controls_and_out_of_range_values(self):
        for value in (True, False, None, 443.0, 8443.5, 0, -1, 65536, "", "  ", "+443",
                      "-443", "0x1bb", "443.0", "443/tcp", "8443;id", "٤٤٣", "４４３",
                      "443\n", "\t443", "443\r", "443\0", "443\x7f", "9" * 5000):
            with self.subTest(value=repr(value)[:80]), self.assertRaises(SetupError):
                config.port_number(value)

    def test_config_legacy_omission_and_optional_ports_roundtrip(self):
        value = fixture()
        config.save_config(self.path, value)
        self.assertNotIn("port", config.load_config(self.path)["servers"]["ru"])
        value["servers"]["ru"]["port"] = 8443
        value["servers"]["arm"]["port"] = 10443
        config.save_config(self.path, value)
        self.assertEqual(config.load_config(self.path), value)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        for invalid in (False, 0, 65536, "tcp"):
            broken = copy.deepcopy(value)
            broken["servers"]["ru"]["port"] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(SetupError):
                config.validate_config(broken)

    def prompt(self, target, responses, passwords):
        events, replies, secrets = [], iter(responses), iter(passwords)

        def typed(label, default=None):
            events.append(("prompt", label, default))
            value = next(replies)
            return str(default) if value == "" and default is not None else value

        def hidden(label):
            events.append(("password", label, None))
            return next(secrets)

        with mock.patch.object(config.UI, "prompt", side_effect=typed), \
                mock.patch.object(config.getpass, "getpass", side_effect=hidden), \
                contextlib.redirect_stdout(io.StringIO()):
            result = config.prompt_config(self.path, target=target)
        return result, events

    def test_selected_port_is_asked_after_password_before_mask_and_peer_is_preserved(self):
        previous = fixture()
        previous["servers"]["arm"]["port"] = 9443
        config.save_config(self.path, previous)
        result, events = self.prompt("ru", ["", "8443", ""], [""])
        self.assertEqual(result["servers"]["ru"]["port"], 8443)
        self.assertEqual(result["servers"]["arm"], previous["servers"]["arm"])
        self.assertEqual(result["note"], previous["note"])
        password = next(i for i, event in enumerate(events) if event[0] == "password")
        port = next(i for i, event in enumerate(events) if "порт" in event[1].lower())
        mask = next(i for i, event in enumerate(events) if "REALITY" in event[1])
        self.assertLess(password, port)
        self.assertLess(port, mask)
        self.assertEqual(sum("порт" in event[1].lower() for event in events), 1)

    def test_blank_legacy_port_remains_unspecified_instead_of_resetting_to_443(self):
        config.save_config(self.path, fixture())
        result, events = self.prompt("ru", ["", "", ""], [""])
        self.assertNotIn("port", result["servers"]["ru"])
        port_prompt = next(event for event in events if "порт" in event[1].lower())
        self.assertIsNone(port_prompt[2])
        self.assertIn("443", port_prompt[1])

    def test_saved_port_is_offered_and_enter_reuses_it(self):
        previous = fixture()
        previous["servers"]["ru"]["port"] = 10443
        config.save_config(self.path, previous)
        result, events = self.prompt("ru", ["", "", ""], [""])
        self.assertEqual(result["servers"]["ru"]["port"], 10443)
        self.assertEqual(next(event for event in events if "порт" in event[1].lower())[2], 10443)

    def test_invalid_port_reprompts_without_accepting_bad_value(self):
        config.save_config(self.path, fixture())
        result, events = self.prompt("ru", ["", "65536", "8443", ""], [""])
        self.assertEqual(result["servers"]["ru"]["port"], 8443)
        self.assertEqual(sum("порт" in event[1].lower() for event in events), 2)

    def test_read_only_foreign_dependency_does_not_prompt_or_invent_its_port(self):
        result, events = self.prompt("ru", ["8.8.8.8", "8443", "", "1.1.1.1"],
                                     ["Russian password", "foreign password"])
        self.assertEqual(result["servers"]["ru"]["port"], 8443)
        self.assertNotIn("port", result["servers"]["arm"])
        self.assertNotIn("sni", result["servers"]["arm"])
        port_prompts = [event for event in events if "порт" in event[1].lower()]
        self.assertEqual(len(port_prompts), 1)
        self.assertIn("российского", port_prompts[0][1])


class PortWorkflowTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="vpn-port-workflow-")
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "vpn.cfg"
        self.cfg, self.requests = fixture(), []
        self.fail_role = self.malformed_role = self.malformed_result = None
        self.existing_ports = {"arm": 7443, "ru": 8443}
        self.session = mock.Mock()
        patches = (
            mock.patch.object(workflows, "SSHSession", return_value=self.session),
            mock.patch.object(workflows, "preflight"),
            mock.patch.object(workflows, "upload_payload", side_effect=lambda session, role, resources: "/temporary/" + role),
            mock.patch.object(workflows, "invoke_worker", side_effect=self.worker),
            mock.patch.object(workflows, "cleanup_remote"),
            mock.patch.object(workflows.socket, "create_connection", return_value=mock.MagicMock()),
        )
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        profile_patch = mock.patch.object(workflows, "save_profiles")
        self.save_profiles = profile_patch.start()
        self.addCleanup(profile_patch.stop)

    def worker(self, session, directory, role, action, **arguments):
        self.requests.append((role, action, copy.deepcopy(arguments)))
        if action == "diagnostic-context":
            return {"ok": True, "role": "arm", "installed": True,
                    "link": "vless://foreign@1.1.1.1:7443?security=reality#ru-uplink", "allowed_ru_ip": "8.8.4.4"}
        if action == "probe":
            return {"exit_ip": "8.8.4.4" if role == "ru" else "1.0.0.1"}
        if action == "check-target":
            return {"ok": True, "sni": arguments["sni"]}
        if action == "setup-geoip":
            return {"enabled": True, "initial_update_status": "ok"}
        if action != "install":
            raise AssertionError("Unexpected action " + action)
        if role == self.fail_role:
            raise SetupError("simulated installation failure")
        if role == self.malformed_role:
            return self.malformed_result
        port = arguments.get("port", self.existing_ports[role])
        host = self.cfg["servers"][role]["host"]
        result = {"ok": True, "role": role, "endpoint": {"host": host, "port": port}}
        if role == "arm":
            result.update(link="vless://foreign@{}:{}?security=reality#ru-uplink".format(host, port), exit_ip="1.0.0.1")
        else:
            result["profiles"] = [{"name": "user1", "link": "vless://user@{}:{}?security=reality#user1".format(host, port)}]
        return result

    def install(self, target):
        with contextlib.redirect_stdout(io.StringIO()):
            return workflows.install_all(self.cfg, self.path, {}, target=target)

    def installations(self):
        return [(role, arguments) for role, action, arguments in self.requests if action == "install"]

    def test_full_install_passes_independent_integer_ports_and_caches_applied_endpoints(self):
        self.cfg["servers"]["arm"]["port"], self.cfg["servers"]["ru"]["port"] = " 10443 ", "8443"
        original = copy.deepcopy(self.cfg)
        self.install("all")
        installations = dict(self.installations())
        self.assertEqual(installations["arm"]["port"], 10443)
        self.assertEqual(installations["ru"]["port"], 8443)
        self.assertIs(type(installations["ru"]["port"]), int)
        self.assertIn(":10443?", installations["ru"]["armenia_link"])
        saved = config.load_config(self.path)
        self.assertEqual(saved["servers"]["arm"]["port"], 10443)
        self.assertEqual(saved["servers"]["ru"]["port"], 8443)
        self.assertEqual(saved["note"], original["note"])
        self.assertEqual(self.cfg, original)

    def test_foreign_only_sends_its_port_and_preserves_unselected_russian_port(self):
        self.cfg["servers"]["arm"]["port"], self.cfg["servers"]["ru"]["port"] = 10443, 8443
        self.install("arm")
        self.assertEqual(self.installations()[0][0], "arm")
        self.assertEqual(self.installations()[0][1]["port"], 10443)
        self.assertTrue(all(role == "arm" for role, _, _ in self.requests))
        self.assertEqual(config.load_config(self.path)["servers"]["ru"], self.cfg["servers"]["ru"])
        self.save_profiles.assert_not_called()

    def test_russian_only_uses_foreign_actual_profile_without_overwriting_its_saved_port(self):
        self.cfg["servers"]["arm"]["port"], self.cfg["servers"]["ru"]["port"] = 10443, 8443
        self.install("ru")
        self.assertEqual(len(self.installations()), 1)
        role, arguments = self.installations()[0]
        self.assertEqual((role, arguments["port"]), ("ru", 8443))
        self.assertIn(":7443?", arguments["armenia_link"])
        self.assertEqual(config.load_config(self.path)["servers"]["arm"], self.cfg["servers"]["arm"])

    def test_missing_local_port_is_not_sent_and_applied_existing_port_is_remembered(self):
        self.install("all")
        for _, arguments in self.installations():
            self.assertNotIn("port", arguments)
        saved = config.load_config(self.path)
        self.assertEqual(saved["servers"]["arm"]["port"], 7443)
        self.assertEqual(saved["servers"]["ru"]["port"], 8443)

    def test_foreign_success_is_cached_even_if_russian_install_later_fails(self):
        self.cfg["servers"]["ru"]["port"], self.fail_role = 8443, "ru"
        with self.assertRaisesRegex(SetupError, "simulated installation failure"):
            self.install("all")
        saved = config.load_config(self.path)
        self.assertEqual(saved["servers"]["arm"]["port"], 7443)
        self.assertEqual(saved["servers"]["ru"]["port"], 8443)
        self.assertNotIn("port", self.cfg["servers"]["arm"])
        self.save_profiles.assert_not_called()

    def test_worker_must_confirm_a_valid_applied_port_before_success(self):
        for result in ({}, {"endpoint": {}}, {"endpoint": {"port": False}},
                       {"endpoint": {"port": 65536}}, {"endpoint": {"port": "443\n"}}):
            self.malformed_role, self.malformed_result = "arm", result
            self.requests.clear()
            with self.subTest(result=result), self.assertRaises(SetupError):
                self.install("all")
            self.assertFalse(any(role == "ru" and action == "install" for role, action, _ in self.requests))
            self.save_profiles.assert_not_called()

    def test_requested_port_must_match_applied_port_before_caching(self):
        self.cfg["servers"]["arm"]["port"] = 10443
        config.save_config(self.path, self.cfg)
        self.malformed_role, self.malformed_result = "arm", {"endpoint": {"port": 9443}}
        with self.assertRaises(SetupError):
            self.install("arm")
        self.assertEqual(config.load_config(self.path)["servers"]["arm"]["port"], 10443)
        self.save_profiles.assert_not_called()


if __name__ == "__main__":
    unittest.main()
