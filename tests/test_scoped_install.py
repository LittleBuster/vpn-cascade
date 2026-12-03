"""A chosen node is the only node whose installation is changed."""
import base64
import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import remote_worker
from test_remote_worker import FakeDeployment
from test_workflow import ARM_LINK, FakeSession
from vpn_cascade import config, ssh, workflows
from vpn_cascade.errors import SetupError
from vpn_cascade.resources import read_resources


class ScopedSession(FakeSession):
    arm_installed = True
    allowed_ru_ip = "8.8.4.4"

    def run(self, role, command, payload=b"", stream=False, timeout=1800):
        if "remote_worker.py" in command:
            request = json.loads(payload)
            action = request["action"]
            if role == "arm" and action in ("diagnostic-context", "probe"):
                self.commands.append((role, command))
                self.requests.append((role, request))
                result = ({"ok": True, "role": "arm", "installed": self.arm_installed,
                           "link": ARM_LINK, "allowed_ru_ip": self.allowed_ru_ip}
                          if action == "diagnostic-context" else {"exit_ip": "1.0.0.1"})
                return ssh.RESULT_MARKER + base64.b64encode(json.dumps(result).encode()).decode() + "\n"
        return super().run(role, command, payload, stream, timeout)


class ScopedInstallTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "vpn.cfg"
        self.cfg = {"version": 1, "servers": {
            "arm": {"host": "1.1.1.1", "password": "foreign password", "sni": "www.microsoft.com"},
            "ru": {"host": "8.8.8.8", "password": "russian password", "sni": "ya.ru"}},
            "ru_egress_ip": "8.8.4.4"}
        ScopedSession.instances = []
        ScopedSession.arm_installed = True
        ScopedSession.allowed_ru_ip = "8.8.4.4"
        ScopedSession.fail_arm = False
        ScopedSession.fail_geoip = False
        ScopedSession.warn_geoip = False
        ScopedSession.fail_target_role = None
        self.resources = read_resources()

    def run_install(self, target):
        with mock.patch.object(workflows, "SSHSession", ScopedSession), \
                mock.patch.object(workflows.socket, "create_connection", return_value=mock.MagicMock()), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            result = workflows.install_all(self.cfg, self.path, self.resources, target=target)
        return result, ScopedSession.instances[-1], output.getvalue()

    def test_foreign_only_works_without_russian_credentials_or_dns(self):
        del self.cfg["servers"]["ru"]
        with mock.patch.object(workflows.socket, "getaddrinfo", side_effect=AssertionError("no peer DNS")), \
                mock.patch.object(workflows, "save_profiles") as save:
            result, session, output = self.run_install("arm")
        self.assertEqual(result["link"], ARM_LINK)
        self.assertTrue(all(role == "arm" for role, _ in session.commands))
        self.assertEqual([(role, request["action"]) for role, request in session.requests],
                         [("arm", "check-target"), ("arm", "install")])
        request = session.requests[-1][1]
        self.assertEqual(request["ru_egress_ip"], "8.8.4.4")
        self.assertEqual(request["sni"], "www.microsoft.com")
        self.assertEqual(sum("/bootstrap.sh" in command for _, command in session.commands), 1)
        self.assertEqual(sum("rm -rf" in command for _, command in session.commands), 1)
        self.assertIn("Зарубежный сервер настроен", output)
        save.assert_not_called()

    def test_foreign_only_ignores_unselected_russian_mask_and_dns(self):
        self.cfg["servers"]["ru"]["host"] = "offline.example.com"
        del self.cfg["servers"]["ru"]["sni"]
        before = copy.deepcopy(self.cfg)
        with mock.patch.object(workflows.socket, "getaddrinfo", side_effect=AssertionError("no peer DNS")):
            _, session, _ = self.run_install("arm")
        self.assertTrue(all(role == "arm" for role, _ in session.commands))
        self.assertEqual(before, self.cfg)

    def test_russian_only_reads_foreign_profile_and_changes_only_russian_installation(self):
        del self.cfg["servers"]["arm"]["sni"]
        config.save_config(self.path, self.cfg)
        previous = copy.deepcopy(self.cfg)
        _, session, output = self.run_install("ru")
        self.assertEqual([(role, request["action"]) for role, request in session.requests],
                         [("arm", "diagnostic-context"), ("arm", "probe"),
                          ("ru", "check-target"), ("ru", "probe"),
                          ("ru", "install"), ("ru", "setup-geoip")])
        bootstrap = [(role, command) for role, command in session.commands if "/bootstrap.sh" in command]
        self.assertEqual(len(bootstrap), 1)
        self.assertEqual(bootstrap[0][0], "ru")
        self.assertFalse(any(role == "arm" and command == "bash -s" for role, command in session.commands))
        request = next(request for role, request in session.requests if role == "ru" and request["action"] == "install")
        self.assertEqual(request["armenia_link"], ARM_LINK)
        self.assertEqual(request["expected_exit_ip"], "1.0.0.1")
        self.assertEqual(request["sni"], "ya.ru")
        self.assertTrue((self.path.parent / "vpn-clients/user1.txt").exists())
        previous["servers"]["ru"]["port"] = 443
        self.assertEqual(config.load_config(self.path), previous)
        self.assertIn("Российский узел настроен", output)
        self.assertEqual(sum("rm -rf" in command for _, command in session.commands), 2)

    def test_russian_only_checks_foreign_installation_before_bootstrap(self):
        ScopedSession.arm_installed = False
        with self.assertRaisesRegex(SetupError, "Зарубежный VPN ещё не установлен"):
            self.run_install("ru")
        session = ScopedSession.instances[-1]
        self.assertFalse(any("/bootstrap.sh" in command for _, command in session.commands))
        self.assertEqual([(role, request["action"]) for role, request in session.requests], [("arm", "diagnostic-context")])
        self.assertEqual(sum("rm -rf" in command for _, command in session.commands), 1)

    def test_russian_source_mismatch_fails_before_install_without_changing_foreign_firewall(self):
        ScopedSession.allowed_ru_ip = "9.9.9.9"
        self.cfg["ru_egress_ip"] = "4.2.2.2"
        with self.assertRaisesRegex(SetupError, "8.8.4.4.*9.9.9.9"):
            self.run_install("ru")
        session = ScopedSession.instances[-1]
        self.assertFalse(any(request["action"] == "install" for _, request in session.requests))
        self.assertEqual([request["action"] for role, request in session.requests if role == "arm"],
                         ["diagnostic-context", "probe"])
        self.assertFalse((self.path.parent / "vpn-clients").exists())
        saved = config.load_config(self.path)
        self.assertEqual(saved["ru_egress_ip"], "8.8.4.4")
        self.assertEqual(saved["servers"], self.cfg["servers"])
        self.assertEqual(sum("rm -rf" in command for _, command in session.commands), 2)

    def test_full_install_caches_observed_source_without_replacing_peer_credentials(self):
        self.cfg["ru_egress_ip"] = "4.2.2.2"
        before = copy.deepcopy(self.cfg)
        self.run_install("all")
        saved = config.load_config(self.path)
        self.assertEqual(saved["ru_egress_ip"], "8.8.4.4")
        expected_servers = copy.deepcopy(before["servers"])
        for server in expected_servers.values():
            server["port"] = 443
        self.assertEqual(saved["servers"], expected_servers)
        self.assertEqual(self.cfg, before)

    def test_missing_selected_mask_or_explicit_source_fails_before_ssh(self):
        original = copy.deepcopy(self.cfg)
        for target, missing in (("arm", "sni"), ("ru", "sni"), ("arm", "ru_egress_ip")):
            self.cfg = copy.deepcopy(original)
            if missing == "sni":
                del self.cfg["servers"][target]["sni"]
            else:
                del self.cfg[missing]
            with self.subTest(target=target, missing=missing), mock.patch.object(workflows, "SSHSession") as session, \
                    self.assertRaises(SetupError):
                workflows.install_all(self.cfg, self.path, self.resources, target=target)
            session.assert_not_called()

    def test_russian_only_requires_foreign_connection_before_ssh(self):
        del self.cfg["servers"]["arm"]
        with mock.patch.object(workflows, "SSHSession") as session, self.assertRaises(SetupError):
            workflows.install_all(self.cfg, self.path, self.resources, target="ru")
        session.assert_not_called()

    def test_foreign_source_cannot_be_its_own_server_address(self):
        del self.cfg["servers"]["ru"]
        self.cfg["ru_egress_ip"] = self.cfg["servers"]["arm"]["host"]
        with mock.patch.object(workflows, "SSHSession") as session, self.assertRaises(SetupError):
            workflows.install_all(self.cfg, self.path, self.resources, target="arm")
        session.assert_not_called()

    def test_unknown_scope_never_falls_back_to_all(self):
        with mock.patch.object(workflows, "SSHSession") as session, self.assertRaises(SetupError):
            workflows.install_all(self.cfg, self.path, self.resources, target="typo")
        session.assert_not_called()

    def test_russian_management_requires_saved_russian_node(self):
        del self.cfg["servers"]["ru"]
        for method, arguments in ((workflows.create_user, ("user2",)), (workflows.manage_geoip, ())):
            with self.subTest(method=method.__name__), mock.patch.object(workflows, "SSHSession") as session, \
                    self.assertRaises(SetupError):
                method(self.cfg, self.path, self.resources, *arguments)
            session.assert_not_called()


class ReadOnlyUplinkTests(unittest.TestCase):
    def test_foreign_context_exports_service_link_without_lock_recovery_or_writes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            installer = root / "install_arm.sh"
            installer.write_bytes(read_resources()["install_arm.sh"])
            runtime = remote_worker.load_runtime(installer, "arm")
            state = {"version": 1, "role": "arm", "host": "1.1.1.1", "port": 443,
                     "sni": "www.microsoft.com", "public_key": base64.urlsafe_b64encode(b"a" * 32).decode().rstrip("="), "short_id": "aabbccdd",
                     "private_key": "PRIVATE-DO-NOT-EXPORT", "ru_ip": "8.8.4.4",
                     "service_uuid": "12345678-1234-4234-8234-123456789abc"}
            deployment = FakeDeployment(root / "vless-arm", state)
            before = list(root.rglob("*"))
            with mock.patch.object(runtime, "run_command", side_effect=AssertionError("no Docker/host operations")), \
                    mock.patch.object(remote_worker, "ensure_image_available", side_effect=AssertionError("no image pulls")):
                result = remote_worker.execute({"role": "arm", "action": "diagnostic-context"}, runtime, deployment)
            self.assertEqual(runtime.parse_vless_link(result["link"])["uuid"], state["service_uuid"])
            self.assertEqual(result["allowed_ru_ip"], "8.8.4.4")
            self.assertNotIn(state["private_key"], json.dumps(result))
            self.assertEqual(deployment.lock_entries, 0)
            self.assertEqual(deployment.applied, [])
            self.assertEqual(deployment.exports, [])
            self.assertEqual(before, list(root.rglob("*")))


if __name__ == "__main__":
    unittest.main()
