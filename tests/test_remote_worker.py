import base64
import contextlib
import copy
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

import remote_worker as worker
from vpn_cascade.resources import read_resources

REAL_ENSURE_IMAGE = worker.ensure_image_available


class FakeDeployment:
    def __init__(self, root, state=None):
        self.root = Path(root)
        self.state = copy.deepcopy(state)
        self.applied = []
        self.exports = []
        self.lock_entries = 0

    @contextlib.contextmanager
    def locked(self):
        self.lock_entries += 1
        yield self

    def load_state(self):
        return copy.deepcopy(self.state)

    def apply_state(self, state):
        self.applied.append(copy.deepcopy(state))
        self.state = copy.deepcopy(state)

    def export_profiles(self, state):
        self.exports.append(copy.deepcopy(state))

    def validate(self, state, folder):
        self.last_validated = json.loads((Path(folder) / "config.json").read_text())

    def pull_image(self):
        return "ghcr.io/xtls/xray-core@sha256:" + "a" * 64

    def keypair(self, image):
        return "A" * 43, base64.urlsafe_b64encode(b"a" * 32).decode().rstrip("=")


class WorkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.installer_temp = tempfile.TemporaryDirectory(prefix="vpn-worker-fixture-")
        cls.addClassCleanup(cls.installer_temp.cleanup)
        cls.installers = Path(cls.installer_temp.name)
        resources = read_resources()
        for role in ("ru", "arm"):
            name = "install_" + role + ".sh"
            (cls.installers / name).write_bytes(resources[name])
        cls.runtime = worker.load_runtime(cls.installers / "install_ru.sh", "ru")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.runtime = type(self).runtime
        self.image_patch = mock.patch.object(worker, "ensure_image_available")
        self.image_mock = self.image_patch.start()
        self.addCleanup(self.image_patch.stop)
        self.arm = {
            "version": 1, "role": "arm", "host": "9.9.9.9", "port": 8443,
            "sni": "www.microsoft.com", "created_at": "before", "image": "ghcr.io/xtls/xray-core@sha256:" + "b" * 64,
            "private_key": "PRIVATE-UNCHANGED", "public_key": base64.urlsafe_b64encode(b"a" * 32).decode().rstrip("="),
            "short_id": "aabbccdd", "ru_ip": "8.8.8.8", "service_uuid": "12345678-1234-4234-8234-123456789abc",
        }
        self.ru = {
            **{k: v for k, v in self.arm.items() if k not in ("ru_ip", "service_uuid")},
            "role": "ru", "host": "8.8.8.8", "users": [{"name": "user1", "uuid": "12345678-1234-4234-8234-123456789abd", "created_at": "before"}],
            "armenia": self.runtime.parse_vless_link(self.arm_link()),
        }

    def arm_link(self, state=None):
        state = state or self.arm
        return self.runtime.make_vless_link(self.runtime.endpoint(state), state["service_uuid"], "ru-uplink")

    def request(self, role="ru", action="install", **overrides):
        data = {"role": role, "action": action, "installer": str(self.installers / ("install_" + role + ".sh")),
                "host": "8.8.8.8" if role == "ru" else "9.9.9.9",
                "ru_egress_ip": "1.1.1.1", "armenia_link": self.arm_link()}
        data.update(overrides)
        return data

    def test_import_runtime_does_not_run_interactive_main(self):
        self.assertTrue(callable(self.runtime.make_config))
        config = self.runtime.make_config(self.ru)
        self.assertEqual(config["outbounds"][0]["tag"], "armenia")

    def test_pruned_image_is_restored_by_saved_digest_only(self):
        image = self.arm["image"]
        with mock.patch.object(self.runtime, "run_command", side_effect=[self.runtime.SetupError("No such image"), "pulled", "sha256:image"]) as commands:
            REAL_ENSURE_IMAGE(self.runtime, image)
        self.assertEqual(commands.call_args_list[1].args[0], ["docker", "pull", image])
        self.assertEqual(commands.call_count, 3)

    def test_existing_image_is_not_pulled_again(self):
        with mock.patch.object(self.runtime, "run_command", return_value="sha256:image") as commands:
            REAL_ENSURE_IMAGE(self.runtime, self.arm["image"])
        self.assertEqual(commands.call_count, 1)

    def test_mutable_image_tag_refused(self):
        with mock.patch.object(self.runtime, "run_command") as commands:
            with self.assertRaisesRegex(self.runtime.SetupError, "digest"):
                REAL_ENSURE_IMAGE(self.runtime, "ghcr.io/xtls/xray-core:latest")
        commands.assert_not_called()

    def test_wrong_role_installer_rejected(self):
        with self.assertRaisesRegex(worker.WorkerError, "Роль"):
            worker.load_runtime(self.installers / "install_arm.sh", "ru")

    def test_arm_reinstall_updates_source_preserves_identity_and_nondefaults(self):
        dep = FakeDeployment(self.temp.name, self.arm)
        with mock.patch.object(worker, "direct_exit_ip", return_value="9.9.9.9"):
            result = worker.execute(self.request("arm"), self.runtime, dep)
        saved = dep.applied[-1]
        self.assertEqual(saved["ru_ip"], "1.1.1.1")
        for name in ("private_key", "public_key", "service_uuid", "short_id", "port", "sni", "image"):
            self.assertEqual(saved[name], self.arm[name])
        self.assertEqual(result["link"], self.arm_link())
        self.assertEqual(dep.lock_entries, 1)

    def test_ru_reinstall_replaces_foreign_endpoint_preserves_clients(self):
        dep = FakeDeployment(self.temp.name, self.ru)
        new_arm = {**self.arm, "host": "1.0.0.1", "short_id": "11223344"}
        with mock.patch.object(worker, "check_arm_tcp"), mock.patch.object(worker, "probe_channel", return_value={"exit_ip": "1.0.0.1"}) as probe:
            result = worker.execute(self.request(armenia_link=self.arm_link(new_arm)), self.runtime, dep)
        saved = dep.applied[-1]
        self.assertEqual(saved["armenia"]["host"], "1.0.0.1")
        for name in ("private_key", "public_key", "users", "short_id", "port", "sni"):
            self.assertEqual(saved[name], self.ru[name])
        self.assertEqual(probe.call_count, 2)
        self.assertEqual(probe.call_args.args[2]["host"], "127.0.0.1")
        self.assertTrue(result["reused_state"])

    def test_failed_foreign_probe_does_not_apply_new_ru_config(self):
        dep = FakeDeployment(self.temp.name, self.ru)
        with mock.patch.object(worker, "check_arm_tcp"), mock.patch.object(worker, "probe_channel", side_effect=self.runtime.SetupError("uplink failed")):
            with self.assertRaisesRegex(self.runtime.SetupError, "uplink failed"):
                worker.execute(self.request(), self.runtime, dep)
        self.assertEqual(dep.applied, [])
        self.assertEqual(dep.state, self.ru)

    def test_create_user_and_retry_return_identical_credentials(self):
        dep = FakeDeployment(self.temp.name, self.ru)
        with mock.patch.object(worker, "probe_channel", return_value={"exit_ip": "9.9.9.9"}):
            first = worker.execute(self.request(action="add-user", user_name="guest"), self.runtime, dep)
            retry = worker.execute(self.request(action="add-user", user_name="GUEST"), self.runtime, dep)
        self.assertFalse(first["existing_user"])
        self.assertTrue(retry["existing_user"])
        self.assertEqual(first["profiles"], retry["profiles"])
        self.assertEqual(len(dep.applied), 1)
        self.assertEqual(dep.state["users"][0], self.ru["users"][0])

    def test_post_apply_probe_failure_retry_preserves_new_user_uuid(self):
        dep = FakeDeployment(self.temp.name, self.ru)
        with mock.patch.object(worker, "probe_channel", side_effect=self.runtime.SetupError("temporary network error")):
            with self.assertRaisesRegex(self.runtime.SetupError, "temporary"):
                worker.execute(self.request(action="add-user", user_name="guest"), self.runtime, dep)
        committed_uuid = dep.state["users"][-1]["uuid"]
        with mock.patch.object(worker, "probe_channel", return_value={"exit_ip": "9.9.9.9"}):
            result = worker.execute(self.request(action="add-user", user_name="guest"), self.runtime, dep)
        self.assertTrue(result["existing_user"])
        self.assertEqual(dep.state["users"][-1]["uuid"], committed_uuid)
        self.assertEqual(len(dep.applied), 1)

    def test_user_on_foreign_role_is_rejected_without_mutation(self):
        dep = FakeDeployment(self.temp.name, self.arm)
        with self.assertRaises(self.runtime.SetupError):
            worker.execute(self.request("arm", action="add-user", user_name="guest"), self.runtime, dep)
        self.assertEqual(dep.applied, [])

    def test_probe_does_not_construct_or_lock_deployment(self):
        with mock.patch.object(worker, "direct_exit_ip", return_value="8.8.4.4"), mock.patch.object(self.runtime, "Deployment", side_effect=AssertionError("not needed")):
            result = worker.execute(self.request(action="probe"), self.runtime)
        self.assertEqual(result["exit_ip"], "8.8.4.4")

    def test_target_check_is_read_only_before_deployment_or_locking(self):
        for role, target in (("arm", "www.microsoft.com"), ("ru", "ya.ru")):
            with self.subTest(role=role), \
                 mock.patch.object(self.runtime, "Deployment", side_effect=AssertionError("No deployment mutation")), \
                 mock.patch.object(self.runtime, "check_target") as check:
                result = worker.execute(self.request(role, action="check-target", sni=target), self.runtime)
            self.assertTrue(result["ok"])
            self.assertEqual(result["sni"], target)
            check.assert_called_once_with(target)

    def test_failed_target_check_does_not_construct_deployment(self):
        with mock.patch.object(self.runtime, "Deployment", side_effect=AssertionError("No deployment mutation")), \
             mock.patch.object(self.runtime, "check_target", side_effect=self.runtime.SetupError("TLS unavailable")):
            with self.assertRaisesRegex(self.runtime.SetupError, "TLS unavailable"):
                worker.execute(self.request(action="check-target", sni="chosen.example.com"), self.runtime)

    def test_missing_state_status_has_no_install_side_effects(self):
        dep = FakeDeployment(self.temp.name)
        result = worker.execute(self.request(action="status"), self.runtime, dep)
        self.assertFalse(result["installed"])
        self.assertEqual(dep.applied, [])

    def test_same_ip_reconciliation_rejected(self):
        with self.assertRaises(self.runtime.SetupError):
            worker.reconcile_state(self.runtime, "arm", self.arm, self.request("arm", ru_egress_ip=self.arm["host"]))

    def test_new_install_uses_independent_role_defaults(self):
        for role, expected in (("arm", "www.microsoft.com"), ("ru", "ya.ru")):
            with self.subTest(role=role), mock.patch.object(self.runtime, "check_target") as check:
                target = worker.select_new_target(self.runtime, {"role": role})
            self.assertEqual(target, expected)
            check.assert_called_once_with(expected)

    def test_explicit_target_is_never_silently_rotated(self):
        with mock.patch.object(self.runtime, "check_target", side_effect=self.runtime.SetupError("unreachable")) as check:
            with self.assertRaisesRegex(self.runtime.SetupError, "unreachable"):
                worker.select_new_target(self.runtime, {"sni": "example.com"})
        self.assertEqual(check.call_count, 1)

    def test_default_target_failure_never_rotates_or_applies_new_state(self):
        dep = FakeDeployment(self.temp.name)
        with mock.patch.object(self.runtime, "check_port"), mock.patch.object(self.runtime, "check_target", side_effect=self.runtime.SetupError("TLS unavailable")) as check:
            with self.assertRaisesRegex(self.runtime.SetupError, "TLS unavailable"):
                worker.execute(self.request("arm"), self.runtime, dep)
        self.assertEqual(dep.applied, [])
        check.assert_called_once_with("www.microsoft.com")

    def test_new_ru_domain_survives_profiles_and_loopback_entry_probe(self):
        dep = FakeDeployment(self.temp.name)
        with mock.patch.object(self.runtime, "check_port"), \
             mock.patch.object(self.runtime, "check_target") as target, \
             mock.patch.object(worker, "check_arm_tcp"), \
             mock.patch.object(worker, "probe_channel", return_value={"exit_ip": "9.9.9.9"}) as probe:
            result = worker.execute(self.request(host="VPN.Example.COM.", sni="chosen-ru.example.com"), self.runtime, dep)
        saved = dep.applied[-1]
        self.assertEqual(saved["host"], "vpn.example.com")
        self.assertEqual(saved["sni"], "chosen-ru.example.com")
        target.assert_called_once_with("chosen-ru.example.com")
        profile = result["profiles"][0]
        self.assertIn("@vpn.example.com:", profile["link"])
        self.assertEqual(profile["config"]["outbounds"][0]["settings"]["address"], "vpn.example.com")
        self.assertEqual(self.runtime.parse_vless_link(profile["link"], allow_domain=True)["uuid"], saved["users"][0]["uuid"])
        with self.assertRaises(self.runtime.SetupError):
            self.runtime.parse_vless_link(profile["link"])
        self.assertEqual(probe.call_args.args[2]["host"], "127.0.0.1")
        self.assertEqual(probe.call_args.args[2]["uuid"], saved["users"][0]["uuid"])

    def test_reconfigure_ru_domain_and_mask_keeps_identity_and_geoip(self):
        previous = {**self.ru, "geoip_updates": True}
        dep = FakeDeployment(self.temp.name, previous)
        with mock.patch.object(self.runtime, "check_target") as target, \
             mock.patch.object(worker, "check_arm_tcp"), \
             mock.patch.object(worker, "probe_channel", return_value={"exit_ip": "9.9.9.9"}):
            result = worker.execute(self.request(host="vpn.example.com", sni="ya.ru"), self.runtime, dep)
        saved = dep.applied[-1]
        self.assertEqual(saved["host"], "vpn.example.com")
        self.assertEqual(saved["sni"], "ya.ru")
        for field in ("users", "private_key", "public_key", "short_id", "port", "image", "geoip_updates"):
            self.assertEqual(saved[field], previous[field], field)
        self.assertTrue(result["reused_state"])
        target.assert_called_once_with("ya.ru")

    def test_foreign_endpoint_still_requires_ip_and_explicit_sni_is_exact(self):
        dep = FakeDeployment(self.temp.name)
        with mock.patch.object(self.runtime, "check_port"), mock.patch.object(self.runtime, "check_target") as target:
            with self.assertRaises(self.runtime.SetupError):
                worker.new_state(self.runtime, "arm", self.request("arm", host="arm.example.com"), dep)
            state = worker.new_state(self.runtime, "arm", self.request("arm", sni="chosen-arm.example.com"), dep)
        target.assert_called_once_with("chosen-arm.example.com")
        self.assertEqual(state["sni"], "chosen-arm.example.com")
        self.assertEqual(state["ru_ip"], "1.1.1.1")

    def test_add_user_on_domain_endpoint_retains_domain_and_mask(self):
        previous = {**self.ru, "host": "vpn.example.com", "sni": "chosen-ru.example.com"}
        dep = FakeDeployment(self.temp.name, previous)
        with mock.patch.object(worker, "probe_channel", return_value={"exit_ip": "9.9.9.9"}):
            result = worker.execute(self.request(action="add-user", user_name="domain-client"), self.runtime, dep)
        self.assertEqual(dep.state["host"], previous["host"])
        self.assertEqual(dep.state["sni"], previous["sni"])
        self.assertIn("@vpn.example.com:", result["profiles"][0]["link"])
        self.assertIn("sni=chosen-ru.example.com", result["profiles"][0]["link"])

    def test_ufw_rule_only_for_expected_source_and_port(self):
        with mock.patch.object(worker.shutil, "which", return_value="/usr/sbin/ufw"), mock.patch.object(worker, "command", side_effect=["Status: active", "Rule inserted"]) as commands:
            result = worker.configure_firewall("arm", 8443, "1.1.1.1", True)
        args = commands.call_args.args[0]
        self.assertIn("1.1.1.1/32", args)
        self.assertIn("8443", args)
        self.assertIn("insert", args)
        self.assertNotIn("reset", args)
        self.assertTrue(result["managed"])

    def test_inactive_ufw_not_enabled(self):
        with mock.patch.object(worker.shutil, "which", return_value="/usr/sbin/ufw"), mock.patch.object(worker, "command", return_value="Status: inactive") as commands:
            result = worker.configure_firewall("ru", 443, enabled=True)
        self.assertEqual(commands.call_count, 1)
        self.assertFalse(result["managed"])

    def run_probe(self, all_fail=False, wrong_ip=False):
        dep = FakeDeployment(self.temp.name)
        remote = self.runtime.parse_vless_link(self.arm_link())
        seen = []

        def fake_command(arguments, timeout=120):
            seen.append(arguments)
            if arguments[:2] == ["docker", "run"]:
                return "test-container"
            if arguments[0] == "curl":
                if all_fail or arguments[-1] == worker.CONTROL_URLS[0]:
                    raise self.runtime.SetupError("TLS failed")
                return "8.8.8.8" if wrong_ip else "9.9.9.9"
            if arguments[:2] == ["docker", "logs"]:
                return "debug uuid " + remote["uuid"]
            if arguments[:2] == ["docker", "rm"]:
                return "removed"
            raise AssertionError(arguments)

        connection = mock.MagicMock()
        patches = [mock.patch.object(self.runtime, "run_command", side_effect=fake_command),
                   mock.patch.object(worker.socket, "create_connection", return_value=connection)]
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            try:
                result = worker.probe_channel(self.runtime, dep, remote, "image", "9.9.9.9")
            except self.runtime.SetupError:
                self.assertTrue(any(args[:3] == ["docker", "rm", "-f"] for args in seen))
                raise
        return result, seen, remote

    def test_second_https_site_can_prove_real_channel(self):
        result, seen, remote = self.run_probe()
        self.assertTrue(result["fallback_used"])
        self.assertEqual(result["exit_ip"], "9.9.9.9")
        self.assertEqual(len([args for args in seen if args[0] == "curl"]), 2)
        diagnostic = Path(result["diagnostic_path"])
        self.assertNotIn(remote["uuid"], diagnostic.read_text())
        self.assertEqual(stat.S_IMODE(diagnostic.stat().st_mode), 0o600)

    def test_failed_channel_collects_logs_then_cleans_container(self):
        with self.assertRaisesRegex(self.runtime.SetupError, "Журнал"):
            self.run_probe(all_fail=True)
        self.assertEqual(len(list((Path(self.temp.name) / "diagnostics").glob("*.log"))), 1)

    def test_wrong_exit_ip_is_not_accepted_as_fallback_success(self):
        with self.assertRaisesRegex(self.runtime.SetupError, "ожидался"):
            self.run_probe(wrong_ip=True)


if __name__ == "__main__":
    unittest.main()
