"""Selected listen ports must propagate without replacing an installed identity."""
import base64
import copy
from pathlib import Path
import socket
import tempfile
import unittest
from unittest import mock

import remote_worker as worker
from test_remote_worker import FakeDeployment
from vpn_cascade.config import port_number as local_port_number
from vpn_cascade.resources import read_resources


class ServerPortTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="vpn-server-ports-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.installer = Path(cls.temporary.name) / "install_ru.sh"
        cls.installer.write_bytes(read_resources()["install_ru.sh"])
        cls.runtime = worker.load_runtime(cls.installer, "ru")

    def setUp(self):
        self.arm = {
            "version": 1, "role": "arm", "host": "9.9.9.9", "port": 9443,
            "sni": "www.microsoft.com", "created_at": "before",
            "image": "ghcr.io/xtls/xray-core@sha256:" + "a" * 64,
            "private_key": "PRIVATE-UNCHANGED", "public_key": base64.urlsafe_b64encode(b"a" * 32).decode().rstrip("="),
            "short_id": "aabbccdd", "ru_ip": "8.8.8.8",
            "service_uuid": "12345678-1234-4234-8234-123456789abc",
        }
        self.ru = {**{key: value for key, value in self.arm.items() if key not in ("ru_ip", "service_uuid")},
                   "role": "ru", "host": "8.8.8.8", "port": 443, "sni": "ya.ru",
                   "users": [{"name": "user1", "uuid": "12345678-1234-4234-8234-123456789abd", "created_at": "before"}],
                   "armenia": self.runtime.parse_vless_link(self.arm_link())}

    def arm_link(self, state=None):
        state = self.arm if state is None else state
        return self.runtime.make_vless_link(self.runtime.endpoint(state), state["service_uuid"], "ru-uplink")

    def request(self, role="ru", **overrides):
        result = {"role": role, "action": "install", "installer": str(self.installer),
                  "host": self.ru["host"] if role == "ru" else self.arm["host"],
                  "ru_egress_ip": self.arm["ru_ip"], "armenia_link": self.arm_link(), "manage_firewall": True}
        result.update(overrides)
        return result

    def test_server_and_local_port_validation_match(self):
        accepted = (1, 443, 8443, 65535, "443", " 8443 ", "00008443", "0" * 10000 + "443")
        for value in accepted:
            with self.subTest(value=str(value)[:50]):
                self.assertEqual(self.runtime.port_number(value), local_port_number(value))
        rejected = (True, False, None, 443.0, float("nan"), [], {}, "", "0", 0, -1, "-1", "+443",
                    65536, "65536", "1e3", "443.0", "44 3", "443\n", "\t443", "443\x7f", "٤٤٣", "9" * 10000)
        for value in rejected:
            with self.subTest(value=str(value)[:50]):
                with self.assertRaises(self.runtime.SetupError):
                    self.runtime.port_number(value)
                with self.assertRaises(Exception):
                    local_port_number(value)

    def test_ru_changed_port_reaches_config_profiles_and_firewall_preserving_identity(self):
        deployment = FakeDeployment(self.temporary.name, self.ru)
        with mock.patch.object(self.runtime, "check_port") as available, \
                mock.patch.object(worker, "ensure_image_available"), \
                mock.patch.object(worker, "check_arm_tcp"), \
                mock.patch.object(worker, "probe_channel", return_value={"exit_ip": "9.9.9.9"}), \
                mock.patch.object(worker, "configure_firewall", return_value={"managed": True}) as firewall:
            result = worker.execute(self.request(port="8443"), self.runtime, deployment)
        available.assert_called_once_with(8443)
        firewall.assert_called_once_with("ru", 8443, None, True)
        state = deployment.applied[0]
        for key in ("private_key", "public_key", "short_id", "users", "image"):
            self.assertEqual(state[key], self.ru[key])
        self.assertEqual(self.runtime.make_config(state)["inbounds"][0]["port"], 8443)
        self.assertEqual(self.runtime.make_config(state)["inbounds"][0]["streamSettings"]["realitySettings"]["target"], "ya.ru:443")
        self.assertEqual(result["endpoint"]["port"], 8443)
        self.assertEqual(self.runtime.parse_vless_link(result["profiles"][0]["link"])["port"], 8443)
        self.assertEqual(result["profiles"][0]["config"]["outbounds"][0]["settings"]["port"], 8443)

    def test_arm_changed_port_updates_uplink_profile_without_regenerating_keys(self):
        deployment = FakeDeployment(self.temporary.name, self.arm)
        with mock.patch.object(self.runtime, "check_port") as available, \
                mock.patch.object(worker, "ensure_image_available"), \
                mock.patch.object(worker, "direct_exit_ip", return_value="9.9.9.9"), \
                mock.patch.object(worker, "configure_firewall", return_value={"managed": True}) as firewall:
            result = worker.execute(self.request("arm", port=10443), self.runtime, deployment)
        available.assert_called_once_with(10443)
        firewall.assert_called_once_with("arm", 10443, "8.8.8.8", True)
        self.assertEqual(self.runtime.parse_vless_link(result["link"])["port"], 10443)
        for key in ("private_key", "public_key", "short_id", "service_uuid", "image"):
            self.assertEqual(deployment.applied[0][key], self.arm[key])

    def test_omitted_legacy_port_keeps_installed_custom_port(self):
        previous = {**self.ru, "port": 9443}
        with mock.patch.object(self.runtime, "check_port") as available:
            state = worker.reconcile_state(self.runtime, "ru", previous, self.request())
        self.assertEqual(state["port"], 9443)
        self.assertEqual(previous["port"], 9443)
        available.assert_not_called()

    def test_unchanged_port_is_not_rejected_as_occupied_by_existing_xray(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            previous = {**self.ru, "port": port}
            with mock.patch.object(self.runtime, "check_port", wraps=self.runtime.check_port) as available:
                state = worker.reconcile_state(self.runtime, "ru", previous, self.request(port=port))
        self.assertEqual(state["port"], port)
        available.assert_not_called()

    def test_changed_occupied_port_fails_before_firewall_or_config_is_changed(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            previous = {**self.ru, "port": port - 1 if port > 1 else port + 1}
            before = copy.deepcopy(previous)
            deployment = FakeDeployment(self.temporary.name, previous)
            with mock.patch.object(worker, "configure_firewall") as firewall, \
                    mock.patch.object(worker, "ensure_image_available") as image:
                with self.assertRaisesRegex(self.runtime.SetupError, "уже занят"):
                    worker.execute(self.request(port=port), self.runtime, deployment)
            firewall.assert_not_called()
            image.assert_not_called()
            self.assertEqual(deployment.applied, [])
            self.assertEqual(deployment.state, before)

    def test_new_install_on_occupied_port_does_not_pull_an_image(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            deployment = FakeDeployment(self.temporary.name)
            with mock.patch.object(deployment, "pull_image") as pull, \
                    mock.patch.object(worker, "configure_firewall") as firewall, \
                    mock.patch.object(self.runtime, "check_target") as tls:
                with self.assertRaisesRegex(self.runtime.SetupError, "уже занят"):
                    worker.execute(self.request(port=port), self.runtime, deployment)
            pull.assert_not_called()
            firewall.assert_not_called()
            tls.assert_not_called()
            self.assertEqual(deployment.applied, [])


if __name__ == "__main__":
    unittest.main()
