"""Server endpoint addresses and independent REALITY defaults are explicit."""
import base64
import contextlib
import importlib.util
import io
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("vpn_endpoint_runtime", ROOT / "server/cascade.py")
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


class AddressValidationTests(unittest.TestCase):
    def test_domain_normalization_accepts_idna_and_one_root_dot(self):
        for value, expected in (("VPN.Example.COM.", "vpn.example.com"),
                                ("  VPN.Example.COM  ", "vpn.example.com"),
                                ("ВПН.РФ", "xn--b1awf.xn--p1ai")):
            with self.subTest(value=value):
                self.assertEqual(runtime.domain_name(value), expected)
                self.assertEqual(runtime.server_address(value, allow_domain=True), expected)

    def test_domain_rejects_protocols_paths_ports_controls_and_ambiguous_ip(self):
        values = ("", "localhost", "vpn.example.com..", ".example.com", "a..example.com",
                  "https://vpn.example.com", "vpn.example.com:443", "root@vpn.example.com",
                  "vpn.example.com/path", "vpn.example.com?key=value", "*.example.com",
                  "-oProxyCommand=malicious", "vpn.example.com; touch /tmp/marker",
                  "vpn.example.com\n", "\tvpn.example.com", "vpn.example.com\x00",
                  "8.8.8.8", "999.999.999.999", "0127.0.0.1", "vpn.example.123",
                  "2001:4860:4860::8888", "a" * 64 + ".example.com", None, 123)
        for value in values:
            with self.subTest(value=repr(value)), self.assertRaises(runtime.SetupError):
                runtime.domain_name(value)

    def test_server_address_never_treats_disallowed_ip_as_a_domain(self):
        for value in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "100.64.0.1",
                      "224.0.0.1", "255.255.255.255", "2001:4860:4860::8888", "999.999.999.999"):
            with self.subTest(value=value), self.assertRaises(runtime.SetupError):
                runtime.server_address(value, allow_domain=True)
        self.assertEqual(runtime.server_address("8.8.8.8", allow_domain=True), "8.8.8.8")
        with self.assertRaises(runtime.SetupError):
            runtime.server_address("vpn.example.com")


class StandalonePromptTests(unittest.TestCase):
    def test_first_install_prompts_with_role_default_mask_and_optional_ru_domain(self):
        with tempfile.TemporaryDirectory() as temporary:
            for role, host, default in (("ru", "vpn.example.com", "ya.ru"),
                                        ("arm", "9.9.9.9", "www.microsoft.com")):
                with self.subTest(role=role):
                    public_key = base64.urlsafe_b64encode(b"a" * 32).decode().rstrip("=")
                    endpoint = {"host": "9.9.9.9", "port": 443, "sni": "chosen-arm.example.com",
                                "public_key": public_key, "short_id": "00112233"}
                    arm_link = runtime.make_vless_link(endpoint, "12345678-1234-4234-8234-123456789abc", "ru-uplink")
                    answers = [host, "443", "", arm_link, "user1"] if role == "ru" else [host, "443", "", "8.8.8.8"]
                    deployment = types.SimpleNamespace(
                        role=role, root=Path(temporary), load_state=mock.Mock(return_value=None),
                        pull_image=mock.Mock(return_value="pinned-image"),
                        keypair=mock.Mock(return_value=("private", public_key)),
                        apply_state=mock.Mock(), print_profile=mock.Mock(), test_uplink=mock.Mock())
                    with mock.patch("builtins.input", side_effect=answers) as prompt, \
                         mock.patch.object(runtime, "check_port"), \
                         mock.patch.object(runtime, "check_target") as target, \
                         mock.patch.object(runtime.socket, "create_connection", return_value=mock.MagicMock()), \
                         contextlib.redirect_stdout(io.StringIO()):
                        runtime.install(deployment)
                    saved = deployment.apply_state.call_args.args[0]
                    self.assertEqual(saved["host"], host)
                    self.assertEqual(saved["sni"], default)
                    self.assertIn("[" + default + "]", prompt.call_args_list[2].args[0])
                    target.assert_called_once_with(default)


if __name__ == "__main__":
    unittest.main()
