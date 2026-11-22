import base64
import contextlib
import copy
import json
import os
from pathlib import Path
import stat
import struct
import tempfile
import types
import unittest
from unittest import mock

import remote_worker
import traffic_tests as traffic
from vpn_cascade.resources import read_resources


class FakeBudget:
    def __init__(self, replies=None, callback=None):
        self.replies = list(replies or [])
        self.callback = callback
        self.calls = []

    def run(self, args, timeout=10, binary=False):
        self.calls.append((args, timeout, binary))
        if self.callback:
            return self.callback(args, timeout, binary)
        if not self.replies:
            raise AssertionError("Unexpected command: " + str(args))
        response = self.replies.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


class FakeProbe:
    def __init__(self, *args, **kwargs):
        self.proxy = "127.0.0.1:54321"
        self.logs = "accepted connection, UUID 12345678-1234-4234-8234-123456789abd"
        self.cleanup_error = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


class TrafficTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.installer_temp = tempfile.TemporaryDirectory(prefix="vpn-traffic-fixture-")
        cls.addClassCleanup(cls.installer_temp.cleanup)
        installer = Path(cls.installer_temp.name) / "install_ru.sh"
        installer.write_bytes(read_resources()["install_ru.sh"])
        cls.runtime = remote_worker.load_runtime(installer, "ru")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.arm = {
            "version": 1, "role": "arm", "host": "9.9.9.9", "port": 443,
            "sni": "www.microsoft.com", "created_at": "before",
            "image": "ghcr.io/xtls/xray-core@sha256:" + "b" * 64,
            "private_key": "PRIVATE-UNCHANGED", "public_key": base64.urlsafe_b64encode(b"a" * 32).decode().rstrip("="),
            "short_id": "aabbccdd", "ru_ip": "8.8.8.8", "service_uuid": "12345678-1234-4234-8234-123456789abc",
        }
        arm_remote = self.runtime.endpoint(self.arm)
        arm_remote["uuid"] = self.arm["service_uuid"]
        self.ru = {
            **{key: value for key, value in self.arm.items() if key not in ("service_uuid", "ru_ip")},
            "role": "ru", "host": "8.8.8.8", "armenia": arm_remote,
            "users": [{"name": "user1", "uuid": "12345678-1234-4234-8234-123456789abd"}],
        }

    def deployment(self, state):
        root = Path(self.temp.name)
        (root / "runtime").mkdir(exist_ok=True)
        (root / "runtime/config.json").write_text(json.dumps(self.runtime.make_config(state)))
        return types.SimpleNamespace(root=root, role=state["role"],
             load_state=lambda: copy.deepcopy(state),
             apply_state=mock.Mock(side_effect=AssertionError("Must not apply state")),
             locked=mock.Mock(side_effect=AssertionError("Must not lock/recover")),
             export_profiles=mock.Mock(side_effect=AssertionError("Must not export")),
             recover=mock.Mock(side_effect=AssertionError("Must not recover")))

    def test_curl_pinned_destination_keeps_hostname_and_sni(self):
        args = traffic.curl_args("https://example.com/path", "127.0.0.1:1234", "1.1.1.1")
        self.assertIn("--socks5", args)
        self.assertNotIn("--socks5-hostname", args)
        self.assertIn("example.com:443:1.1.1.1", args)
        self.assertEqual(args[args.index("--noproxy") + 1], "")

    def test_hostname_proxy_and_direct_noproxy_are_explicit(self):
        proxy = traffic.curl_args("https://ya.ru", "127.0.0.1:1234")
        direct = traffic.curl_args("https://ya.ru")
        self.assertIn("--socks5-hostname", proxy)
        self.assertEqual(direct[direct.index("--noproxy") + 1], "*")

    def test_http_forbidden_is_warning_not_green_success(self):
        budget = FakeBudget([(0, "__VPN_HTTP__403 345 0.123\n", "")])
        result = traffic.http_check(budget, "https://www.gosuslugi.ru/")
        self.assertEqual(result["status"], "warn")
        self.assertTrue(result["tls_ok"])
        self.assertTrue(result["site_blocked"])
        self.assertEqual(result["response_bytes"], 345)
        self.assertEqual(result["seconds"], 0.123)

    def test_tls_error_explained_without_claiming_dpi(self):
        budget = FakeBudget([(35, "__VPN_HTTP__000 0 0.1", "SSL_ERROR_SYSCALL")])
        result = traffic.http_check(budget, "https://example.com", "127.0.0.1:1234")
        self.assertEqual(result["status"], "fail")
        self.assertIn("TLS/SSL", result["detail"])
        self.assertFalse(result["tls_ok"])

    def test_ip_control_site_fallback_retains_first_failure(self):
        budget = FakeBudget([(35, "", "handshake failed"), (0, "9.9.9.9\n", "")])
        result = traffic.exit_ip_check(budget, "127.0.0.1:1234", "9.9.9.9")
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["fallback_used"])
        self.assertIn("35", result["attempts"][0]["detail"])

    def test_wrong_proxy_exit_not_silently_accepted(self):
        budget = FakeBudget([(0, "8.8.8.8", ""), (0, "8.8.4.4", "")])
        result = traffic.exit_ip_check(budget, "127.0.0.1:1234", "9.9.9.9")
        self.assertEqual(result["status"], "fail")
        self.assertNotIn("exit_ip", result)

    def test_multicast_is_not_a_valid_public_exit(self):
        with self.assertRaises(traffic.DiagnosticError):
            traffic.public_ip("224.0.0.1")

    def test_getaddrinfo_is_child_process_with_bounded_timeout(self):
        budget = FakeBudget([(0, '["1.1.1.1"]', "")])
        self.assertEqual(traffic.resolve_ipv4(budget, "example.com"), ["1.1.1.1"])
        args, timeout, _ = budget.calls[0]
        self.assertEqual(args[:2], ["python3", "-c"])
        self.assertIn("socket.getaddrinfo", args[2])
        self.assertEqual(timeout, 4)

    def test_dns_wire_response_parses_compressed_a_record(self):
        query = traffic.dns_query("ya.ru")
        packet = struct.pack("!HHHHHH", 0x4A51, 0x8180, 1, 1, 0, 0) + query[12:]
        packet += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([77, 88, 8, 8])
        self.assertEqual(traffic.parse_dns_response(packet), ["77.88.8.8"])

    def test_dns_http_html_and_nxdomain_do_not_count_as_valid_answers(self):
        for packet in (b"<html>oops</html>", struct.pack("!HHHHHH", 0x4A51, 0x8183, 1, 0, 0, 0)):
            with self.assertRaises(traffic.DiagnosticError):
                traffic.parse_dns_response(packet)

    def test_docker_logs_collects_container_stderr_on_success(self):
        budget = FakeBudget([(0, "stdout log", "REALITY error on stderr")])
        result = traffic.docker_logs(budget, "a" * 64)
        self.assertIn("stdout log", result)
        self.assertIn("REALITY error on stderr", result)

    def test_secret_scrubbing_recursive_includes_runtime_keys_and_links(self):
        hidden = traffic.secret_values(self.ru, {"ru_probe": {"uuid": "EXTRA-UUID"}})
        value = {"checks": [{"log_tail": "PRIVATE-UNCHANGED EXTRA-UUID " + self.ru["public_key"]
                 + " aabbccdd vless://some-secret@example.com:443?pbk=secret"}]}
        text = json.dumps(traffic.sanitize(value, hidden))
        for secret in ("PRIVATE-UNCHANGED", "EXTRA-UUID", self.ru["public_key"], "aabbccdd", "some-secret"):
            self.assertNotIn(secret, text)

    def test_state_runtime_difference_reports_only_section_names(self):
        dep = self.deployment(self.ru)
        path = Path(dep.root) / "runtime/config.json"
        config = json.loads(path.read_text())
        config["inbounds"][0]["settings"]["users"][0]["id"] = "OTHER-SECRET"
        path.write_text(json.dumps(config))
        result = traffic.compare_runtime(self.runtime, dep, self.ru)
        self.assertEqual(result["status"], "warn")
        self.assertEqual(result["different_sections"], ["inbounds"])
        self.assertNotIn("OTHER-SECRET", json.dumps(result))

    def test_expected_foreign_credentials_mismatch_does_not_print_values(self):
        result = traffic.compare_arm(self.ru, {"uuid": "OTHER-SECRET", "short_id": "secret-short"})
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["different_fields"], ["short_id", "uuid"])
        self.assertNotIn("OTHER-SECRET", json.dumps(result))

    def test_single_failed_check_does_not_stop_following_checks(self):
        report = traffic.Report()
        report.attempt("first", "first", lambda: (_ for _ in ()).throw(traffic.DiagnosticError("failed")))
        report.attempt("second", "second", lambda: {"status": "ok", "detail": "works"})
        self.assertEqual([item["status"] for item in report.checks], ["fail", "ok"])

    def test_budget_expiration_is_explicit_skip(self):
        report = traffic.Report()
        report.attempt("late", "late", lambda: (_ for _ in ()).throw(traffic.BudgetExpired("deadline")))
        self.assertEqual(report.checks[0]["status"], "skip")

    def test_pinned_ip_success_is_recorded_alongside_hostname_failure(self):
        report = traffic.Report(traffic.secret_values(self.ru))
        dep = self.deployment(self.ru)

        def sites(budget, url, proxy=None, pinned_ip=None, tls13=False):
            return {"status": "ok" if pinned_ip else "fail", "detail": "pinned works" if pinned_ip else "hostname failed",
                    "http_code": 200 if pinned_ip else 0}

        with mock.patch.object(traffic, "SocksProbe", FakeProbe), mock.patch.object(traffic, "http_check", side_effect=sites), \
             mock.patch.object(traffic, "resolve_ipv4", return_value=["1.1.1.1"]), \
             mock.patch.object(traffic, "exit_ip_check", return_value={"status": "ok", "detail": "IP works", "exit_ip": "9.9.9.9"}):
            traffic.run_session(report, FakeBudget(), self.runtime, dep, self.ru, self.runtime.endpoint(self.ru),
                                self.ru["users"][0]["uuid"], "full", "Full", websites=True)
        by_id = {check["id"]: check for check in report.checks}
        self.assertEqual(by_id["full.site.1"]["status"], "fail")
        self.assertEqual(by_id["full.pinned.ru"]["status"], "ok")
        self.assertEqual(by_id["full.pinned.foreign"]["status"], "ok")

    def diagnostic_budget(self):
        def callback(args, timeout, binary):
            if args[:3] == ["getent", "ahostsv4", "api.ipify.org"]:
                return 0, "1.1.1.1 STREAM api.ipify.org\n", ""
            if args[:2] == ["docker", "compose"]:
                return 0, "a" * 64, ""
            if args[:2] == ["docker", "inspect"]:
                return 0, "running 0 0", ""
            if args[:2] == ["docker", "logs"]:
                return 0, "Xray started", ""
            if args[0] == "ss":
                return 0, "LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:xray", ""
            if args[:3] == ["docker", "image", "inspect"]:
                return 0, "sha256:image", ""
            raise AssertionError(args)
        return FakeBudget(callback=callback)

    def test_ip_echo_success_never_hides_failed_website_tests_or_mutates_state(self):
        dep = self.deployment(self.ru)
        budget = self.diagnostic_budget()
        before = (Path(dep.root) / "runtime/config.json").read_bytes()

        def sites(budget, url, proxy=None, pinned_ip=None, tls13=False):
            return {"status": "ok" if tls13 else "fail", "detail": "TLS target" if tls13 else "website curl 35", "http_code": 200 if tls13 else 0}

        with mock.patch.object(traffic, "Budget", return_value=budget), mock.patch.object(traffic, "SocksProbe", FakeProbe), \
             mock.patch.object(traffic, "tls_target_check", return_value={"status": "ok", "detail": "TLS 1.3 works"}), \
             mock.patch.object(traffic, "http_check", side_effect=sites), mock.patch.object(traffic, "resolve_ipv4", return_value=["1.1.1.1"]), \
             mock.patch.object(traffic, "tcp_check", side_effect=OSError("TCP blocked")), \
             mock.patch.object(traffic, "exit_ip_check", return_value={"status": "ok", "detail": "IP works", "exit_ip": "8.8.8.8"}), \
             mock.patch.object(traffic, "doh_check", return_value={"status": "ok", "detail": "DNS works", "answers": ["1.1.1.1"]}):
            result = traffic.diagnose(self.runtime, dep, {"role": "ru", "expected_arm": self.ru["armenia"]})
        self.assertFalse(result["summary"]["ok"])
        self.assertEqual(result["summary"]["exit_ip"], "8.8.8.8")
        self.assertFalse(result["summary"]["country_routing_proven"])
        self.assertEqual(result["summary"]["website_checks"], 6)
        self.assertEqual(result["summary"]["website_successes"], 0)
        self.assertTrue(any(check["id"] == "full.doh.foreign" for check in result["checks"]))
        self.assertEqual(before, (Path(dep.root) / "runtime/config.json").read_bytes())
        for method in (dep.locked, dep.recover, dep.apply_state, dep.export_profiles):
            method.assert_not_called()
        text = json.dumps(result)
        self.assertNotIn(self.ru["users"][0]["uuid"], text)

    def test_temporary_config_has_private_mode_and_failed_start_is_cleaned(self):
        dep = self.deployment(self.ru)
        seen_paths = []

        def callback(args, timeout, binary):
            if args[:2] == ["docker", "run"]:
                mount = args[args.index("--mount") + 1]
                folder = mount.split("src=", 1)[1].split(",dst=", 1)[0]
                config_path = Path(folder) / "config.json"
                self.assertEqual(stat.S_IMODE(config_path.stat().st_mode), 0o600)
                seen_paths.append(Path(folder))
                return (1, "", "startup failed") if "-d" in args else (0, "valid", "")
            if args[:2] == ["docker", "logs"]:
                return 0, "", "error log on stderr"
            if args[:3] == ["docker", "rm", "-f"]:
                return 0, "removed", ""
            raise AssertionError(args)

        budget = FakeBudget(callback=callback)
        endpoint = self.runtime.endpoint(self.ru)
        probe = traffic.SocksProbe(self.runtime, dep, budget, self.ru["image"], endpoint,
                                   self.ru["users"][0]["uuid"], [])
        with mock.patch.object(traffic, "Budget", return_value=budget):
            with self.assertRaisesRegex(traffic.DiagnosticError, "startup failed"):
                with probe:
                    self.fail("failed startup must not enter context")
        self.assertTrue(any(args[:3] == ["docker", "rm", "-f"] and args[-1] == probe.container for args, _, _ in budget.calls))
        self.assertIn("error log on stderr", probe.logs)
        self.assertTrue(all(not path.exists() for path in seen_paths))

    def test_missing_state_does_not_call_any_recovery(self):
        dep = types.SimpleNamespace(root=Path(self.temp.name), role="ru", load_state=lambda: None)
        budget = FakeBudget([(0, "1.1.1.1 STREAM api.ipify.org", "")])
        with mock.patch.object(traffic, "Budget", return_value=budget), \
             mock.patch.object(traffic, "exit_ip_check", return_value={"status": "fail", "detail": "No network"}):
            result = traffic.diagnose(self.runtime, dep, {"role": "ru"})
        self.assertFalse(result["summary"]["ok"])
        self.assertEqual(result["checks"][0]["status"], "fail")

    def test_budget_skips_essential_websites_cannot_report_green(self):
        dep = self.deployment(self.arm)
        budget = self.diagnostic_budget()
        with mock.patch.object(traffic, "Budget", return_value=budget), \
             mock.patch.object(traffic, "http_check", return_value={"status": "skip", "detail": "time budget expired"}), \
             mock.patch.object(traffic, "tls_target_check", return_value={"status": "skip", "detail": "time budget expired"}), \
             mock.patch.object(traffic, "exit_ip_check", return_value={"status": "ok", "detail": "IP works", "exit_ip": "9.9.9.9"}):
            result = traffic.diagnose(self.runtime, dep, {"role": "arm"})
        self.assertFalse(result["summary"]["complete"])
        self.assertFalse(result["summary"]["ok"])
        self.assertEqual(result["summary"]["counts"]["fail"], 0)
        incomplete = [check for check in result["checks"] if check["id"] == "diagnostic.incomplete"]
        self.assertEqual(incomplete[0]["missing_checks"], ["direct.site.1", "direct.site.2"])


if __name__ == "__main__":
    unittest.main()
