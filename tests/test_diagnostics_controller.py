"""Traffic-diagnostics boundaries: no deployment actions and no exported credentials."""

import base64
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import stat
import tarfile
import tempfile
import types
import unittest
from unittest import mock
from urllib.parse import urlencode

from vpn_cascade import cli, config, diagnostics, profiles, ssh, transport, workflows
from vpn_cascade.errors import SetupError
from vpn_cascade.resources import read_resources
import remote_worker


RU_UUID = "11111111-1111-4111-8111-111111111111"
ARM_UUID = "22222222-2222-4222-8222-222222222222"
RANDOM_LOG_UUID = "33333333-3333-4333-8333-333333333333"
RU_KEY = "R" * 43
ARM_KEY = "A" * 43
RU_SID = "abcdef0123456789"
ARM_SID = "0123456789abcdef"


def config_fixture():
    return {
        "version": 1,
        "servers": {
            "arm": {"host": "1.1.1.1", "password": "arm ROOT password $secret"},
            "ru": {"host": "8.8.8.8", "password": "ru ROOT password 'secret'"},
        },
    }


def context_fixtures():
    arm_endpoint = {"host": "1.1.1.1", "port": 443, "sni": "www.microsoft.com",
                    "public_key": ARM_KEY, "short_id": ARM_SID, "uuid": ARM_UUID}
    ru_endpoint = {"host": "8.8.8.8", "port": 443, "sni": "www.microsoft.com",
                   "public_key": RU_KEY, "short_id": RU_SID, "uuid": RU_UUID}
    return {
        "arm": {"ok": True, "role": "arm", "installed": True,
                "endpoint": arm_endpoint, "allowed_ru_ip": "8.8.8.8"},
        "ru": {"ok": True, "role": "ru", "installed": True,
               "endpoint": ru_endpoint, "armenia": copy.deepcopy(arm_endpoint),
               "users": [{"name": "user1", "uuid": RU_UUID}]},
    }


def profile_link(context=None, **query_changes):
    context = context or context_fixtures()["ru"]
    endpoint = context["endpoint"]
    query = {"encryption": "none", "security": "reality", "type": "tcp",
             "flow": "xtls-rprx-vision", "sni": endpoint["sni"], "fp": "chrome",
             "pbk": endpoint["public_key"], "sid": endpoint["short_id"]}
    query.update(query_changes)
    query = {key: value for key, value in query.items() if value is not None}
    return "vless://{}@{}:{}?{}#user1".format(
        RU_UUID, endpoint["host"], endpoint["port"], urlencode(query))


class ReportSanitizationTests(unittest.TestCase):
    def test_scrubber_removes_fields_embedded_tokens_uuids_and_links_recursively(self):
        password = "known root password"
        key = "q" * 43
        data = {"password": password, "private_key": key, "public_key": key,
                "short_id": RU_SID, "uuid": RU_UUID, "link": profile_link(),
                "users": [{"name": "user1", "uuid": RU_UUID}],
                "nested": [{"detail": "TLS issue " + password + " " + key + " " +
                            RANDOM_LOG_UUID + " " + profile_link(), "count": 2}]}
        original = copy.deepcopy(data)
        scrubbed = diagnostics.scrub_report(data, (password, key, RU_SID))
        encoded = json.dumps(scrubbed)
        for secret in (password, key, RU_SID, RU_UUID, RANDOM_LOG_UUID, "vless://"):
            self.assertNotIn(secret, encoded)
        self.assertEqual(scrubbed["nested"][0]["count"], 2)
        self.assertIn("TLS issue", encoded)
        self.assertEqual(data, original)

    def test_camelcase_and_hyphenated_xray_credentials_are_scrubbed(self):
        data = {"privateKey": "private-value", "PublicKey": "public-value",
                "shortId": "short-value", "client-ID": "client-value",
                "Password": "password-value", "nested": {"detail": "private-value client-value"}}
        hidden = list(diagnostics.diagnostic_secrets(data))
        for secret in ("private-value", "public-value", "short-value", "client-value", "password-value"):
            self.assertIn(secret, hidden)
            self.assertNotIn(secret, json.dumps(diagnostics.scrub_report(data, hidden)))

    def test_diagnostic_secret_discovery_includes_both_servers_and_contexts(self):
        data = {"config": config_fixture(), "contexts": context_fixtures()}
        hidden = set(diagnostics.diagnostic_secrets(data))
        for expected in (config_fixture()["servers"]["ru"]["password"],
                         config_fixture()["servers"]["arm"]["password"],
                         RU_KEY, ARM_KEY, RU_SID, ARM_SID, RU_UUID, ARM_UUID):
            self.assertIn(expected, hidden)

    def test_context_comparison_does_not_log_mismatching_secret_values(self):
        contexts = context_fixtures()
        contexts["ru"]["armenia"]["uuid"] = RANDOM_LOG_UUID
        contexts["ru"]["armenia"]["public_key"] = "B" * 43
        checks = diagnostics.compare_diagnostic_contexts(contexts["arm"], contexts["ru"])
        self.assertEqual(checks[0]["status"], "fail")
        rendered = json.dumps(checks)
        self.assertIn("uuid", rendered)
        self.assertIn("public_key", rendered)
        for secret in (ARM_UUID, RANDOM_LOG_UUID, ARM_KEY, "B" * 43):
            self.assertNotIn(secret, rendered)

    def test_matching_contexts_and_missing_installation(self):
        contexts = context_fixtures()
        self.assertEqual(diagnostics.compare_diagnostic_contexts(contexts["arm"], contexts["ru"])[0]["status"], "ok")
        self.assertEqual(diagnostics.compare_diagnostic_contexts({"installed": False}, contexts["ru"]), [])


class LocalProfileDiagnosisTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cfg = self.root / "vpn.cfg"
        self.folder = self.root / "vpn-clients"
        self.folder.mkdir(mode=0o700)
        self.context = context_fixtures()["ru"]

    def check_link(self, link):
        (self.folder / "user1.txt").write_text(link + "\n")
        return profiles.inspect_local_profiles(self.cfg, self.context)[0]

    def test_actual_profile_is_ok_and_stale_credentials_fail_without_values(self):
        self.assertEqual(self.check_link(profile_link())["status"], "ok")
        stale = profile_link(pbk="S" * 43)
        check = self.check_link(stale)
        self.assertEqual(check["status"], "fail")
        self.assertNotIn("S" * 43, json.dumps(check))
        self.assertNotIn(RU_UUID, json.dumps(check))

    def test_unsupported_flow_is_not_mistaken_for_matching_profile(self):
        self.assertEqual(self.check_link(profile_link(flow="wrong-flow"))["status"], "fail")

    def test_supported_udp443_flow_is_valid(self):
        self.assertEqual(self.check_link(profile_link(flow="xtls-rprx-vision-udp443"))["status"], "ok")

    def test_wrong_transport_security_and_encryption_fail(self):
        for change in ({"type": "ws"}, {"security": "none"}, {"encryption": "unsupported"}):
            with self.subTest(change=change):
                self.assertEqual(self.check_link(profile_link(**change))["status"], "fail")

    def test_duplicate_query_value_is_not_accepted_as_matching_profile(self):
        self.assertEqual(self.check_link(profile_link().replace("#user1", "&flow=wrong-flow#user1"))["status"], "fail")

    def test_missing_profiles_skip_and_symbolic_link_is_not_read(self):
        self.assertEqual(profiles.inspect_local_profiles(self.cfg, self.context)[0]["status"], "skip")
        secret_target = self.root / "outside.txt"
        secret_target.write_text(profile_link())
        (self.folder / "user1.txt").symlink_to(secret_target)
        self.assertEqual(profiles.inspect_local_profiles(self.cfg, self.context)[0]["status"], "skip")


class FakeDiagnosticSession:
    """Execute the real upload/invoke/cleanup plumbing against deterministic SSH replies."""

    def __init__(self, harness):
        self.harness = harness

    def run(self, role, command, payload=b"", stream=False, timeout=1800):
        self.harness.calls.append((role, command, payload))
        if command == "bash -s":
            if role in self.harness.fail_preflight:
                raise SetupError(self.harness.fail_preflight[role])
            return "VPN_SUPER_PREFLIGHT_OK\n"
        if "tar -xzf -" in command:
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
                self.harness.uploads[role] = archive.getnames()
            return ""
        if command.startswith("rm -rf -- /root/.vpn-super/runs/"):
            self.harness.cleaned.add(role)
            return ""
        if command.startswith("python3 -u ") and command.endswith("/remote_worker.py"):
            request = json.loads(payload)
            self.harness.requests.append((role, request))
            action = request["action"]
            if (role, action) in self.harness.fail_actions:
                raise SetupError(self.harness.fail_actions[role, action])
            if action == "diagnostic-context":
                result = self.harness.contexts[role]
            elif action == "diagnose":
                result = self.harness.results[role]
            else:
                raise AssertionError("Diagnostics must not invoke action " + action)
            return ssh.RESULT_MARKER + base64.b64encode(json.dumps(result).encode()).decode() + "\n"
        raise AssertionError("Unexpected SSH command: " + command)


class DiagnosticWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cfg = self.root / "vpn.cfg"
        self.config = config_fixture()
        config.save_config(self.cfg, self.config)
        self.contexts = context_fixtures()
        self.results = {
            "arm": {"checks": [{"id": "egress", "label": "Foreign HTTPS", "status": "ok", "detail": "HTTPS response 200"}],
                    "summary": {"exit_ip": "1.1.1.1"}, "hints": []},
            "ru": {"checks": [{"id": "chain", "label": "VPN chain", "status": "ok", "detail": "HTTPS response 200"}],
                   "summary": {"exit_ip": "8.8.8.8"}, "hints": []},
        }
        self.fail_preflight = {}
        self.fail_actions = {}
        self.calls, self.requests, self.uploads, self.cleaned = [], [], {}, set()
        # Real bootstrap-prefix parsing is exercised, but no archive content is executed.
        generated = read_resources()
        self.resources = {"install_ru.sh": generated["install_ru.sh"],
                          "install_arm.sh": generated["install_arm.sh"],
                          "remote_worker.py": b"# fake worker bytes\n",
                          "traffic_tests.py": b"# fake diagnostic bytes\n"}
        self.session_patch = mock.patch.object(diagnostics, "SSHSession", side_effect=lambda *args: FakeDiagnosticSession(self))
        self.session_patch.start()
        self.addCleanup(self.session_patch.stop)
        self.network_patch = mock.patch.object(diagnostics.socket, "create_connection", return_value=mock.MagicMock())
        self.network_patch.start()
        self.addCleanup(self.network_patch.stop)

    def run_diagnostics(self):
        self.output = io.StringIO()
        with contextlib.redirect_stdout(self.output), contextlib.redirect_stderr(self.output):
            return diagnostics.diagnose_traffic(self.config, self.cfg, self.resources)

    def reports(self):
        folder = self.root / "vpn-diagnostics"
        return folder, list(folder.glob("*.log")), list(folder.glob("*.json"))

    def test_diagnostics_use_only_context_and_diagnose_actions_then_cleanup(self):
        before_cfg = self.cfg.read_bytes()
        with mock.patch.object(workflows, "install_all", side_effect=AssertionError("No install")), \
             mock.patch.object(workflows, "create_user", side_effect=AssertionError("No add-user")), \
             mock.patch.object(config, "prompt_config", side_effect=AssertionError("No new credentials")):
            report = self.run_diagnostics()
        self.assertEqual([(role, request["action"]) for role, request in self.requests],
                         [("arm", "diagnostic-context"), ("ru", "diagnostic-context"),
                          ("arm", "diagnose"), ("ru", "diagnose")])
        self.assertEqual(self.cleaned, {"arm", "ru"})
        self.assertEqual(self.cfg.read_bytes(), before_cfg)
        for role in ("arm", "ru"):
            self.assertIn("traffic_tests.py", self.uploads[role])
        for _, command, _ in self.calls:
            self.assertNotIn("/bootstrap.sh", command)
            self.assertNotIn("apt-get", command)
            self.assertNotIn("systemctl", command)
        self.assertEqual(report["counts"]["fail"], 0)

    def test_arm_ssh_failure_does_not_prevent_ru_tests_and_report(self):
        self.fail_preflight["arm"] = "ARM SSH unavailable: " + self.config["servers"]["arm"]["password"]
        report = self.run_diagnostics()
        actions = [(role, request["action"]) for role, request in self.requests]
        self.assertEqual(actions, [("ru", "diagnostic-context"), ("ru", "diagnose")])
        self.assertEqual(self.cleaned, {"ru"})
        self.assertTrue(any(check["id"] == "arm_ssh" and check["status"] == "fail" for check in report["checks"]))
        self.assertTrue(any(check["id"] == "ru:chain" for check in report["checks"]))
        folder, logs, jsons = self.reports()
        self.assertEqual(len(logs), 1)
        self.assertEqual(len(jsons), 1)
        self.assertNotIn(self.config["servers"]["arm"]["password"], self.output.getvalue())

    def test_partial_failure_keeps_sanitized_errors_and_logs_with_private_permissions(self):
        root_password = self.config["servers"]["ru"]["password"]
        self.fail_actions["ru", "diagnose"] = "TLS handshake failed\nlog " + root_password + " " + RU_KEY + " " + RU_UUID + " " + profile_link()
        self.results["arm"]["checks"][0]["detail"] = "Xray log remains useful\n" + ARM_KEY + " " + RANDOM_LOG_UUID
        self.results["arm"]["checks"][0].update({
            "http_code": 403, "response_bytes": 128, "seconds": 0.25, "curl_code": 0,
            "dns_mode": "hostname", "log_tail": "transport/internet: trace still useful " + ARM_KEY,
            "attempts": [{"url": "https://ya.ru/", "detail": "HTTP application reply retained " + RU_UUID}],
        })
        report = self.run_diagnostics()
        folder, logs, jsons = self.reports()
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
        self.assertEqual(len(logs), 1)
        self.assertEqual(len(jsons), 1)
        for path in logs + jsons:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        combined = self.output.getvalue() + logs[0].read_text() + jsons[0].read_text()
        self.assertIn("TLS handshake failed", combined)
        self.assertIn("Xray log remains useful", combined)
        text_log = logs[0].read_text()
        self.assertIn("transport/internet: trace still useful", text_log)
        self.assertIn("HTTP application reply retained", text_log)
        self.assertIn("https://ya.ru/", text_log)
        self.assertIn("http_code=403", text_log)
        self.assertIn("curl_code=0", text_log)
        self.assertIn("response_bytes=128", text_log)
        for secret in (root_password, RU_KEY, ARM_KEY, RU_UUID, RANDOM_LOG_UUID, "vless://"):
            self.assertNotIn(secret, combined)
        self.assertEqual(self.cleaned, {"arm", "ru"})
        self.assertGreater(report["counts"]["fail"], 0)


class DiagnosticWorkerReadOnlyTests(unittest.TestCase):
    def fixture(self, role):
        contexts = context_fixtures()
        endpoint = contexts[role]["endpoint"]
        state = dict(endpoint, version=1, role=role, private_key="DO-NOT-RETURN-PRIVATE-KEY",
                     service_uuid=ARM_UUID, ru_ip="8.8.8.8", users=[{"name": "user1", "uuid": RU_UUID}],
                     armenia=contexts["ru"]["armenia"])
        runtime = types.SimpleNamespace(endpoint=lambda value: {key: value[key] for key in
                                       ("host", "port", "sni", "public_key", "short_id")})
        runtime.make_vless_link = mock.Mock(return_value="vless://fixture-uplink")
        runtime.run_command = mock.Mock(side_effect=AssertionError("No docker pull or shell mutation"))
        deployment = mock.Mock()
        deployment.load_state.return_value = state
        for name in ("locked", "recover", "apply_state", "export_profiles", "pull_image", "activate", "validate"):
            setattr(deployment, name, mock.Mock(side_effect=AssertionError("Read-only action called " + name)))
        return runtime, deployment

    def test_context_is_read_only_and_never_returns_private_key(self):
        for role in ("arm", "ru"):
            with self.subTest(role=role), mock.patch.dict(os.environ):
                runtime, deployment = self.fixture(role)
                request = {"role": role, "action": "diagnostic-context", "installer": "/not-read.sh"}
                result = remote_worker.execute(request, runtime=runtime, deployment=deployment)
                self.assertTrue(result["installed"])
                deployment.load_state.assert_called_once_with()
                runtime.run_command.assert_not_called()
                self.assertNotIn("DO-NOT-RETURN-PRIVATE-KEY", json.dumps(result))
                if role == "arm":
                    self.assertEqual(result["endpoint"]["uuid"], ARM_UUID)
                    self.assertEqual(result["link"], "vless://fixture-uplink")
                    runtime.make_vless_link.assert_called_once_with(
                        runtime.endpoint(deployment.load_state.return_value), ARM_UUID, "ru-uplink")
                else:
                    self.assertEqual(result["users"], [{"name": "user1", "uuid": RU_UUID}])

    def test_context_on_uninstalled_node_does_not_create_or_recover_deployment(self):
        runtime, deployment = self.fixture("ru")
        deployment.load_state.return_value = None
        with mock.patch.dict(os.environ):
            result = remote_worker.execute({"role": "ru", "action": "diagnostic-context"},
                                           runtime=runtime, deployment=deployment)
        self.assertFalse(result["installed"])
        deployment.locked.assert_not_called()
        deployment.recover.assert_not_called()

    def test_diagnose_delegates_before_lock_recovery_and_deployment_writes(self):
        runtime, deployment = self.fixture("ru")
        module = types.ModuleType("traffic_tests")
        module.diagnose = mock.Mock(return_value={"checks": [], "summary": {}})
        request = {"role": "ru", "action": "diagnose"}
        with mock.patch.dict("sys.modules", {"traffic_tests": module}), mock.patch.dict(os.environ):
            result = remote_worker.execute(request, runtime=runtime, deployment=deployment)
        self.assertEqual(result, {"checks": [], "summary": {}})
        module.diagnose.assert_called_once_with(runtime, deployment, request)
        deployment.load_state.assert_not_called()
        deployment.locked.assert_not_called()
        deployment.recover.assert_not_called()


class DiagnosticStreamingTests(unittest.TestCase):
    def test_diagnostic_raw_stderr_is_not_streamed_before_report_sanitization(self):
        session = mock.Mock()
        session.run.return_value = ssh.RESULT_MARKER + base64.b64encode(b'{"ok":true}').decode() + "\n"
        for action in ("diagnostic-context", "diagnose"):
            with self.subTest(action=action):
                transport.invoke_worker(session, "/root/.vpn-super/runs/" + "a" * 24, "ru", action)
                self.assertFalse(session.run.call_args.kwargs["stream"])


class DiagnoseCommandLineTests(unittest.TestCase):
    def test_diagnose_argument_never_enters_menu_install_or_prompts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cfg = root / "vpn.cfg"
            config.save_config(cfg, config_fixture())
            with mock.patch.object(cli, "read_resources", return_value={}), \
                 mock.patch.object(cli, "diagnose_traffic", return_value={"counts": {"fail": 0}}) as diagnose, \
                 mock.patch.object(cli, "install_all", side_effect=AssertionError("No installation")), \
                 mock.patch.object(cli, "create_user", side_effect=AssertionError("No add-user")), \
                 mock.patch.object(cli, "prompt_config", side_effect=AssertionError("No credential prompts")), \
                 mock.patch.object(cli, "manage_geoip", side_effect=AssertionError("No GeoIP mutation")), \
                 mock.patch("builtins.input", side_effect=AssertionError("No menu input")):
                code = cli.main(["--launcher", str(root / "vpn.sh"), "--diagnose"])
            self.assertEqual(code, 0)
            diagnose.assert_called_once()
            self.assertEqual(diagnose.call_args.args[1].resolve(), cfg.resolve())

    def test_diagnose_failure_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config.save_config(root / "vpn.cfg", config_fixture())
            with mock.patch.object(cli, "read_resources", return_value={}), \
                 mock.patch.object(cli, "diagnose_traffic", return_value={"counts": {"fail": 2}}):
                self.assertEqual(cli.main(["--launcher", str(root / "vpn.sh"), "--diagnose"]), 1)


class GeoIPCommandLineTests(unittest.TestCase):
    def test_explicit_geoip_flags_use_saved_config_without_menu_or_credentials(self):
        for flag, update in (("--setup-geoip", False), ("--update-geoip", True)):
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                cfg = root / "vpn.cfg"
                config.save_config(cfg, config_fixture())
                with mock.patch.object(cli, "read_resources", return_value={}), \
                     mock.patch.object(cli, "manage_geoip", return_value={"enabled": True}) as manage, \
                     mock.patch.object(cli, "diagnose_traffic", side_effect=AssertionError("No diagnostics")), \
                     mock.patch.object(cli, "install_all", side_effect=AssertionError("No VPN install")), \
                     mock.patch.object(cli, "create_user", side_effect=AssertionError("No add-user")), \
                     mock.patch.object(cli, "prompt_config", side_effect=AssertionError("No credentials")), \
                     mock.patch.object(cli.UI, "menu", side_effect=AssertionError("No menu")), \
                     contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.main(["--launcher", str(root / "vpn.sh"), flag]), 0)
                manage.assert_called_once()
                self.assertEqual(manage.call_args.kwargs, {"update": update})
                self.assertEqual(manage.call_args.args[1].resolve(), cfg.resolve())

    def test_geoip_flags_are_mutually_exclusive_with_diagnosis(self):
        for flags in (("--diagnose", "--setup-geoip"), ("--setup-geoip", "--update-geoip"),
                      ("--diagnose", "--update-geoip")):
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()), \
                 self.assertRaises(SystemExit) as raised:
                cli.main(["--launcher", "/tmp/vpn.sh", *flags])
            self.assertEqual(raised.exception.code, 2)

    def test_geoip_setup_download_warning_returns_zero_but_update_failure_nonzero(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config.save_config(root / "vpn.cfg", config_fixture())
            with mock.patch.object(cli, "read_resources", return_value={}), \
                 mock.patch.object(cli, "manage_geoip", return_value={"enabled": True,
                                                                         "initial_update_status": "warn"}), \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.run(["--launcher", str(root / "vpn.sh"), "--setup-geoip"]), 0)
            with mock.patch.object(cli, "read_resources", return_value={}), \
                 mock.patch.object(cli, "manage_geoip", side_effect=SetupError("GeoIP update failed")), \
                 contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.run(["--launcher", str(root / "vpn.sh"), "--update-geoip"]), 1)

    def test_geoip_menu_entry_reuses_config_without_user_name_prompt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config.save_config(root / "vpn.cfg", config_fixture())
            with mock.patch.object(cli, "read_resources", return_value={}), \
                 mock.patch.object(cli, "manage_geoip", return_value={"enabled": True}) as manage, \
                 mock.patch.object(cli.UI, "menu", side_effect=["4", "0"]), \
                 mock.patch.object(cli.UI, "prompt", side_effect=AssertionError("No user prompts")), \
                 mock.patch.object(cli, "prompt_config", side_effect=AssertionError("No credentials")), \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["--launcher", str(root / "vpn.sh")]), 0)
            manage.assert_called_once()

    def test_geoip_without_saved_config_fails_without_prompt(self):
        with tempfile.TemporaryDirectory() as temp:
            with mock.patch.object(cli, "read_resources", return_value={}), \
                 mock.patch.object(cli, "manage_geoip", side_effect=AssertionError("No remote action")), \
                 mock.patch.object(cli, "prompt_config", side_effect=AssertionError("No credentials")), \
                 contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.run(["--launcher", str(Path(temp) / "vpn.sh"), "--setup-geoip"]), 1)


if __name__ == "__main__":
    unittest.main()
