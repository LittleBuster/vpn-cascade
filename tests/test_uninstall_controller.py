"""Uninstall must be explicit, independent per VPS, and preserve local secrets."""
import contextlib
import copy
import io
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from vpn_cascade import cli, config, uninstall
from vpn_cascade.errors import SetupError
from test_terminal_ui import run_terminal, terminal_mode


class FakeSession:
    instances = []

    def __init__(self, value, config_path, workdir):
        self.config = value
        self.commands = []
        self.instances.append(self)

    def run(self, role, command, payload=b"", stream=False, timeout=1800):
        self.commands.append((role, command))
        if not command.startswith("rm -rf -- /root/.vpn-super/runs/"):
            raise AssertionError("Uninstall executed an unexpected setup command: " + command)
        return ""

    def redact(self, value):
        for node in self.config["servers"].values():
            value = value.replace(node["password"], "<пароль скрыт>")
        return value


def successful_result(role, **changes):
    result = {"ok": True, "role": role, "removed": ["/opt/vless-" + role],
              "protected": [], "warnings": []}
    result.update(changes)
    return result


class UninstallFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "vpn.cfg"
        # A legacy config can be removed without asking for or migrating SNI.
        self.cfg = {"version": 1, "servers": {
            "ru": {"host": "vpn.example.com", "password": "fake local RU password"},
            "arm": {"host": "1.1.1.1", "password": "fake local ARM password"}}}
        config.save_config(self.path, self.cfg)
        profiles = self.root / "vpn-clients"
        profiles.mkdir()
        (profiles / "user1.txt").write_bytes(b"vless://private-client-token@vpn.example.com:443\n")
        (profiles / "user1.json").write_bytes(b'{"private-client-profile":true}\n')
        self.local_before = {path.relative_to(self.root): path.read_bytes()
                             for path in self.root.rglob("*") if path.is_file()}
        FakeSession.instances = []
        self.uploads = []
        self.requests = []
        self.events = []

    def assert_local_unchanged(self):
        current = {path.relative_to(self.root): path.read_bytes()
                   for path in self.root.rglob("*") if path.is_file()
                   and path.name != ".vpn-super.lock"}
        self.assertEqual(current, self.local_before)
        self.assertNotIn("sni", config.load_config(self.path)["servers"]["ru"])

    def upload(self, session, role, resources):
        self.events.append("upload:" + role)
        self.uploads.append(role)
        return "/root/.vpn-super/runs/" + ("1" if role == "ru" else "2") * 24

    def invoke(self, session, directory, role, action, **parameters):
        self.events.append("invoke:" + role)
        self.requests.append((role, action, parameters))
        return successful_result(role)

    @contextlib.contextmanager
    def remote(self, *, invoke=None, upload=None):
        with mock.patch.object(uninstall, "SSHSession", FakeSession), \
             mock.patch.object(uninstall, "upload_payload", side_effect=upload or self.upload), \
             mock.patch.object(uninstall, "invoke_worker", side_effect=invoke or self.invoke), \
             mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("Unexpected DNS lookup")), \
             mock.patch.object(socket, "create_connection", side_effect=AssertionError("Unexpected target probe")), \
             contextlib.redirect_stdout(io.StringIO()) as output, \
             contextlib.redirect_stderr(io.StringIO()) as errors:
            yield output, errors

    def assert_cleaned(self, roles):
        commands = FakeSession.instances[-1].commands
        self.assertEqual([role for role, _ in commands], roles)
        self.assertTrue(all(command.startswith("rm -rf -- /root/.vpn-super/runs/")
                            for _, command in commands))


class UninstallWorkflowTests(UninstallFixture):
    def test_cancel_requires_exact_delete_and_does_not_create_ssh_session(self):
        for answer in ("", "delete", "yes", "cancel", " DELETE "):
            with self.subTest(answer=answer), \
                 mock.patch.object(uninstall.UI, "prompt", return_value=answer) as prompt, \
                 mock.patch.object(uninstall, "SSHSession") as session, \
                 mock.patch.object(uninstall, "upload_payload") as upload, \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                result = uninstall.uninstall_all(self.cfg, self.path, {})
            self.assertEqual(result.get("cancelled"), True)
            self.assertIs(result.get("ok"), False)
            session.assert_not_called()
            upload.assert_not_called()
            self.assertIn("DELETE", str(prompt.call_args))
            self.assertIn("vpn.example.com", output.getvalue())
            self.assertIn("1.1.1.1", output.getvalue())
            self.assert_local_unchanged()

    def test_confirmation_eof_cancels_without_ssh(self):
        with mock.patch.object(uninstall.UI, "prompt", side_effect=EOFError), \
             mock.patch.object(uninstall, "SSHSession") as session, \
             contextlib.redirect_stdout(io.StringIO()):
            result = uninstall.uninstall_all(self.cfg, self.path, {})
        self.assertTrue(result["cancelled"])
        self.assertIs(result["ok"], False)
        session.assert_not_called()
        self.assert_local_unchanged()

    def test_explicit_delete_precedes_ssh_and_both_nodes_are_removed_without_installation(self):
        def confirm(*args, **kwargs):
            self.events.append("confirm")
            self.assertFalse(FakeSession.instances)
            return "DELETE"

        previous = copy.deepcopy(self.cfg)
        with self.remote(), mock.patch.object(uninstall.UI, "prompt", side_effect=confirm):
            result = uninstall.uninstall_all(self.cfg, self.path, {})
        self.assertIs(result.get("ok"), True)
        self.assertEqual(self.events[0], "confirm")
        self.assertEqual(self.uploads, ["ru", "arm"])
        self.assertEqual([(role, action) for role, action, _ in self.requests],
                         [("ru", "uninstall"), ("arm", "uninstall")])
        self.assertEqual(FakeSession.instances[0].config["servers"]["ru"]["host"], "vpn.example.com")
        self.assertEqual(self.cfg, previous)
        self.assert_cleaned(["ru", "arm"])
        self.assert_local_unchanged()

    def test_assume_yes_bypasses_confirmation_but_keeps_local_files(self):
        with self.remote(), mock.patch.object(uninstall.UI, "prompt") as prompt:
            result = uninstall.uninstall_all(self.cfg, self.path, {}, assume_yes=True)
        self.assertIs(result.get("ok"), True)
        prompt.assert_not_called()
        self.assertEqual([role for role, _, _ in self.requests], ["ru", "arm"])
        self.assert_cleaned(["ru", "arm"])
        self.assert_local_unchanged()

    def test_ru_failure_still_attempts_arm_cleans_both_and_redacts_errors(self):
        def invoke(session, directory, role, action, **parameters):
            self.requests.append((role, action, parameters))
            if role == "ru":
                raise SetupError("failed with " + self.cfg["servers"]["ru"]["password"])
            return successful_result(role)

        with self.remote(invoke=invoke) as (output, errors), self.assertRaises(SetupError) as raised:
            uninstall.uninstall_all(self.cfg, self.path, {}, assume_yes=True)
        self.assertEqual([role for role, _, _ in self.requests], ["ru", "arm"])
        self.assert_cleaned(["ru", "arm"])
        message = str(raised.exception) + output.getvalue() + errors.getvalue()
        for node in self.cfg["servers"].values():
            self.assertNotIn(node["password"], message)
        self.assert_local_unchanged()

    def test_ru_upload_failure_still_attempts_arm_and_cleans_its_payload(self):
        def upload(session, role, resources):
            self.uploads.append(role)
            if role == "ru":
                raise SetupError("upload " + self.cfg["servers"]["ru"]["password"])
            return "/root/.vpn-super/runs/" + "2" * 24

        with self.remote(upload=upload) as (output, errors), self.assertRaises(SetupError) as raised:
            uninstall.uninstall_all(self.cfg, self.path, {}, assume_yes=True)
        self.assertEqual(self.uploads, ["ru", "arm"])
        self.assertEqual([role for role, _, _ in self.requests], ["arm"])
        self.assert_cleaned(["arm"])
        self.assertNotIn(self.cfg["servers"]["ru"]["password"],
                         str(raised.exception) + output.getvalue() + errors.getvalue())
        self.assert_local_unchanged()

    def test_both_failures_are_reported_after_both_nodes_are_attempted(self):
        def invoke(session, directory, role, action, **parameters):
            self.requests.append((role, action, parameters))
            raise SetupError("failure-from-" + role)

        with self.remote(invoke=invoke) as (output, errors), self.assertRaises(SetupError) as raised:
            uninstall.uninstall_all(self.cfg, self.path, {}, assume_yes=True)
        self.assertEqual([role for role, _, _ in self.requests], ["ru", "arm"])
        all_errors = str(raised.exception) + output.getvalue() + errors.getvalue()
        self.assertIn("failure-from-ru", all_errors)
        self.assertIn("failure-from-arm", all_errors)
        self.assert_cleaned(["ru", "arm"])
        self.assert_local_unchanged()

    def test_partial_or_malformed_result_cannot_claim_success(self):
        bad_results = ({}, None, [], successful_result("ru", ok=False),
                       successful_result("ru", ok=1),
                       {"ok": True, "removed": [], "protected": [], "warnings": []},
                       {"ok": True, "role": "ru", "removed": [], "warnings": []},
                       successful_result("arm"),
                       successful_result("ru", removed="not a list"),
                       successful_result("ru", warnings=[{"not": "text"}]))
        for bad in bad_results:
            self.requests = []

            def invoke(session, directory, role, action, **parameters):
                self.requests.append((role, action, parameters))
                return bad if role == "ru" else successful_result(role)

            with self.subTest(result=bad), self.remote(invoke=invoke), self.assertRaises(SetupError):
                uninstall.uninstall_all(self.cfg, self.path, {}, assume_yes=True)
            self.assertEqual([role for role, _, _ in self.requests], ["ru", "arm"])
            self.assert_cleaned(["ru", "arm"])
            self.assert_local_unchanged()

    def test_idempotent_no_state_result_reports_protected_resources_and_warnings(self):
        def invoke(session, directory, role, action, **parameters):
            self.requests.append((role, action, parameters))
            return successful_result(role, removed=[], protected=["shared Docker image"],
                                     warnings=["UFW rule retained"])

        with self.remote(invoke=invoke) as (output, errors):
            result = uninstall.uninstall_all(self.cfg, self.path, {}, assume_yes=True)
        self.assertIs(result.get("ok"), True)
        report = output.getvalue() + errors.getvalue()
        self.assertIn("shared Docker image", report)
        self.assertIn("UFW rule retained", report)
        self.assert_cleaned(["ru", "arm"])
        self.assert_local_unchanged()

    def test_passwords_in_a_valid_remote_report_are_redacted(self):
        def invoke(session, directory, role, action, **parameters):
            secret = self.cfg["servers"][role]["password"]
            return successful_result(role, removed=["removed " + secret],
                                     protected=["protected " + secret], warnings=["warning " + secret])

        with self.remote(invoke=invoke) as (output, errors):
            result = uninstall.uninstall_all(self.cfg, self.path, {}, assume_yes=True)
        self.assertIs(result.get("ok"), True)
        report = output.getvalue() + errors.getvalue()
        for node in self.cfg["servers"].values():
            self.assertNotIn(node["password"], report)
        self.assertIn("<пароль скрыт>", report)
        self.assert_local_unchanged()


class UninstallCliTests(UninstallFixture):
    def args(self, *options):
        return ["--launcher", str(self.root / "vpn.sh"), "--config", str(self.path)] + list(options)

    def test_yes_is_only_accepted_with_uninstall_before_reading_any_resources(self):
        for options in (("--yes",), ("--diagnose", "--yes"),
                        ("--setup-geoip", "--yes"), ("--update-geoip", "--yes"),
                        ("--uninstall", "--diagnose")):
            with self.subTest(options=options), \
                 mock.patch.object(cli, "read_resources") as resources, \
                 mock.patch.object(cli, "load_config") as load, \
                 mock.patch.object(cli, "prompt_config") as prompt, \
                 contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                cli.main(self.args(*options))
            self.assertEqual(raised.exception.code, 2)
            resources.assert_not_called()
            load.assert_not_called()
            prompt.assert_not_called()

    def test_uninstall_yes_uses_saved_legacy_config_and_forwards_opt_in(self):
        with mock.patch.object(cli, "read_resources", return_value={}) as resources, \
             mock.patch.object(cli, "uninstall_all", return_value={"ok": True}) as remove, \
             mock.patch.object(cli, "prompt_config") as credentials, \
             mock.patch.object(cli.UI, "menu") as menu, \
             contextlib.redirect_stdout(io.StringIO()):
            result = cli.main(self.args("--uninstall", "--yes"))
        self.assertEqual(result, 0)
        credentials.assert_not_called()
        menu.assert_not_called()
        resources.assert_called_once_with()
        remove.assert_called_once()
        call = remove.call_args
        self.assertEqual(call.args[0], self.cfg)
        self.assertEqual(Path(call.args[1]), self.path)
        self.assertIs(call.kwargs.get("assume_yes"), True)
        self.assert_local_unchanged()

    def test_plain_uninstall_cancels_before_network_and_does_not_prompt_for_credentials(self):
        with mock.patch.object(cli, "read_resources", return_value={}), \
             mock.patch.object(cli, "prompt_config") as credentials, \
             mock.patch.object(uninstall, "SSHSession") as session, \
             mock.patch("builtins.input", return_value="cancel") as confirmation, \
             contextlib.redirect_stdout(io.StringIO()):
            result = cli.main(self.args("--uninstall"))
        self.assertEqual(result, 0)
        confirmation.assert_called_once()
        self.assertIn("DELETE", str(confirmation.call_args))
        credentials.assert_not_called()
        session.assert_not_called()
        self.assert_local_unchanged()

    def test_real_launcher_cancel_never_executes_ssh(self):
        launcher = Path(__file__).resolve().parents[1] / "vpn.sh"
        with tempfile.TemporaryDirectory(prefix="vpn-test-no-ssh-") as temporary:
            fake_bin = Path(temporary)
            marker = fake_bin / "ssh-was-invoked"
            fake_ssh = fake_bin / "ssh"
            fake_ssh.write_text('#!/bin/sh\n: > "$VPN_TEST_SSH_MARKER"\nexit 99\n')
            fake_ssh.chmod(0o700)
            env = dict(os.environ, VPN_PYTHON=sys.executable,
                       VPN_TEST_SSH_MARKER=str(marker),
                       PATH=str(fake_bin) + os.pathsep + os.environ.get("PATH", ""))
            process = subprocess.run(
                ["bash", str(launcher), "--config", str(self.path), "--uninstall", "--plain"],
                input="cancel\n", text=True, capture_output=True, env=env,
                cwd=launcher.parent, timeout=20)
            report = process.stdout + process.stderr
            self.assertEqual(process.returncode, 0, report)
            self.assertIn("DELETE", report)
            self.assertIn("отмен", report.lower())
            self.assertFalse(marker.exists(), report)
        self.assert_local_unchanged()

    def test_missing_config_fails_without_credential_or_confirmation_prompts(self):
        self.path.unlink()
        with mock.patch.object(cli, "read_resources", return_value={}), \
             mock.patch.object(cli, "prompt_config") as credentials, \
             mock.patch.object(cli, "uninstall_all") as remove, \
             mock.patch.object(cli.UI, "prompt") as confirmation, \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            result = cli.run(self.args("--uninstall"))
        self.assertEqual(result, 1)
        credentials.assert_not_called()
        confirmation.assert_not_called()
        remove.assert_not_called()

    def test_uninstall_failure_returns_cli_failure_status(self):
        with mock.patch.object(cli, "read_resources", return_value={}), \
             mock.patch.object(cli, "uninstall_all", side_effect=SetupError("one VPS failed")), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as errors:
            result = cli.run(self.args("--uninstall", "--yes"))
        self.assertEqual(result, 1)
        self.assertIn("one VPS failed", errors.getvalue())
        self.assert_local_unchanged()

    def test_menu_fifth_item_uses_confirmation_by_default(self):
        with mock.patch.object(cli, "read_resources", return_value={}), \
             mock.patch.object(cli.UI, "menu", side_effect=["5", "0"]), \
             mock.patch.object(cli.UI, "select_servers", return_value="all"), \
             mock.patch.object(cli, "prompt_config") as credentials, \
             mock.patch.object(cli, "uninstall_all", return_value={"cancelled": True, "ok": False}) as remove, \
             contextlib.redirect_stdout(io.StringIO()):
            result = cli.main(self.args())
        self.assertEqual(result, 0)
        remove.assert_called_once()
        self.assertEqual(remove.call_args.args[0], self.cfg)
        self.assertIs(remove.call_args.kwargs.get("assume_yes", False), False)
        credentials.assert_not_called()
        self.assert_local_unchanged()

    def test_four_down_arrows_select_uninstall_and_restore_terminal(self):
        code, output, before, after = run_terminal(b"\x1b[B" * 4 + b"\r")
        self.assertEqual(code, 0, output)
        self.assertIn("SELECTION='5'", output)
        self.assertEqual(terminal_mode(after), terminal_mode(before))


if __name__ == "__main__":
    unittest.main()
