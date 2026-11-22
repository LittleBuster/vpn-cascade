"""Orchestration tests exercise the real upload/archive and request/result boundary."""
import base64
import contextlib
import io
import json
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

from vpn_cascade import config, ssh, transport, workflows
from vpn_cascade.errors import SetupError
from vpn_cascade.resources import read_resources


ARM_LINK = "vless://test-arm-credential@1.1.1.1:443?security=reality#ru-uplink"
USER_LINK = "vless://test-user-credential@8.8.8.8:443?security=reality#user1"


def resources():
    return read_resources()


class FakeSession:
    instances = []
    fail_arm = False
    fail_geoip = False
    warn_geoip = False

    def __init__(self, config, config_path, workdir):
        self.requests = []
        self.uploads = []
        self.commands = []
        self.instances.append(self)

    def run(self, role, command, payload=b"", stream=False, timeout=1800):
        self.commands.append((role, command))
        if "tar -xzf" in command:
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
                content = {name: archive.extractfile(name).read() for name in archive.getnames()}
                self.uploads.append((role, content))
            return ""
        if command == "bash -s":
            return "VPN_SUPER_PREFLIGHT_OK\n"
        if "remote_worker.py" not in command:
            return ""
        request = json.loads(payload)
        self.requests.append((role, request))
        if request["action"] == "probe":
            result = {"exit_ip": "8.8.4.4"}
        elif request["action"] in ("setup-geoip", "update-geoip"):
            if self.fail_geoip:
                raise SetupError("simulated GeoIP failure")
            if request["action"] == "setup-geoip":
                result = {"ok": True, "enabled": True, "schedule": "03:30–04:00 UTC daily",
                          "initial_update_status": "warn" if self.warn_geoip else "ok",
                          "initial_update_detail": "previous base retained" if self.warn_geoip else "base checked"}
            else:
                result = {"ok": True, "status": "ok", "detail": "base checked"}
        elif role == "arm":
            if self.fail_arm:
                raise SetupError("simulated ARM failure")
            result = {"link": ARM_LINK, "exit_ip": "1.0.0.1"}
        else:
            result = {"endpoint": {"host": "8.8.8.8", "port": 443},
                      "profiles": [{"name": request.get("user_name", "user1"),
                                    "link": USER_LINK, "config": {"outbounds": [{"protocol": "vless"}]}}]}
        return ssh.RESULT_MARKER + base64.b64encode(json.dumps(result).encode()).decode() + "\n"


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "vpn.cfg"
        self.cfg = {"version": 1, "servers": {
            "ru": {"host": "8.8.8.8", "password": "local only secret RU"},
            "arm": {"host": "1.1.1.1", "password": "local only secret ARM"}}}
        FakeSession.instances = []
        FakeSession.fail_arm = False
        FakeSession.fail_geoip = False
        FakeSession.warn_geoip = False

    def test_full_install_passes_observed_egress_and_link_without_passwords(self):
        with mock.patch.object(workflows, "SSHSession", FakeSession), \
             mock.patch.object(workflows.socket, "create_connection", side_effect=OSError("firewall")), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            workflows.install_all(self.cfg, self.path, resources())
        session = FakeSession.instances[0]
        self.assertEqual([(r, q["action"]) for r, q in session.requests],
                         [("ru", "probe"), ("arm", "install"), ("ru", "install"), ("ru", "setup-geoip")])
        self.assertEqual(session.requests[1][1]["ru_egress_ip"], "8.8.4.4")
        self.assertEqual(session.requests[2][1]["armenia_link"], ARM_LINK)
        self.assertEqual(session.requests[2][1]["expected_exit_ip"], "1.0.0.1")
        self.assertEqual(session.requests[2][1]["user_name"], "user1")
        for _, content in session.uploads:
            self.assertIn("bootstrap.sh", content)
            self.assertNotIn(b"input(", content["bootstrap.sh"])
        serialized = json.dumps(session.requests)
        for s in self.cfg["servers"].values():
            self.assertNotIn(s["password"], serialized)
        profile = self.path.parent / "vpn-clients" / "user1.txt"
        self.assertEqual(profile.read_text().strip(), USER_LINK)
        self.assertEqual(stat.S_IMODE(profile.stat().st_mode), 0o600)
        self.assertIn("security group", output.getvalue())
        self.assertEqual(sum("rm -rf" in c for _, c in session.commands), 2)

    def test_arm_failure_stops_before_ru_configuration_and_cleans_uploads(self):
        FakeSession.fail_arm = True
        with mock.patch.object(workflows, "SSHSession", FakeSession), \
             contextlib.redirect_stdout(io.StringIO()), \
             self.assertRaises(SetupError):
            workflows.install_all(self.cfg, self.path, resources())
        session = FakeSession.instances[0]
        self.assertEqual([(r, q["action"]) for r, q in session.requests],
                         [("ru", "probe"), ("arm", "install")])
        self.assertEqual(sum("rm -rf" in c for _, c in session.commands), 2)
        self.assertFalse((self.path.parent / "vpn-clients").exists())

    def test_user_creation_only_contacts_ru_and_keeps_saved_config_untouched(self):
        config.save_config(self.path, self.cfg)
        before = self.path.read_bytes()
        with mock.patch.object(workflows, "SSHSession", FakeSession), \
             contextlib.redirect_stdout(io.StringIO()):
            workflows.create_user(self.cfg, self.path, resources(), "user.new")
        session = FakeSession.instances[0]
        self.assertTrue(all(role == "ru" for role, _ in session.commands))
        self.assertEqual(session.requests[0][1]["user_name"], "user.new")
        self.assertEqual(self.path.read_bytes(), before)

    def test_geoip_management_contacts_only_ru_without_bootstrap_or_local_changes(self):
        config.save_config(self.path, self.cfg)
        previous = self.path.read_bytes()
        profiles = self.path.parent / "vpn-clients"
        profiles.mkdir()
        saved = profiles / "user1.txt"
        saved.write_text(USER_LINK)
        for update, action in ((False, "setup-geoip"), (True, "update-geoip")):
            with self.subTest(action=action), \
                 mock.patch.object(workflows, "SSHSession", FakeSession), \
                 contextlib.redirect_stdout(io.StringIO()):
                workflows.manage_geoip(self.cfg, self.path, resources(), update=update)
            session = FakeSession.instances[-1]
            self.assertEqual([(role, request["action"]) for role, request in session.requests], [("ru", action)])
            self.assertTrue(all(role == "ru" for role, _ in session.commands))
            self.assertFalse(any("/bootstrap.sh" in command or "apt-get" in command
                                 for _, command in session.commands))
            self.assertEqual(sum("rm -rf" in command for _, command in session.commands), 1)
            self.assertEqual(self.path.read_bytes(), previous)
            self.assertEqual(saved.read_text(), USER_LINK)

    def test_initial_geoip_download_warning_keeps_schedule_success_distinct(self):
        FakeSession.warn_geoip = True
        with mock.patch.object(workflows, "SSHSession", FakeSession), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            result = workflows.manage_geoip(self.cfg, self.path, resources())
        self.assertTrue(result["enabled"])
        self.assertIn("Автообновление GeoIP включено", output.getvalue())
        self.assertIn("сохранена прежняя база", output.getvalue())
        self.assertNotIn("Первая проверка обновления GeoIP завершена", output.getvalue())

    def test_geoip_failure_is_propagated_and_uploaded_files_are_cleaned(self):
        FakeSession.fail_geoip = True
        with mock.patch.object(workflows, "SSHSession", FakeSession), \
             contextlib.redirect_stdout(io.StringIO()), \
             self.assertRaisesRegex(SetupError, "GeoIP failure"):
            workflows.manage_geoip(self.cfg, self.path, resources(), update=True)
        self.assertEqual(sum("rm -rf" in command for _, command in FakeSession.instances[-1].commands), 1)

    def test_install_scheduler_failure_retains_profiles_and_explains_partial_result(self):
        FakeSession.fail_geoip = True
        with mock.patch.object(workflows, "SSHSession", FakeSession), \
             contextlib.redirect_stdout(io.StringIO()) as output, \
             self.assertRaisesRegex(SetupError, "GeoIP failure"):
            workflows.install_all(self.cfg, self.path, resources())
        self.assertEqual((self.path.parent / "vpn-clients/user1.txt").read_text().strip(), USER_LINK)
        self.assertIn("VPN уже настроен", output.getvalue())
        self.assertIn("расписание автообновления GeoIP не удалось", output.getvalue())
        self.assertEqual(sum("rm -rf" in command for _, command in FakeSession.instances[-1].commands), 2)

    def test_geoip_missing_timer_confirmation_or_update_failure_is_not_success(self):
        for result, update in (({"enabled": False}, False), ({"status": "failed"}, True)):
            with self.subTest(result=result), \
                 mock.patch.object(workflows, "SSHSession", FakeSession), \
                 mock.patch.object(workflows, "invoke_worker", return_value=result), \
                 contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SetupError):
                workflows.manage_geoip(self.cfg, self.path, resources(), update=update)

    def test_bootstrap_enables_docker_and_excludes_original_interactive_runtime(self):
        prefix = transport.bootstrap_prefix(resources()["install_ru.sh"])
        self.assertIn(b"systemctl enable --now docker", prefix)
        self.assertNotIn(b"def install(", prefix)
        with self.assertRaises(SetupError):
            transport.bootstrap_prefix(b"wrong format")


class ModularEntrypointTests(unittest.TestCase):
    PROJECT = Path(__file__).resolve().parents[1]

    def copy_project(self, root):
        destination = Path(root) / "project with spaces"
        shutil.copytree(self.PROJECT, destination,
                        ignore=shutil.ignore_patterns(".git", "dist", "__pycache__", "*.pyc",
                                                     "vpn.cfg", "vpn.known_hosts", "vpn-clients",
                                                     "vpn-diagnostics", ".vpn-super.lock"))
        return destination

    def test_bash_syntax_and_help(self):
        script = self.PROJECT / "vpn.sh"
        subprocess.run(["bash", "-n", str(script)], check=True, capture_output=True)
        result = subprocess.run(["bash", str(script), "--help"], check=True,
                                capture_output=True, text=True)
        self.assertIn("vpn.cfg", result.stdout)
        self.assertIn("Создать пользователя", result.stdout)

    def test_modular_menu_starts_from_another_cwd_and_space_path(self):
        with tempfile.TemporaryDirectory(prefix="vpn modular ") as root:
            project = self.copy_project(root)
            result = subprocess.run(["bash", str(project / "vpn.sh")], input="0\n",
                                    capture_output=True, text=True, timeout=15,
                                    check=True, cwd=root)
            self.assertIn("Установить / настроить", result.stdout)
            self.assertFalse((project / "vpn.cfg").exists())
            self.assertNotIn("\x1b", result.stdout)

    def test_launcher_assembles_modules_without_embedded_archive(self):
        text = (self.PROJECT / "vpn.sh").read_text()
        self.assertLess(len(text.splitlines()), 65)
        self.assertNotIn("__VPN_SUPER_ARCHIVE_BELOW__", text)
        self.assertNotIn("base64", text)
        self.assertTrue((self.PROJECT / "src/vpn_cascade/cli.py").is_file())
        self.assertTrue((self.PROJECT / "scripts/lib/runtime.sh").is_file())

    def test_arrow_menu_exits_from_isolated_project(self):
        from test_terminal_ui import run_terminal
        with tempfile.TemporaryDirectory(prefix="vpn terminal ") as root:
            project = self.copy_project(root)
            script = project / "vpn.sh"
            program = ("import os; os.chdir(" + repr(root) + "); "
                       "os.execvp('bash', ['bash', " + repr(str(script)) + "])")
            code, output, _, _ = run_terminal(b"\x1b[A\r", program=program)
            self.assertEqual(code, 0, output)
            self.assertIn("До встречи", output)
            self.assertIn("\x1b[?25h", output)
            self.assertFalse((project / "vpn.cfg").exists())

    def test_diagnose_without_config_exits_without_installation_or_prompts(self):
        with tempfile.TemporaryDirectory(prefix="vpn no config ") as root:
            project = self.copy_project(root)
            result = subprocess.run(["bash", str(project / "vpn.sh"), "--diagnose"],
                                    capture_output=True, text=True, timeout=15, cwd=root)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Не найден vpn.cfg", result.stderr)
            self.assertNotIn("Выберите действие", result.stdout)
            self.assertFalse((project / "vpn.cfg").exists())


if __name__ == "__main__":
    unittest.main()
