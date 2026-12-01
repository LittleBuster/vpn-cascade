"""Server selection must route only the chosen scope and allow safe return."""
import contextlib
import io
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from unittest import mock

from vpn_cascade import cli, targets
from vpn_cascade.errors import SetupError
from test_terminal_ui import environment, run_terminal, terminal_mode


SUBMENU_PROGRAM = """from vpn_cascade.ui import Console
console = Console()
result = console.select_servers('install')
print('\\nSELECTION=' + repr(result), flush=True)
"""


class TargetNormalizationTests(unittest.TestCase):
    def test_selected_roles_are_explicit_and_keep_existing_all_order(self):
        self.assertEqual(targets.selected_roles(), ("ru", "arm"))
        self.assertEqual(targets.selected_roles("all"), ("ru", "arm"))
        self.assertEqual(targets.selected_roles("arm"), ("arm",))
        self.assertEqual(targets.selected_roles("ru"), ("ru",))

    def test_invalid_scope_cannot_silently_expand_to_all(self):
        for value in (None, "", "ARM", "both", "ru,arm", ["ru"], {"arm": True}):
            with self.subTest(value=value), self.assertRaises(SetupError):
                targets.selected_roles(value)


class TargetSubmenuTests(unittest.TestCase):
    def test_arrows_select_each_scope_and_restore_terminal(self):
        for keys, expected in ((b"\x1b[H\r", "arm"), (b"\x1b[A\r", "ru"), (b"\r", "all")):
            with self.subTest(expected=expected):
                code, output, before, after = run_terminal(keys, program=SUBMENU_PROGRAM)
                self.assertEqual(code, 0, output)
                self.assertIn("SELECTION=" + repr(expected), output)
                for label in ("Зарубежный сервер", "Российский сервер", "Все серверы", "Назад"):
                    self.assertIn(label, output)
                self.assertRegex(output, r"\x1b\[[0-9;]*(?:4[0-7]|48;[0-9;]+)[0-9;]*m")
                self.assertIn("\x1b[?25h", output)
                self.assertEqual(terminal_mode(after), terminal_mode(before))

    def test_escape_q_and_back_return_without_selecting_any_server(self):
        for keys in (b"\x1b", b"q", b"\x1b[F\r"):
            with self.subTest(keys=keys):
                code, output, before, after = run_terminal(keys, program=SUBMENU_PROGRAM)
                self.assertEqual(code, 0, output)
                self.assertIn("SELECTION=None", output)
                self.assertEqual(terminal_mode(after), terminal_mode(before))

    def test_plain_submenu_selects_roles_and_back_without_escape_sequences(self):
        root = Path(__file__).resolve().parent
        for answer, expected in (("1", "arm"), ("2", "ru"), ("3", "all"), ("0", None), ("q", None)):
            with self.subTest(answer=answer):
                result = subprocess.run([sys.executable, "-u", "-c", SUBMENU_PROGRAM],
                                        input=answer + "\n", text=True, capture_output=True,
                                        cwd=root, env=environment(VPN_PLAIN="1"), timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("SELECTION=" + repr(expected), result.stdout)
                self.assertNotIn("\x1b", result.stdout + result.stderr)


class TargetCliTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="vpn-target-cli-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / "vpn.cfg"
        self.cfg = {"version": 1, "servers": {
            "arm": {"host": "1.1.1.1", "password": "fake ARM password", "sni": "www.microsoft.com"},
            "ru": {"host": "8.8.8.8", "password": "fake RU password", "sni": "ya.ru"}}}
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.resources = self.stack.enter_context(mock.patch.object(cli, "read_resources", return_value={}))
        self.load = self.stack.enter_context(mock.patch.object(cli, "load_config", return_value=self.cfg))
        self.prompt = self.stack.enter_context(mock.patch.object(cli, "prompt_config", return_value=self.cfg))
        self.install = self.stack.enter_context(mock.patch.object(cli, "install_all", return_value={"ok": True}))
        self.remove = self.stack.enter_context(mock.patch.object(cli, "uninstall_all", return_value={"ok": True}))
        self.menu = self.stack.enter_context(mock.patch.object(cli.UI, "menu", side_effect=["0"]))
        self.selection = self.stack.enter_context(mock.patch.object(cli.UI, "select_servers", return_value="all"))
        self.stack.enter_context(mock.patch.object(cli.shutil, "which", return_value="/usr/bin/ssh"))
        self.lock = self.stack.enter_context(mock.patch.object(cli, "controller_lock", side_effect=lambda *args: contextlib.nullcontext()))

    def args(self, *options):
        return ["--launcher", str(self.root / "vpn.sh"), "--config", str(self.path), *options]

    def test_direct_install_defaults_to_all_and_forwards_explicit_targets(self):
        for options, target in (((), "all"), (("--server", "arm"), "arm"), (("--server", "ru"), "ru")):
            with self.subTest(target=target):
                self.prompt.reset_mock()
                self.install.reset_mock()
                result = cli.main(self.args("--install", *options))
                self.assertEqual(result, 0)
                self.assertEqual(self.prompt.call_args.kwargs.get("target"), target)
                self.assertEqual(self.install.call_args.kwargs.get("target"), target)
                self.assertEqual(self.install.call_args.args[0], self.cfg)
        self.selection.assert_not_called()
        self.menu.assert_not_called()
        self.remove.assert_not_called()

    def test_direct_uninstall_defaults_to_all_and_forwards_explicit_targets(self):
        for options, target in (((), "all"), (("--server", "arm"), "arm"), (("--server", "ru"), "ru")):
            with self.subTest(target=target):
                self.remove.reset_mock()
                result = cli.main(self.args("--uninstall", "--yes", *options))
                self.assertEqual(result, 0)
                self.assertEqual(self.remove.call_args.kwargs.get("target"), target)
                self.assertIs(self.remove.call_args.kwargs.get("assume_yes"), True)
                self.assertEqual(self.remove.call_args.args[0], self.cfg)
        self.selection.assert_not_called()
        self.menu.assert_not_called()
        self.prompt.assert_not_called()
        self.install.assert_not_called()

    def test_scope_flag_requires_install_or_uninstall_before_reading_resources(self):
        for options in (("--server", "arm"), ("--diagnose", "--server", "ru"),
                        ("--setup-geoip", "--server", "all"), ("--update-geoip", "--server", "ru"),
                        ("--install", "--server", "other"), ("--install", "--yes"),
                        ("--install", "--uninstall")):
            with self.subTest(options=options), self.assertRaises(SystemExit) as error:
                cli.main(self.args(*options))
            self.assertEqual(error.exception.code, 2)
        self.resources.assert_not_called()
        self.prompt.assert_not_called()
        self.load.assert_not_called()
        self.install.assert_not_called()
        self.remove.assert_not_called()

    def test_menu_selects_install_scope_before_prompting_for_config(self):
        self.menu.side_effect = ["1", "0"]
        events = []

        def select(action):
            events.append("select:" + action)
            return "arm"

        def prompt(*args, **kwargs):
            events.append("config")
            return self.cfg

        self.selection.side_effect = select
        self.prompt.side_effect = prompt
        self.assertEqual(cli.main(self.args()), 0)
        self.assertEqual(events, ["select:install", "config"])
        self.assertEqual(self.prompt.call_args.kwargs.get("target"), "arm")
        self.assertEqual(self.install.call_args.kwargs.get("target"), "arm")
        self.remove.assert_not_called()

    def test_menu_selects_removal_scope_before_confirmation_workflow(self):
        self.menu.side_effect = ["5", "0"]
        self.selection.return_value = "ru"
        self.assertEqual(cli.main(self.args()), 0)
        self.selection.assert_called_once_with("uninstall")
        self.assertEqual(self.remove.call_args.kwargs.get("target"), "ru")
        self.assertFalse(self.remove.call_args.kwargs.get("assume_yes", False))
        self.prompt.assert_not_called()
        self.install.assert_not_called()

    def test_back_from_both_submenus_does_not_read_config_or_start_work(self):
        self.menu.side_effect = ["1", "5", "0"]
        self.selection.return_value = None
        self.assertEqual(cli.main(self.args()), 0)
        self.assertEqual([call.args[0] for call in self.selection.call_args_list], ["install", "uninstall"])
        self.load.assert_not_called()
        self.prompt.assert_not_called()
        self.install.assert_not_called()
        self.remove.assert_not_called()


if __name__ == "__main__":
    unittest.main()
