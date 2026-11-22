"""Exercise the console through a real terminal without contacting any VPS."""
import errno
import fcntl
import io
import os
from pathlib import Path
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time
import unittest

from vpn_cascade import ui as terminal_ui


ROOT = Path(__file__).resolve().parent
SGR = re.compile(r"\x1b\[[0-9;]*m")
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
MENU_PROGRAM = """from vpn_cascade.ui import Console
console = Console()
try:
    result = console.menu()
except KeyboardInterrupt:
    print('\\nINTERRUPTED', flush=True)
else:
    print('\\nSELECTION=' + repr(result), flush=True)
"""


def environment(**changes):
    env = os.environ.copy()
    for name in ("NO_COLOR", "VPN_PLAIN"):
        env.pop(name, None)
    env.update({"TERM": "xterm-256color", "PYTHONUTF8": "1"})
    env.update(changes)
    return env


def run_terminal(keys=None, *, columns=80, env=None, interrupt=False, program=MENU_PROGRAM):
    """Wait for the rendered menu, feed input and retain the slave for attrs."""
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, columns, 0, 0))
    before = termios.tcgetattr(slave)
    output = bytearray()
    proc = subprocess.Popen([sys.executable, "-u", "-c", program], cwd=ROOT,
                            stdin=slave, stdout=slave, stderr=slave,
                            env=environment() if env is None else env)
    deadline = time.monotonic() + 6
    sent = False
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                try:
                    data = os.read(master, 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    data = b""
                output.extend(data)
                if not sent and b"Enter" in output:
                    sent = True
                    if interrupt:
                        proc.send_signal(signal.SIGINT)
                    elif keys is not None:
                        os.write(master, keys)
            if proc.poll() is not None:
                # The child is gone; drain bytes that were written immediately before exit.
                while select.select([master], [], [], 0)[0]:
                    try:
                        data = os.read(master, 65536)
                    except OSError as error:
                        if error.errno != errno.EIO:
                            raise
                        break
                    if not data:
                        break
                    output.extend(data)
                break
        else:
            raise AssertionError("Terminal interaction did not finish: " + output.decode("utf-8", "replace"))
        after = termios.tcgetattr(slave)
        return proc.returncode, output.decode("utf-8", "replace"), before, after
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=3)
        os.close(master)
        os.close(slave)


def terminal_mode(attributes):
    # Darwin's kernel sets PENDIN while reprocessing queued terminal input.
    # It is transient state, not a requested input mode such as ECHO/ICANON.
    attributes = list(attributes)
    attributes[3] &= ~getattr(termios, "PENDIN", 0)
    return attributes


class TerminalMenuTests(unittest.TestCase):
    def test_down_arrow_enter_selects_user_and_restores_terminal(self):
        code, output, before, after = run_terminal(b"\x1b[B\r")
        self.assertEqual(code, 0, output)
        self.assertIn("SELECTION='2'", output)
        self.assertEqual(terminal_mode(after), terminal_mode(before))
        self.assertIn("\x1b[?25h", output)
        self.assertRegex(output, r"\x1b\[[0-9;]*(?:4[0-7]|48;[0-9;]+)[0-9;]*m")

    def test_two_arrows_select_traffic_tests(self):
        code, output, before, after = run_terminal(b"\x1b[B\x1b[B\r")
        self.assertEqual(code, 0, output)
        self.assertIn("SELECTION='3'", output)
        self.assertEqual(terminal_mode(after), terminal_mode(before))

    def test_three_arrows_select_geoip_and_up_from_first_still_exits(self):
        for keys, selection in ((b"\x1b[B\x1b[B\x1b[B\r", "4"), (b"\x1b[A\r", "0")):
            with self.subTest(selection=selection):
                code, output, before, after = run_terminal(keys)
                self.assertEqual(code, 0, output)
                self.assertIn("SELECTION=" + repr(selection), output)
                self.assertEqual(terminal_mode(after), terminal_mode(before))

    def test_ctrl_c_restores_echo_and_cursor(self):
        code, output, before, after = run_terminal(interrupt=True)
        self.assertEqual(code, 0, output)
        self.assertIn("INTERRUPTED", output)
        self.assertEqual(terminal_mode(after), terminal_mode(before))
        self.assertIn("\x1b[?25h", output)

    def test_read_errors_and_eof_restore_terminal_and_cursor(self):
        for error_type in ("EOFError", "RuntimeError"):
            with self.subTest(error_type=error_type):
                program = """from vpn_cascade.ui import Console
console = Console()
def broken_read(fd):
    raise ERROR_TYPE('simulated input failure')
console._read_key = broken_read
try:
    console.menu()
except ERROR_TYPE:
    print('\\nEXPECTED_FAILURE', flush=True)
""".replace("ERROR_TYPE", error_type)
                code, output, before, after = run_terminal(program=program)
                self.assertEqual(code, 0, output)
                self.assertIn("EXPECTED_FAILURE", output)
                self.assertEqual(terminal_mode(after), terminal_mode(before))
                self.assertIn("\x1b[?25h", output)

    def test_q_exits_without_numeric_selection(self):
        code, output, before, after = run_terminal(b"q")
        self.assertEqual(code, 0, output)
        self.assertIn("SELECTION='0'", output)
        self.assertEqual(terminal_mode(after), terminal_mode(before))

    def test_ctrl_d_is_eof_and_restores_terminal(self):
        program = MENU_PROGRAM.replace("except KeyboardInterrupt:", "except EOFError:")
        code, output, before, after = run_terminal(b"\x04", program=program)
        self.assertEqual(code, 0, output)
        self.assertIn("INTERRUPTED", output)
        self.assertEqual(terminal_mode(after), terminal_mode(before))
        self.assertIn("\x1b[?25h", output)

    def test_no_color_keeps_arrow_navigation_without_sgr(self):
        code, output, before, after = run_terminal(b"\x1b[B\r", env=environment(NO_COLOR="1"))
        self.assertEqual(code, 0, output)
        self.assertIn("SELECTION='2'", output)
        self.assertIsNone(SGR.search(output))
        self.assertEqual(terminal_mode(after), terminal_mode(before))

    def test_narrow_menu_does_not_wrap_past_terminal_columns(self):
        columns = 28
        code, output, before, after = run_terminal(b"q", columns=columns)
        self.assertEqual(code, 0, output)
        self.assertEqual(terminal_mode(after), terminal_mode(before))
        rendered = ANSI.sub("", output).replace("\r", "")
        for line in rendered.splitlines():
            self.assertLessEqual(terminal_ui.display_width(line), columns, repr(line))

    def test_live_failed_step_stops_indicator_without_false_success(self):
        program = """from vpn_cascade.ui import Console
console = Console()
try:
    with console.step('Test connection'):
        raise RuntimeError('connection failed')
except RuntimeError:
    assert console._activity is None
    assert console._transient is False
    print('EXPECTED_FAILURE', flush=True)
"""
        code, output, before, after = run_terminal(program=program)
        self.assertEqual(code, 0, output)
        self.assertIn("EXPECTED_FAILURE", output)
        self.assertIn("✕", output)
        self.assertNotIn("✓", output)
        self.assertEqual(terminal_mode(after), terminal_mode(before))

    def test_profile_link_is_a_bare_line_during_live_spinner(self):
        program = """from vpn_cascade.ui import Console
console = Console()
with console.step('Saving profile'):
    console.raw_line('vless://sample@1.1.1.1:443?security=reality#user1')
"""
        code, output, _, _ = run_terminal(program=program)
        self.assertEqual(code, 0, output)
        # A clear-to-EOL rewrites the spinner row; merely stripping ANSI would
        # incorrectly concatenate the erased spinner with the visible link.
        link = 'vless://sample@1.1.1.1:443?security=reality#user1'
        self.assertRegex(output, r'(?:^|\n|\r\x1b\[2K)' + re.escape(link) + r'\r?\n')


class PlainConsoleTests(unittest.TestCase):
    def run_plain(self, *, env=None, data="0\n", program=MENU_PROGRAM):
        return subprocess.run([sys.executable, "-u", "-c", program], input=data,
                              capture_output=True, text=True, cwd=ROOT,
                              env=environment() if env is None else env, timeout=5)

    def test_plain_menu_accepts_geoip_without_old_invalid_choice_warning(self):
        result = self.run_plain(data="4\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SELECTION='4'", result.stdout)
        self.assertIn("Автообновление GeoIP", result.stdout)

    def test_redirected_menu_uses_readable_plain_fallback(self):
        result = self.run_plain()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Установить", result.stdout)
        self.assertIn("SELECTION='0'", result.stdout)
        self.assertNotIn("\x1b", result.stdout + result.stderr)

    def test_dumb_terminal_and_plain_override_have_no_control_sequences(self):
        for changes in ({"TERM": "dumb"}, {"VPN_PLAIN": "1"}):
            with self.subTest(changes=changes):
                result = self.run_plain(env=environment(**changes))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("\x1b", result.stdout + result.stderr)

    def test_width_clipping_preserves_combining_and_wide_characters(self):
        text = "Россия e\u0301 界"
        self.assertEqual(terminal_ui.display_width("e\u0301界"), 3)
        for width in range(0, 20):
            clipped = terminal_ui.truncate(text, width)
            self.assertLessEqual(terminal_ui.display_width(clipped), width)

    def test_remote_lines_cannot_inject_terminal_control_sequences(self):
        stream = io.StringIO()
        console = terminal_ui.Console(stream=stream)
        console.remote_line("server\x1b[2J\x1b]0;hostile title\x07message")
        output = stream.getvalue()
        self.assertNotIn("\x1b", output)
        self.assertNotIn("\x07", output)
        self.assertIn("server", output)
        self.assertIn("message", output)

    def test_failed_step_keeps_exception_and_does_not_report_success(self):
        stream = io.StringIO()
        console = terminal_ui.Console(stream=stream)
        with self.assertRaisesRegex(RuntimeError, "SSH failed"):
            with console.step("SSH connection"):
                raise RuntimeError("SSH failed")
        output = stream.getvalue()
        self.assertIn("SSH connection", output)
        self.assertNotIn("✓", output)
        self.assertNotIn("\x1b", output)


if __name__ == "__main__":
    unittest.main()
