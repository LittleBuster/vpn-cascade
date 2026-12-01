"""A small, dependency-free terminal interface for the VPN controller.

Only the menu owns terminal input. Network operations run outside cbreak mode;
the activity indicator is deliberately indeterminate, never a fake percentage.
"""
import contextlib
import os
import re
import select
import shutil
import sys
import threading
import time
import unicodedata


RESET = "\x1b[0m"
PALETTE = {
    "accent": "\x1b[96m", "muted": "\x1b[90m", "success": "\x1b[92m",
    "warning": "\x1b[93m", "error": "\x1b[91m", "bold": "\x1b[1m",
    "selected": "\x1b[1;97;44m",
}
# Strip terminal escape sequences, including OSC hyperlinks/title changes and
# single-byte escapes. Retain ordinary text from server logs, not its controls.
ESCAPES = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[P^_].*?\x1b\\|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]", re.S)


def sanitize(text):
    text = ESCAPES.sub("", str(text))
    return "".join(char for char in text
                   if char in "\n\t" or (ord(char) >= 32 and
                       unicodedata.category(char) not in ("Cc", "Cf", "Cs")))


def display_width(text):
    """Return the terminal cells used by plain text, including wide glyphs."""
    return sum(0 if unicodedata.combining(char) else
               2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
               for char in sanitize(text))


def truncate(text, width):
    text = sanitize(text).replace("\n", " ").replace("\t", " ")
    if width <= 0:
        return ""
    if display_width(text) <= width:
        return text
    if width == 1:
        return "…"
    result = []
    used = 0
    for char in text:
        cells = 0 if unicodedata.combining(char) else 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        if used + cells > width - 1:
            break
        result.append(char)
        used += cells
    return "".join(result) + "…"


class Console:
    OPTIONS = (
        ("1", "Установить / настроить VPN", "Выбор зарубежного, российского или обоих серверов"),
        ("2", "Создать пользователя", "Отдельная VLESS-ссылка для устройства"),
        ("3", "Проверить трафик", "Проверки соединения и подробный отчёт"),
        ("4", "Автообновление GeoIP", "Ежедневная проверка базы и откат при ошибке"),
        ("5", "Удалить VPN", "Выбор серверов и подтверждение DELETE"),
        ("0", "Выйти", "Завершить работу"),
    )

    def __init__(self, stream=None, input_stream=None):
        self._stream = stream
        self._input = input_stream
        self._lock = threading.RLock()
        self._activity = None
        self._transient = False
        self._last_progress = None

    @property
    def stream(self):
        return self._stream if self._stream is not None else sys.stdout

    @property
    def input_stream(self):
        return self._input if self._input is not None else sys.stdin

    @property
    def interactive(self):
        try:
            return (self.stream.isatty() and self.input_stream.isatty()
                    and os.environ.get("TERM") != "dumb"
                    and os.environ.get("VPN_PLAIN", "").lower() not in ("1", "true", "yes"))
        except (AttributeError, OSError, ValueError):
            return False

    @property
    def color(self):
        return self.interactive and "NO_COLOR" not in os.environ

    def _paint(self, text, color):
        return PALETTE[color] + text + RESET if self.color else text

    def _write(self, text):
        try:
            self.stream.write(text)
        except UnicodeEncodeError:
            self.stream.write(text.encode(getattr(self.stream, "encoding", None) or "ascii", "replace").decode(
                getattr(self.stream, "encoding", None) or "ascii"))
        self.stream.flush()

    def _clear_activity(self):
        if self._transient:
            self._write("\r\x1b[2K")
            self._transient = False

    def _line(self, text=""):
        with self._lock:
            self._clear_activity()
            self._write(text + "\n")

    def _columns(self):
        try:
            return os.get_terminal_size(self.stream.fileno()).columns
        except (OSError, ValueError, AttributeError):
            return shutil.get_terminal_size((80, 24)).columns

    def _rows(self):
        try:
            return os.get_terminal_size(self.stream.fileno()).lines
        except (OSError, ValueError, AttributeError):
            return shutil.get_terminal_size((80, 24)).lines

    def banner(self):
        self._line()
        self._line(self._paint("  VPN  /  VLESS + REALITY", "bold"))
        self._line(self._paint("  Россия → Россия / зарубежный сервер", "muted"))
        self._line()

    def section(self, title):
        self._line()
        self._line(self._paint("  ━━ " + sanitize(title), "accent"))

    def _status(self, symbol, text, color):
        # Monochrome logs use stable words, so their meaning survives redirection.
        self._line("  " + self._paint(symbol, color) + " " + sanitize(text))

    def info(self, text):
        self._status("●" if self.interactive else "[ИНФО]", text, "accent")

    def success(self, text):
        self._status("✓" if self.interactive else "[ГОТОВО]", text, "success")

    def warning(self, text):
        self._status("!" if self.interactive else "[ВНИМАНИЕ]", text, "warning")

    def error(self, text):
        self._status("✕" if self.interactive else "[ОШИБКА]", text, "error")

    def detail(self, text):
        for line in sanitize(text).splitlines():
            self._line("    " + line)

    def raw_line(self, text):
        """Write a copyable line without indentation, sharing the spinner lock."""
        for line in sanitize(text).splitlines():
            self._line(line)

    def remote_line(self, text):
        # Do not crop logs or long profile data. Their ordinary terminal wrapping
        # does not affect a menu because no menu is on screen during operations.
        for line in sanitize(text).splitlines():
            self._line("    " + line)

    def prompt(self, label, default=None):
        with self._lock:
            self._clear_activity()
            suffix = " [" + str(default) + "]" if default is not None else ""
            prompt = self._paint("  › ", "accent") + sanitize(label) + suffix + ": "
            if self._input is None and self._stream is None:
                value = input(prompt)
            else:
                self._write(prompt)
                value = self.input_stream.readline()
                if value == "":
                    raise EOFError()
                value = value.rstrip("\r\n")
            return str(default) if value == "" and default is not None else value

    def progress(self, current, total, title=""):
        if total <= 0:
            raise ValueError("Progress total must be positive")
        current = max(0, min(current, total))
        key = (current, total, title)
        if key == self._last_progress:
            return
        self._last_progress = key
        width = max(1, self._columns() - 1)
        count = str(current) + "/" + str(total)
        cells = max(1, min(20, width - display_width(count) - 8))
        done = int(cells * current / total)
        bar = "█" * done + "░" * (cells - done)
        prefix = "  " + bar + "  " + count
        if display_width(prefix) > width:
            self._line(self._paint(truncate(count, width), "accent"))
            return
        available = width - display_width(prefix) - 2
        tail = "  " + truncate(title, available) if title and available > 0 else ""
        self._line("  " + self._paint(bar, "accent") + "  " + count + tail)

    @contextlib.contextmanager
    def step(self, title):
        """Show activity while a real operation runs and mark its actual result."""
        title = sanitize(title)
        stop = threading.Event()
        started = time.monotonic()
        thread = None
        state = {"title": title, "started": started, "stop": stop}
        with self._lock:
            # Nested activity indicators would fight over the same terminal row.
            if self._activity is not None:
                raise RuntimeError("An activity indicator is already running")
            self._activity = state

        def animate():
            frames = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
            frame = 0
            while not stop.is_set():
                with self._lock:
                    if self._activity is state:
                        seconds = int(time.monotonic() - started)
                        prefix = "  " + frames[frame % len(frames)] + " "
                        label = truncate(title, max(0, self._columns() - 13))
                        self._write("\r\x1b[2K" + self._paint(prefix + label, "accent") + "  " + str(seconds) + " с")
                        self._transient = True
                frame += 1
                stop.wait(0.1)

        try:
            if self.interactive:
                thread = threading.Thread(target=animate, daemon=True)
                thread.start()
            else:
                self.info(title + "…")
            yield
        except BaseException:
            stop.set()
            if thread is not None:
                thread.join()
            with self._lock:
                self._clear_activity()
                self._activity = None
            self.error(title + " — прервано")
            raise
        else:
            stop.set()
            if thread is not None:
                thread.join()
            with self._lock:
                self._clear_activity()
                self._activity = None
            self.success(title + "  ·  " + str(round(time.monotonic() - started, 1)) + " с")

    def _menu_lines(self, selected, options=None, title=None, subtitle=None, exit_label="выход"):
        options = self.OPTIONS if options is None else options
        width = max(1, min(76, self._columns() - 2))
        # At normal sizes each choice is a solid two-line rectangle. Very small
        # terminals keep the same keyboard controls in a compact single row.
        compact = self._rows() < (6 + 3 * len(options)) or width < 42
        heading = "  " + (title or "VPN  /  VLESS + REALITY")
        description = "  " + (subtitle or "Россия → Россия / зарубежный сервер")
        lines = [self._paint(truncate(heading, width), "bold"),
                 self._paint(truncate(description, width), "muted"), ""]
        for index, (_, option_title, option_subtitle) in enumerate(options):
            active = index == selected
            prefix = "  › " if active else "    "
            title_line = truncate(prefix + option_title, width)
            if active:
                title_line += " " * max(0, width - display_width(title_line))
                title_line = self._paint(title_line, "selected")
            lines.append(title_line)
            if not compact:
                subtitle_line = truncate("    " + option_subtitle, width)
                if active:
                    subtitle_line += " " * max(0, width - display_width(subtitle_line))
                    subtitle_line = self._paint(subtitle_line, "selected")
                else:
                    subtitle_line = self._paint(subtitle_line, "muted")
                lines.extend((subtitle_line, ""))
        lines.extend(("", self._paint(truncate("  ↑ ↓  выбор     Enter  открыть     Esc / Q  " + exit_label, width), "muted")))
        return lines

    def _read_key(self, fd):
        char = os.read(fd, 1)
        if not char:
            raise EOFError()
        if char == b"\x04":
            raise EOFError()
        if char != b"\x1b":
            return char.decode("ascii", errors="ignore")
        sequence = b"\x1b"
        # A lone Escape exits promptly. Read only the current escape sequence,
        # preserving Enter or the next arrow already queued behind it.
        while len(sequence) < 12 and select.select([fd], [], [], 0.08)[0]:
            following = os.read(fd, 1)
            if not following:
                break
            sequence += following
            if len(sequence) == 2 and following not in (b"[", b"O"):
                return "escape"
            if len(sequence) >= 3 and 0x40 <= following[0] <= 0x7e:
                break
        return {b"\x1b[A": "up", b"\x1bOA": "up", b"\x1b[B": "down", b"\x1bOB": "down",
                b"\x1b[H": "home", b"\x1bOH": "home", b"\x1b[1~": "home",
                b"\x1b[F": "end", b"\x1bOF": "end", b"\x1b[4~": "end",
                b"\x1b": "escape"}.get(sequence, "")

    def _plain_menu(self, options=None, title=None, subtitle=None):
        options = self.OPTIONS if options is None else options
        if title is None:
            self.banner()
        else:
            self.section(title)
            if subtitle:
                self.detail(subtitle)
        for key, option_title, _ in options:
            self._line("  " + key + " — " + option_title)
        keys = [key for key, _, _ in options]
        while True:
            choice = self.prompt("Выберите действие").strip().lower()
            if choice in ("q", "quit", "exit", "выход"):
                return "0"
            if choice in keys:
                return choice
            self.warning("Введите " + ", ".join(keys[:-1]) + " или " + keys[-1] + ".")

    def menu(self, options=None, title=None, subtitle=None, exit_label="выход", selected=0):
        return self._choose(options=options, title=title, subtitle=subtitle,
                            exit_label=exit_label, selected=selected)

    def select_servers(self, action):
        """Use the same arrow-driven menu for the selected operation's scope."""
        options = (
            ("1", "Зарубежный сервер", "Только зарубежный узел"),
            ("2", "Российский сервер", "Только российский узел"),
            ("3", "Все серверы", "Российский и зарубежный узлы"),
            ("0", "Назад", "Вернуться в главное меню"),
        )
        title = "Установка VPN: выбор серверов" if action == "install" else "Удаление VPN: выбор серверов"
        choice = self._choose(options=options, title=title, subtitle="Выберите, какие серверы изменить",
                              exit_label="назад", selected=2)
        return {"1": "arm", "2": "ru", "3": "all", "0": None}[choice]

    def _choose(self, options=None, title=None, subtitle=None, exit_label="выход", selected=0):
        options = self.OPTIONS if options is None else options
        if not options or not 0 <= selected < len(options):
            raise ValueError("Invalid menu options or selected index")
        if not self.interactive:
            return self._plain_menu(options=options, title=title, subtitle=subtitle)
        import termios
        import tty
        fd = self.input_stream.fileno()
        previous = termios.tcgetattr(fd)
        rendered = 0
        dimensions = None
        try:
            tty.setcbreak(fd, termios.TCSANOW)
            self._write("\x1b[?25l")
            while True:
                size = (self._columns(), self._rows())
                if dimensions is not None and size != dimensions:
                    # The terminal may have reflowed or discarded old rows. Do
                    # not move the cursor back by the old frame's dimensions.
                    # Start a fresh frame which fits the new viewport instead.
                    self._write("\n")
                    rendered = 0
                dimensions = size
                lines = self._menu_lines(selected, options=options, title=title,
                                         subtitle=subtitle, exit_label=exit_label)
                if rendered:
                    self._write("\x1b[" + str(rendered) + "A")
                for line in lines:
                    self._write("\r\x1b[2K" + line + "\n")
                for _ in range(max(0, rendered - len(lines))):
                    self._write("\r\x1b[2K\n")
                rendered = max(rendered, len(lines))
                key = self._read_key(fd)
                if key == "up":
                    selected = (selected - 1) % len(options)
                elif key in ("down", "\t"):
                    selected = (selected + 1) % len(options)
                elif key == "home":
                    selected = 0
                elif key == "end":
                    selected = len(options) - 1
                elif key in ("\r", "\n"):
                    return options[selected][0]
                elif key in ("escape", "q", "Q"):
                    return "0"
                elif key == "\x03":
                    raise KeyboardInterrupt()
        finally:
            try:
                termios.tcsetattr(fd, termios.TCSANOW, previous)
            finally:
                self._write(RESET + "\x1b[?25h\n" if self.color else "\x1b[?25h\n")


# One console coordinates menu, status output and operation indicators.
UI = Console()
