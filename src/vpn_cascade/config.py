"""Private local configuration, validation and interactive credential prompts."""
import contextlib
import fcntl
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import tempfile

from .errors import SetupError
from .ui import UI


def public_ipv4(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise SetupError("Нужен публичный IPv4 сервера.") from None
    if address.version != 4 or not address.is_global or address.is_multicast or address.is_reserved:
        raise SetupError("Нужен публичный IPv4 сервера.")
    return str(address)



def user_name(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value):
        raise SetupError("Имя: 1–64 символа, латиница, цифры, точка, дефис и подчёркивание.")
    return value



def validate_config(data):
    if not isinstance(data, dict) or data.get("version") != 1:
        raise SetupError("Неверный формат vpn.cfg: требуется JSON версии 1.")
    servers = data.get("servers")
    if not isinstance(servers, dict):
        raise SetupError("В vpn.cfg отсутствует раздел servers.")
    for role in ("arm", "ru"):
        server = servers.get(role)
        if not isinstance(server, dict):
            raise SetupError("В vpn.cfg отсутствует сервер " + role)
        public_ipv4(server.get("host", ""))
        password = server.get("password")
        if not isinstance(password, str) or not password or any(c in password for c in "\r\n\0"):
            raise SetupError("Пароль root должен быть непустым, без переводов строки и NUL.")
    if servers["arm"]["host"] == servers["ru"]["host"]:
        raise SetupError("Для российского и зарубежного узлов нужны разные IPv4.")
    return data



def check_owned_regular(path, require_private=True):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
        raise SetupError(str(path) + ": требуется обычный файл текущего пользователя, без symlink.")
    if require_private and stat.S_IMODE(info.st_mode) & 0o077:
        raise SetupError("Закройте доступ других пользователей: chmod 600 " + shlex.quote(str(path)))



def load_config(path):
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        return None
    check_owned_regular(path)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            data = json.load(stream)
    except (OSError, ValueError) as error:
        raise SetupError("Не удалось прочитать JSON в vpn.cfg: " + str(error)) from None
    return validate_config(data)



def atomic_private(path, content, mode=0o600):
    path = Path(path)
    if path.exists() or path.is_symlink():
        check_owned_regular(path)
    fd, temporary = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)



def save_config(path, data):
    validate_config(data)
    atomic_private(Path(path), (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode())



def prompt_config(config_path):
    UI.section("Подключение к серверам")
    UI.detail("Логин root · SSH 22 · Enter оставляет сохранённое значение")
    previous = load_config(config_path)
    servers = {}
    for role, title in (("arm", "зарубежного"), ("ru", "российского")):
        saved = previous["servers"][role] if previous else {}
        while True:
            suffix = " [" + saved["host"] + "]" if saved else ""
            host = UI.prompt("IPv4 " + title + " сервера" + suffix).strip() or saved.get("host", "")
            try:
                host = public_ipv4(host)
                break
            except SetupError as error:
                UI.error(str(error))
        use_saved = saved and host == saved["host"]
        prompt = "Пароль root " + title + " сервера" + (" [Enter — сохранённый]" if use_saved else "") + ": "
        while True:
            password = getpass.getpass(prompt)
            if not password and use_saved:
                password = saved["password"]
            if password and not any(c in password for c in "\r\n\0"):
                break
            UI.error("Введите непустой пароль без переводов строки.")
        servers[role] = {"host": host, "password": password}
    config = {"version": 1, "servers": servers}
    save_config(config_path, config)
    UI.success("Параметры сохранены в " + str(config_path) + " (права 600).")
    return config



@contextlib.contextmanager
def controller_lock(path):
    path = Path(path)
    if path.exists() or path.is_symlink():
        check_owned_regular(path)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except BlockingIOError:
        raise SetupError("Другой экземпляр vpn.sh уже работает.") from None
    finally:
        os.close(fd)
