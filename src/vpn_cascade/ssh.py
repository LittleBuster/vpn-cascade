"""OpenSSH sessions, private askpass helpers and redacted remote output."""
import contextlib
import os
from pathlib import Path
import queue
import shlex
import subprocess
import sys
import threading
import time

from .config import atomic_private, check_owned_regular, server_address, validate_config
from .errors import SetupError
from .ui import UI

RESULT_MARKER = "VPN_SUPER_RESULT="


def ssh_options(host, known_hosts):
    host = server_address(host, allow_domain=True)
    return [
        "ssh", "-4", "-F", "/dev/null", "-T", "-p", "22",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=\"" + str(known_hosts).replace("%", "%%").replace("\\", "\\\\").replace('"', '\\"') + "\"",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "PreferredAuthentications=password,keyboard-interactive",
        "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
        "-o", "PasswordAuthentication=yes", "-o", "KbdInteractiveAuthentication=yes",
        "-o", "ConnectTimeout=20", "-o", "ConnectionAttempts=1",
        "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4",
        "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no",
        "-o", "RequestTTY=no", "-o", "LogLevel=ERROR", "root@" + host,
    ]



class SSHSession:
    def __init__(self, config, config_path, workdir):
        self.config = validate_config(config)
        self.config_path = Path(config_path).resolve()
        self.workdir = Path(workdir)
        self.workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.workdir.is_symlink() or self.workdir.stat().st_uid != os.geteuid():
            raise SetupError("Небезопасный рабочий каталог SSH.")
        self.workdir.chmod(0o700)
        self.known_hosts = self.config_path.parent / "vpn.known_hosts"
        if not self.known_hosts.exists() and not self.known_hosts.is_symlink():
            atomic_private(self.known_hosts, b"")
        check_owned_regular(self.known_hosts)
        helper_py = self.workdir / "askpass.py"
        helper_sh = self.workdir / "askpass.sh"
        code = (
            "import json,os,sys\n"
            "with open(os.environ['VPN_CONFIG_PATH'],encoding='utf-8') as f: c=json.load(f)\n"
            "sys.stdout.write(c['servers'][os.environ['VPN_SERVER_ROLE']]['password']+'\\n')\n"
        )
        atomic_private(helper_py, code.encode())
        atomic_private(helper_sh, ("#!/bin/sh\nexec " + shlex.quote(sys.executable) + " " +
                                    shlex.quote(str(helper_py)) + " \"$@\"\n").encode(), 0o700)
        self.askpass = helper_sh

    def redact(self, value):
        for password in sorted((s["password"] for s in self.config["servers"].values()), key=len, reverse=True):
            value = value.replace(password, "<пароль скрыт>")
        return value

    def run(self, role, command, payload=b"", stream=False, timeout=1800):
        if role not in ("ru", "arm"):
            raise SetupError("Неизвестная роль SSH.")
        if role not in self.config["servers"]:
            raise SetupError("В vpn.cfg отсутствует сервер " + role + ". Сначала сохраните его параметры через установку.")
        env = os.environ.copy()
        env.update({"SSH_ASKPASS": str(self.askpass), "SSH_ASKPASS_REQUIRE": "force",
                    "VPN_CONFIG_PATH": str(self.config_path), "VPN_SERVER_ROLE": role})
        env.pop("SSHPASS", None)
        events = queue.Queue()
        proc = subprocess.Popen(ssh_options(self.config["servers"][role]["host"], self.known_hosts) + [command],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=env, start_new_session=True)

        def receive():
            try:
                for line in iter(proc.stdout.readline, b""):
                    events.put(line)
            finally:
                events.put(None)

        def send():
            try:
                proc.stdin.write(payload)
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass

        reader = threading.Thread(target=receive, daemon=True)
        writer = threading.Thread(target=send, daemon=True)
        reader.start()
        writer.start()
        started = time.monotonic()
        heartbeat = started
        output = []
        total = 0
        try:
            while True:
                now = time.monotonic()
                if now - started > timeout:
                    raise SetupError("SSH: превышено время ожидания. Повторите действие; сохранённые ключи не меняются.")
                try:
                    line = events.get(timeout=1)
                except queue.Empty:
                    if (stream or "remote_worker.py" in command) and now - heartbeat >= 30:
                        UI.info("Сервер продолжает работу…")
                        heartbeat = now
                    continue
                if line is None:
                    break
                decoded = line.decode("utf-8", errors="replace")
                output.append(decoded)
                total += len(line)
                if total > 8 * 1024 * 1024:
                    raise SetupError("SSH вернул слишком большой объём данных.")
                if stream and not decoded.startswith(RESULT_MARKER):
                    UI.remote_line(self.redact(decoded))
            remaining = max(1, timeout - (time.monotonic() - started))
            code = proc.wait(timeout=remaining)
        except BaseException as error:
            # Killing the local SSH session closes the channel; remote package operations may finish.
            proc.kill()
            proc.wait()
            if isinstance(error, subprocess.TimeoutExpired):
                raise SetupError("SSH: превышено время ожидания завершения команды.") from None
            raise
        finally:
            proc.stdout.close()
            with contextlib.suppress(OSError):
                proc.stdin.close()
        result = "".join(output)
        if code:
            detail = self.redact(result[-12000:])
            if "REMOTE HOST IDENTIFICATION HAS CHANGED" in result or "Host key verification failed" in result:
                detail += "\nКлюч SSH сервера изменился. Сначала проверьте переустановку/IP; сохранённые ключи автоматически не удаляются."
            elif "Permission denied" in result:
                detail += "\nПроверьте пароль root и разрешён ли вход root по паролю на этом VPS."
            raise SetupError("SSH к " + self.config["servers"][role]["host"] + " завершился с кодом " + str(code) + ":\n" + detail)
        return result
