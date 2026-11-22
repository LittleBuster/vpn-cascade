"""Remote payload transfer, command framing, prerequisites and cleanup."""
import base64
import io
import json
import re
import secrets
import tarfile

from .errors import SetupError
from .ssh import RESULT_MARKER
from .ui import UI


def parse_result(text):
    lines = [line[len(RESULT_MARKER):] for line in text.splitlines() if line.startswith(RESULT_MARKER)]
    if len(lines) != 1:
        raise SetupError("Сервер не вернул однозначный результат. Действие можно повторить.")
    try:
        result = json.loads(base64.b64decode(lines[0], validate=True))
    except (ValueError, TypeError) as error:
        raise SetupError("Повреждён ответ удалённого установщика.") from error
    if not isinstance(result, dict):
        raise SetupError("Неверный тип ответа сервера.")
    return result



def bootstrap_prefix(installer):
    boundary = b'\nWORK_DIR="$(mktemp -d /tmp/vpn-cascade-installer.XXXXXXXX)"'
    if installer.count(boundary) != 1:
        raise SetupError("Неизвестный формат встроенного установщика.")
    prefix = installer.split(boundary, 1)[0]
    # Start an installed daemon during explicit installation, before the original health check.
    prefix = prefix.replace(b'ensure_compose\ndocker info', b'ensure_compose\nsystemctl enable --now docker\ndocker info')
    return prefix + b'\nprintf "VPN_SUPER_BOOTSTRAP_OK\\n"\n'



def upload_payload(session, role, resources):
    directory = "/root/.vpn-super/runs/" + secrets.token_hex(12)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        content = dict(resources)
        content["bootstrap.sh"] = bootstrap_prefix(resources["install_" + role + ".sh"])
        for name, data in content.items():
            item = tarfile.TarInfo(name)
            item.mode, item.size = 0o700, len(data)
            archive.addfile(item, io.BytesIO(data))
    command = ("set -eu; umask 077; test ! -L /root/.vpn-super; "
               "test ! -L /root/.vpn-super/runs; install -d -m 700 " + directory +
               "; tar -xzf - -C " + directory)
    session.run(role, command, buffer.getvalue(), timeout=90)
    return directory



def preflight(session, role):
    script = '''set -eu
test "$(id -u)" = 0 || { echo 'SSH должен входить как root.'; exit 1; }
test -r /etc/os-release || { echo 'Нет /etc/os-release.'; exit 1; }
. /etc/os-release
case "$ID" in debian|ubuntu) ;; *) echo 'Поддерживаются Debian/Ubuntu с systemd.'; exit 1;; esac
test -d /run/systemd/system || { echo 'Нужен systemd на VPS.'; exit 1; }
command -v tar >/dev/null
printf 'VPN_SUPER_PREFLIGHT_OK\\n'
'''.encode("utf-8")
    result = session.run(role, "bash -s", script, timeout=45)
    if "VPN_SUPER_PREFLIGHT_OK" not in result:
        raise SetupError("Не завершена предварительная проверка " + role)



def invoke_worker(session, directory, role, action, **parameters):
    request = {"action": action, "role": role, "installer": directory + "/install_" + role + ".sh"}
    request.update(parameters)
    stream = action not in ("diagnose", "diagnostic-context")
    return parse_result(session.run(role, "python3 -u " + directory + "/remote_worker.py",
                        (json.dumps(request) + "\n").encode(), stream=stream, timeout=2100))



def cleanup_remote(session, directories):
    for role, directory in directories.items():
        if re.fullmatch(r"/root/\.vpn-super/runs/[0-9a-f]{24}", directory):
            try:
                session.run(role, "rm -rf -- " + directory, timeout=30)
            except (SetupError, OSError):
                UI.warning("Временные файлы на " + role + " оставлены: " + directory)
