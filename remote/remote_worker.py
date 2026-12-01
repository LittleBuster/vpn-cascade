#!/usr/bin/env python3
"""Noninteractive, root-only adapter for the two supplied VLESS installers.

The controller uploads this file and the original role installer. One bounded
JSON object arrives on stdin; passwords never reach this program. Human-readable
progress precedes a single base64-encoded result record on stdout.
"""

import base64
import copy
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types
import uuid


RESULT_PREFIX = "VPN_SUPER_RESULT="
PYTHON_START = "cat > \"$RUNTIME\" <<'__VPN_CASCADE_PYTHON_EOF__'\n"
PYTHON_END = "\n__VPN_CASCADE_PYTHON_EOF__\n"
CONTROL_URLS = ("https://api.ipify.org", "https://ipv4.icanhazip.com")
MAX_REQUEST_BYTES = 256 * 1024


class WorkerError(Exception):
    pass


def load_runtime(installer, role):
    """Import only the original Python heredoc, without running shell/main()."""
    path = Path(installer)
    if not path.is_file() or path.is_symlink():
        raise WorkerError("Не найден обычный файл исходного установщика.")
    text = path.read_text(encoding="utf-8")
    if not re.search(r"(?m)^ROLE='" + re.escape(role) + r"'$", text[:1000]):
        raise WorkerError("Роль исходного установщика не совпадает с ролью узла.")
    if text.count(PYTHON_START) != 1:
        raise WorkerError("Не распознан Python runtime исходного установщика.")
    source, separator, _ = text.split(PYTHON_START, 1)[1].partition(PYTHON_END)
    if not separator:
        raise WorkerError("Не найден конец Python runtime.")
    runtime = types.ModuleType("vpn_cascade_runtime")
    runtime.__file__ = str(path) + ":embedded-runtime"
    exec(compile(source, runtime.__file__, "exec"), runtime.__dict__)
    return runtime


def redact(text, values=()):
    result = str(text)
    for value in values:
        if isinstance(value, str) and value:
            result = result.replace(value, "[скрыто]")
    return result


def command(arguments, timeout=120):
    try:
        result = subprocess.run(arguments, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout,
                                check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise WorkerError("Ошибка выполнения {}: {}".format(arguments[0], error)) from None
    if result.returncode:
        raise WorkerError("Ошибка {}:\n{}".format(arguments[0], result.stdout[-6000:]))
    return result.stdout.strip()


def configure_firewall(role, port, ru_egress_ip=None, enabled=False):
    """Only add a narrow rule to an already active UFW; retain all host rules."""
    if not enabled:
        return {"managed": False, "reason": "not_requested"}
    ufw = shutil.which("ufw")
    if not ufw:
        print("UFW не установлен: существующие правила firewall сохранены.", flush=True)
        return {"managed": False, "reason": "ufw_not_installed"}
    env_command = ["env", "LC_ALL=C", ufw]
    status = command(env_command + ["status"], timeout=30)
    if not re.search(r"(?m)^Status:\s*active\s*$", status):
        print("UFW не активен: его состояние не меняю.", flush=True)
        return {"managed": False, "reason": "ufw_inactive"}
    source = ru_egress_ip + "/32" if role == "arm" else "any"
    arguments = env_command + ["insert", "1", "allow", "proto", "tcp", "from", source,
                               "to", "any", "port", str(port), "comment", "vpn-super-" + role]
    command(arguments, timeout=30)
    print("UFW: разрешён TCP/{} {}.".format(
        port, "с IPv4 " + ru_egress_ip if role == "arm" else "для VPN-клиентов"), flush=True)
    return {"managed": True, "source": source, "port": port}


def direct_exit_ip(runtime):
    failures = []
    for url in CONTROL_URLS:
        try:
            value = runtime.run_command([
                "curl", "--fail", "--silent", "--show-error", "--noproxy", "*",
                "-4", "--connect-timeout", "10", "--max-time", "25", url,
            ], timeout=35)
            return runtime.public_ipv4(value)
        except runtime.SetupError as error:
            failures.append(url + ": " + str(error))
    raise runtime.SetupError("Не удалось проверить публичный IPv4 выхода сервера.\n"
                             + "\n".join(failures))


def save_diagnostics(runtime, root, errors, logs, hidden=()):
    folder = Path(root) / "diagnostics"
    if folder.is_symlink():
        raise runtime.SetupError("Каталог diagnostics не должен быть символической ссылкой.")
    folder.mkdir(mode=0o700, exist_ok=True)
    folder.chmod(0o700)
    path = folder / ("uplink-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
                     + "-" + secrets.token_hex(3) + ".log")
    text = "\n\n".join([*errors, "Xray test log:\n" + logs])
    runtime.atomic_write(path, redact(text, hidden).encode("utf-8"), 0o600)
    return str(path)


def probe_channel(runtime, deployment, remote, image, expected_exit_ip=None,
                  title="Проверяю VLESS/REALITY и зарубежный выход…"):
    """Real SOCKS->VLESS->HTTPS probe, with two independent control sites."""
    hidden = (remote.get("uuid"), remote.get("public_key"), remote.get("short_id"))
    errors = []
    logs = ""
    name = "vpn-super-probe-" + secrets.token_hex(6)
    started = False
    print(title, flush=True)
    with tempfile.TemporaryDirectory(prefix=".super-probe-", dir=str(deployment.root)) as temp:
        folder = Path(temp)
        cfg = runtime.make_client_config(remote, remote["uuid"])
        cfg["log"] = {"loglevel": "info"}
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        cfg["inbounds"][0]["port"] = port
        runtime.atomic_write(folder / "config.json", runtime.json_bytes(cfg))
        deployment.validate({"image": image}, folder)
        result = None
        try:
            # Keep failed containers until their logs have been collected.
            runtime.run_command([
                "docker", "run", "-d", "--pull=never", "--name", name,
                "--network=host", "--read-only", "--user=0:0", "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true", "--mount",
                "type=bind,src={},dst=/usr/local/etc/xray,readonly".format(folder),
                image, "run", "-config", "/usr/local/etc/xray/config.json",
            ])
            started = True
            for _ in range(30):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.2)
            else:
                raise runtime.SetupError("Тестовый SOCKS-прокси не открыл локальный порт.")
            for url in CONTROL_URLS:
                try:
                    value = runtime.run_command([
                        "curl", "--fail", "--silent", "--show-error", "--connect-timeout", "10",
                        "--max-time", "30", "--noproxy", "", "--socks5-hostname",
                        "127.0.0.1:" + str(port), url,
                    ], timeout=40)
                    actual = runtime.public_ipv4(value)
                    if expected_exit_ip and actual != expected_exit_ip:
                        raise runtime.SetupError("Ответ содержит IPv4 {}, ожидался зарубежный выход {}."
                                                 .format(actual, expected_exit_ip))
                    result = {"exit_ip": actual, "test_url": url, "fallback_used": bool(errors)}
                    break
                except runtime.SetupError as error:
                    errors.append(url + ": " + str(error))
            if result is None:
                raise runtime.SetupError("Оба HTTPS-запроса через VLESS завершились ошибкой.")
        except runtime.SetupError as error:
            errors.append(str(error))
        finally:
            if started:
                try:
                    logs = runtime.run_command(["docker", "logs", "--tail", "120", name], timeout=20)
                except runtime.SetupError as error:
                    logs = str(error)
                try:
                    runtime.run_command(["docker", "rm", "-f", name], timeout=30)
                except runtime.SetupError as error:
                    errors.append("Не удалось удалить тестовый контейнер: " + str(error))
        if errors:
            diagnostic = save_diagnostics(runtime, deployment.root, errors, logs, hidden)
            if result is None:
                raise runtime.SetupError("Проверка VLESS/REALITY не прошла. Журнал: {}\n{}\n{}"
                                         .format(diagnostic, redact("\n".join(errors), hidden),
                                                 redact(logs[-3000:], hidden)))
            result["diagnostic_path"] = diagnostic
            if result["fallback_used"]:
                print("Первый проверочный сайт недоступен; второй подтвердил рабочий канал.", flush=True)
            else:
                print("Рабочий канал подтверждён; замечание очистки записано в журнал.", flush=True)
        print("Проверка успешна. Внешний IPv4: " + result["exit_ip"], flush=True)
        return result


def profiles(runtime, state, name=None):
    records = ([{"name": "ru-uplink", "uuid": state["service_uuid"]}]
               if state["role"] == "arm" else state["users"])
    remote = runtime.endpoint(state)
    return [{"name": user["name"],
             "link": runtime.make_vless_link(remote, user["uuid"], user["name"]),
             "config": runtime.make_client_config(remote, user["uuid"])}
            for user in records if name is None or user["name"].casefold() == name.casefold()]


def select_new_target(runtime, request, role=None):
    """Check the requested target once; a TLS failure never changes the choice."""
    role = role or request.get("role", "ru")
    if role not in runtime.DEFAULT_SNIS:
        raise runtime.SetupError("Неизвестная роль сервера для REALITY.")
    target = runtime.domain_name(request.get("sni", runtime.DEFAULT_SNIS[role]))
    runtime.check_target(target)
    return target


def new_state(runtime, role, request, deployment):
    host = runtime.server_address(request["host"], allow_domain=role == "ru")
    port = runtime.port_number(request.get("port", 443))
    runtime.check_port(port)
    sni = select_new_target(runtime, request, role)
    state = {"version": runtime.VERSION, "role": role, "host": host,
             "port": port, "sni": sni, "created_at": runtime.now()}
    if role == "arm":
        state["ru_ip"] = runtime.public_ipv4(request["ru_egress_ip"])
        if state["ru_ip"] == host:
            raise runtime.SetupError("Российский и зарубежный узлы должны иметь разные IPv4.")
        state["service_uuid"] = str(uuid.uuid4())
    else:
        state["armenia"] = runtime.parse_vless_link(request["armenia_link"])
        if state["armenia"]["host"] == host:
            raise runtime.SetupError("Российский и зарубежный узлы должны иметь разные IPv4.")
        name = runtime.user_name(request.get("user_name", "user1"))
        state["users"] = [{"name": name, "uuid": str(uuid.uuid4()), "created_at": runtime.now()}]
    state["image"] = deployment.pull_image()
    state["private_key"], state["public_key"] = deployment.keypair(state["image"])
    state["short_id"] = secrets.token_hex(8)
    return state


def reconcile_state(runtime, role, previous, request):
    state = copy.deepcopy(previous)
    state["host"] = runtime.server_address(request.get("host", state["host"]), allow_domain=role == "ru")
    if "port" in request:
        new_port = runtime.port_number(request["port"])
        if new_port != state["port"]:
            runtime.check_port(new_port)
        state["port"] = new_port
    if "sni" in request:
        new_sni = runtime.domain_name(request["sni"])
        if new_sni != state["sni"]:
            runtime.check_target(new_sni)
        state["sni"] = new_sni
    if role == "arm":
        state["ru_ip"] = runtime.public_ipv4(request["ru_egress_ip"])
        if state["ru_ip"] == state["host"]:
            raise runtime.SetupError("Российский и зарубежный узлы должны иметь разные IPv4.")
    else:
        state["armenia"] = runtime.parse_vless_link(request["armenia_link"])
        if state["armenia"]["host"] == state["host"]:
            raise runtime.SetupError("Российский и зарубежный узлы должны иметь разные IPv4.")
    return state


def check_arm_tcp(runtime, remote):
    try:
        with socket.create_connection((remote["host"], remote["port"]), timeout=15):
            pass
    except OSError as error:
        raise runtime.SetupError("Российский узел не видит TCP/{} зарубежного сервера {}: {}. "
                                 "Проверьте внешнюю security group провайдера."
                                 .format(remote["port"], remote["host"], error)) from None
    print("TCP-порт зарубежного сервера доступен.", flush=True)


def ensure_image_available(runtime, image):
    """Recover a pruned image by its saved digest, never by a mutable tag."""
    if not isinstance(image, str) or not re.fullmatch(
            r"ghcr\.io/xtls/xray-core@sha256:[0-9a-f]{64}", image):
        raise runtime.SetupError("В сохранённой конфигурации отсутствует закреплённый digest официального Xray.")
    try:
        runtime.run_command(["docker", "image", "inspect", "--format", "{{.Id}}", image])
    except runtime.SetupError:
        print("Сохранённый Docker-образ отсутствует локально; скачиваю тот же digest Xray…", flush=True)
        runtime.run_command(["docker", "pull", image], timeout=600)
        runtime.run_command(["docker", "image", "inspect", "--format", "{{.Id}}", image])


def execute(request, runtime=None, deployment=None):
    if not isinstance(request, dict):
        raise WorkerError("Запрос должен быть JSON-объектом.")
    role = request.get("role")
    action = request.get("action")
    if role not in ("arm", "ru") or action not in ("install", "add-user", "status", "probe", "check-target", "diagnose", "diagnostic-context", "setup-geoip", "update-geoip", "uninstall"):
        raise WorkerError("Неизвестная роль или действие.")
    if action == "uninstall":
        # Removal must also work when state/config or the saved installer is
        # broken. Never load the deployment or run recovery before deleting it.
        from uninstall import uninstall
        return {"action": action, **uninstall(role)}
    if action in ("setup-geoip", "update-geoip") and role != "ru":
        raise WorkerError("Автообновление GeoIP настраивается только на российском узле.")
    runtime = runtime or load_runtime(request["installer"], role)
    if action == "check-target":
        target = runtime.domain_name(request.get("sni", ""))
        runtime.check_target(target)
        return {"ok": True, "role": role, "action": action, "sni": target}
    if action == "probe":
        return {"ok": True, "role": role, "action": action,
                "exit_ip": direct_exit_ip(runtime)}
    deployment = deployment or runtime.Deployment("/opt/vless-" + role, role, request["installer"])
    os.environ.pop("DOCKER_CONTEXT", None)
    os.environ["DOCKER_HOST"] = "unix:///var/run/docker.sock"
    if action == "diagnostic-context":
        # Read only: Deployment.locked() may recover/restart an interrupted install.
        state = deployment.load_state()
        if state is None:
            return {"ok": True, "role": role, "installed": False}
        result = {"ok": True, "role": role, "installed": True, "endpoint": runtime.endpoint(state)}
        if role == "arm":
            result["endpoint"]["uuid"] = state["service_uuid"]
            result["allowed_ru_ip"] = state["ru_ip"]
            result["link"] = runtime.make_vless_link(runtime.endpoint(state), state["service_uuid"], "ru-uplink")
        else:
            result["users"] = [{"name": item["name"], "uuid": item["uuid"]} for item in state["users"]]
            if state["users"]:
                result["endpoint"]["uuid"] = state["users"][0]["uuid"]
            result["armenia"] = state["armenia"]
        return result
    if action == "diagnose":
        from traffic_tests import diagnose
        return diagnose(runtime, deployment, request)
    if action in ("setup-geoip", "update-geoip"):
        # The manager takes the installation lock only while changing state.
        # The systemd service must run after that lock has been released.
        from geoip_manager import configure, run_update
        status = (configure(runtime, deployment, Path(__file__).with_name("geoip_update.py"))
                  if action == "setup-geoip" else run_update(runtime, deployment))
        return {"ok": True, "role": role, "action": action, **status}
    expected_exit_ip = request.get("expected_exit_ip")
    if expected_exit_ip:
        expected_exit_ip = runtime.public_ipv4(expected_exit_ip)
    result = {"ok": True, "role": role, "action": action}
    with deployment.locked():
        previous = deployment.load_state()
        if action == "status":
            if previous is None:
                return {"ok": True, "role": role, "action": action, "installed": False}
            return {"ok": True, "role": role, "action": action, "installed": True,
                    "endpoint": runtime.endpoint(previous), "profiles": profiles(runtime, previous)}
        if action == "add-user":
            if role != "ru" or previous is None:
                raise runtime.SetupError("Сначала установите российский узел.")
            name = runtime.user_name(request["user_name"])
            ensure_image_available(runtime, previous["image"])
            found = [user for user in previous["users"] if user["name"].casefold() == name.casefold()]
            state = previous if found else runtime.add_user(previous, name)
            if not found:
                print("Добавляю пользователя " + name + ". Xray кратковременно перезапустится…", flush=True)
                deployment.apply_state(state)
            else:
                print("Пользователь уже существует; возвращаю его сохранённый профиль.", flush=True)
                deployment.export_profiles(state)
            result["existing_user"] = bool(found)
            result["profiles"] = profiles(runtime, state, name)
        else:
            if previous:
                print("Использую прежние ключи и пользователей; синхронизирую адреса узлов.", flush=True)
                state = reconcile_state(runtime, role, previous, request)
                ensure_image_available(runtime, state["image"])
            else:
                print("Устанавливаю " + ("зарубежный" if role == "arm" else "российский") + " узел…", flush=True)
                state = new_state(runtime, role, request, deployment)
            if role == "ru":
                check_arm_tcp(runtime, state["armenia"])
                result["uplink_probe"] = probe_channel(runtime, deployment, state["armenia"],
                                                        state["image"], expected_exit_ip)
            result["firewall"] = configure_firewall(role, state["port"], state.get("ru_ip"),
                                                      request.get("manage_firewall", False))
            deployment.apply_state(state)
            result["profiles"] = profiles(runtime, state)
            result["reused_state"] = previous is not None
        result["endpoint"] = runtime.endpoint(state)
        result["root"] = str(deployment.root)
        if role == "arm":
            result["link"] = result["profiles"][0]["link"]
            result["exit_ip"] = direct_exit_ip(runtime)
            result["ru_egress_ip"] = state["ru_ip"]
        else:
            # Reach the local listener without assuming public-IP hairpin support.
            user = result["profiles"][0]
            local = runtime.endpoint(state)
            local["host"] = "127.0.0.1"
            local["uuid"] = runtime.parse_vless_link(user["link"], allow_domain=True)["uuid"]
            result["entry_probe"] = probe_channel(
                runtime, deployment, local, state["image"], expected_exit_ip,
                "Проверяю готовую цепочку: российский вход → зарубежный выход…")
        return result


def main():
    if os.geteuid() != 0:
        raise WorkerError("Удалённый установщик запускается только от root.")
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES:
        raise WorkerError("Запрос превышает допустимый размер.")
    request = json.loads(raw.decode("utf-8"))
    result = execute(request)
    encoded = base64.b64encode(json.dumps(result, ensure_ascii=False).encode("utf-8")).decode("ascii")
    print(RESULT_PREFIX + encoded, flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (WorkerError, OSError, ValueError, KeyError) as error:
        print("Ошибка: " + str(error), file=sys.stderr, flush=True)
        raise SystemExit(1)
    except Exception as error:
        # Runtime SetupError is defined in the imported installer.
        print("Ошибка: " + str(error), file=sys.stderr, flush=True)
        raise SystemExit(1)
