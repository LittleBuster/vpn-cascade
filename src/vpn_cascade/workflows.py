"""Installation and user-management workflows assembled from local modules."""
import contextlib
import copy
from pathlib import Path
import socket
import tempfile

from .config import domain_name, port_number, public_ipv4, save_config, server_address, user_name, validate_config
from .errors import SetupError
from .profiles import save_profiles
from .ssh import SSHSession
from .targets import selected_roles
from .transport import cleanup_remote, invoke_worker, preflight, upload_payload
from .ui import UI


@contextlib.contextmanager
def operation_step(current, total, title):
    """Advance only after a real operation completes; spinner has no fake percent."""
    UI.progress(current - 1, total, "Этапы выполнения")
    with UI.step(title):
        yield
    UI.progress(current, total, "Этапы выполнения")



def validate_install_config(config, target="all"):
    """Validate chosen nodes and the existing peer needed by a RU-only install."""
    roles = selected_roles(target)
    required = ("ru", "arm") if "ru" in roles else ("arm",)
    validate_config(config, roles=required)
    prepared = copy.deepcopy(config)
    for role in required:
        server = prepared["servers"][role]
        server["host"] = server_address(server["host"], allow_domain=role == "ru")
        if role not in roles:
            continue
        if "sni" not in server:
            raise SetupError("Перед установкой укажите REALITY-домен маскировки выбранного сервера: " + role + ".")
        server["sni"] = domain_name(server["sni"])
        if "port" in server:
            server["port"] = port_number(server["port"])
    if target == "arm":
        prepared["ru_egress_ip"] = public_ipv4(prepared.get("ru_egress_ip", ""))
        if prepared["ru_egress_ip"] == prepared["servers"]["arm"]["host"]:
            raise SetupError("Исходящий IPv4 российского узла должен отличаться от адреса зарубежного VPS.")
        return prepared
    ru_host = prepared["servers"]["ru"]["host"]
    try:
        public_ipv4(ru_host)
    except SetupError:
        try:
            records = socket.getaddrinfo(ru_host, 22, family=socket.AF_INET, type=socket.SOCK_STREAM)
        except OSError as error:
            raise SetupError("Не удалось получить A-запись российского сервера " + ru_host + ": " + str(error)) from None
        addresses = set()
        for record in records:
            try:
                addresses.add(public_ipv4(record[4][0]))
            except (SetupError, IndexError, TypeError):
                raise SetupError("Домен российского сервера должен указывать на публичный IPv4 VPS.") from None
        if not addresses:
            raise SetupError("Домен российского сервера не имеет доступной A-записи IPv4.")
        if prepared["servers"]["arm"]["host"] in addresses:
            raise SetupError("Российский и зарубежный серверы должны быть разными VPS: их IPv4 совпадают.")
    return prepared


def _port_arguments(config, role):
    """Omitting an unsaved port preserves existing remote installations."""
    server = config["servers"][role]
    return {"port": server["port"]} if "port" in server else {}


def _cache_installed_port(config, config_path, role, result):
    """Remember the applied listen port only after the worker confirms it."""
    endpoint = result.get("endpoint") if isinstance(result, dict) else None
    if not isinstance(endpoint, dict) or "port" not in endpoint:
        raise SetupError("Сервер не подтвердил установленный TCP-порт VPN: " + role + ".")
    actual = port_number(endpoint["port"])
    requested = config["servers"][role].get("port")
    if requested is not None and actual != requested:
        raise SetupError("Сервер подтвердил TCP-порт VPN {}, но запрошен {}: {}.".format(actual, requested, role))
    config["servers"][role]["port"] = actual
    save_config(config_path, config)


def install_all(config, config_path, resources, target="all"):
    config = validate_install_config(config, target=target)
    if target == "arm":
        return _install_arm(config, config_path, resources)
    if target == "ru":
        return _install_ru(config, config_path, resources)
    UI.section("Установка двух серверов")
    with tempfile.TemporaryDirectory(prefix="vpn-super-") as temporary:
        session = SSHSession(config, config_path, Path(temporary))
        directories = {}
        try:
            for number, (role, title) in enumerate((("ru", "Российский"), ("arm", "Зарубежный")), 1):
                with operation_step(number, 11, title + " сервер: SSH root"):
                    preflight(session, role)
            for number, (role, title) in enumerate((("ru", "Российский"), ("arm", "Зарубежный")), 3):
                with operation_step(number, 11, title + " сервер: зависимости и Docker"):
                    directories[role] = upload_payload(session, role, resources)
                    session.run(role, "bash " + directories[role] + "/bootstrap.sh", stream=True, timeout=2400)
            with operation_step(5, 11, "Проверка доменов маскировки на обоих VPS"):
                for role, title in (("arm", "Зарубежный"), ("ru", "Российский")):
                    sni = config["servers"][role]["sni"]
                    UI.info(title + " сервер: REALITY-домен " + sni)
                    invoke_worker(session, directories[role], role, "check-target", sni=sni)
            with operation_step(6, 11, "Исходящий IPv4 российского сервера"):
                probe = invoke_worker(session, directories["ru"], "ru", "probe")
                ru_ip = public_ipv4(probe["exit_ip"])
                config["ru_egress_ip"] = ru_ip
                save_config(config_path, config)
            UI.info("Российский исходящий IPv4: " + ru_ip)
            with operation_step(7, 11, "Настройка зарубежного сервера"):
                arm = invoke_worker(session, directories["arm"], "arm", "install",
                                    host=config["servers"]["arm"]["host"], ru_egress_ip=ru_ip,
                                    sni=config["servers"]["arm"]["sni"],
                                    manage_firewall=True, **_port_arguments(config, "arm"))
                _cache_installed_port(config, config_path, "arm", arm)
            with operation_step(8, 11, "Российский сервер и проверка полной цепочки"):
                arguments = {"host": config["servers"]["ru"]["host"], "armenia_link": arm["link"],
                             "user_name": "user1", "manage_firewall": True,
                             "sni": config["servers"]["ru"]["sni"], **_port_arguments(config, "ru")}
                if arm.get("exit_ip"):
                    arguments["expected_exit_ip"] = public_ipv4(arm["exit_ip"])
                ru = invoke_worker(session, directories["ru"], "ru", "install", **arguments)
                _cache_installed_port(config, config_path, "ru", ru)
            with operation_step(9, 11, "Сохранение клиентских профилей"):
                save_profiles(config_path, ru)
            UI.success("Оба узла настроены; проверка выхода через зарубежный сервер пройдена.")
            try:
                with operation_step(10, 11, "Включение ежедневного автообновления GeoIP"):
                    geoip = invoke_worker(session, directories["ru"], "ru", "setup-geoip")
                    _show_geoip_result(geoip)
            except (SetupError, OSError, KeyError, ValueError):
                UI.warning("VPN уже настроен; включить расписание автообновления GeoIP не удалось.")
                raise
            UI.progress(10, 11, "Этапы выполнения")
            try:
                with UI.step("Доступность российского VPN-порта с этого компьютера"):
                    with socket.create_connection((config["servers"]["ru"]["host"], ru["endpoint"]["port"]), timeout=10):
                        pass
            except OSError:
                UI.warning("Российский VPN-порт с этого компьютера не ответил. Внутренняя проверка цепочки прошла; "
                      "проверьте входящий TCP/" + str(ru["endpoint"]["port"]) +
                      " в security group провайдера или ограничения вашей сети.")
            UI.progress(11, 11, "Этапы выполнения")
        finally:
            cleanup_remote(session, directories)


def _install_arm(config, config_path, resources):
    """Prepare only the foreign node; the RU source address is an explicit choice."""
    UI.section("Установка зарубежного сервера")
    UI.info("Разрешённый исходящий IPv4 российского узла: " + config["ru_egress_ip"])
    with tempfile.TemporaryDirectory(prefix="vpn-arm-") as temporary:
        session = SSHSession(config, config_path, Path(temporary))
        directories = {}
        try:
            with operation_step(1, 4, "Зарубежный сервер: SSH root"):
                preflight(session, "arm")
            with operation_step(2, 4, "Зарубежный сервер: зависимости и Docker"):
                directories["arm"] = upload_payload(session, "arm", resources)
                session.run("arm", "bash " + directories["arm"] + "/bootstrap.sh", stream=True, timeout=2400)
            with operation_step(3, 4, "Зарубежный сервер: проверка REALITY-домена"):
                invoke_worker(session, directories["arm"], "arm", "check-target", sni=config["servers"]["arm"]["sni"])
            with operation_step(4, 4, "Настройка зарубежного сервера"):
                result = invoke_worker(session, directories["arm"], "arm", "install",
                                       host=config["servers"]["arm"]["host"],
                                       ru_egress_ip=config["ru_egress_ip"],
                                       sni=config["servers"]["arm"]["sni"], manage_firewall=True,
                                       **_port_arguments(config, "arm"))
                _cache_installed_port(config, config_path, "arm", result)
            UI.success("Зарубежный сервер настроен.")
            UI.detail("При изменении его адреса, порта, ключей или маски REALITY выберите установку российского сервера, чтобы обновить связь между узлами.")
            return result
        finally:
            cleanup_remote(session, directories)


def _install_ru(config, config_path, resources):
    """Use an installed foreign peer without applying, recovering or pulling on it."""
    UI.section("Установка российского сервера")
    UI.detail("С зарубежного узла будут прочитаны служебный профиль и разрешённый IPv4 источника.")
    with tempfile.TemporaryDirectory(prefix="vpn-ru-") as temporary:
        session = SSHSession(config, config_path, Path(temporary))
        directories = {}
        try:
            with operation_step(1, 9, "Российский сервер: SSH root"):
                preflight(session, "ru")
            with operation_step(2, 9, "Чтение настроек установленного зарубежного узла"):
                directories["arm"] = upload_payload(session, "arm", resources)
                arm = invoke_worker(session, directories["arm"], "arm", "diagnostic-context")
                if not isinstance(arm, dict) or arm.get("ok") is not True or arm.get("installed") is not True:
                    raise SetupError("Зарубежный VPN ещё не установлен. Сначала выберите зарубежный сервер или все серверы.")
                if not isinstance(arm.get("link"), str) or not arm["link"].startswith("vless://"):
                    raise SetupError("Не удалось прочитать служебный профиль зарубежного сервера. Сначала настройте зарубежный узел.")
                allowed_ru_ip = public_ipv4(arm.get("allowed_ru_ip", ""))
                exit_probe = invoke_worker(session, directories["arm"], "arm", "probe")
                arm_exit_ip = public_ipv4(exit_probe["exit_ip"])
            with operation_step(3, 9, "Российский сервер: зависимости и Docker"):
                directories["ru"] = upload_payload(session, "ru", resources)
                session.run("ru", "bash " + directories["ru"] + "/bootstrap.sh", stream=True, timeout=2400)
            with operation_step(4, 9, "Российский сервер: проверка REALITY-домена"):
                invoke_worker(session, directories["ru"], "ru", "check-target", sni=config["servers"]["ru"]["sni"])
            with operation_step(5, 9, "Проверка разрешённого исходящего IPv4 российского сервера"):
                probe = invoke_worker(session, directories["ru"], "ru", "probe")
                ru_ip = public_ipv4(probe["exit_ip"])
                config["ru_egress_ip"] = ru_ip
                save_config(config_path, config)
                if ru_ip != allowed_ru_ip:
                    raise SetupError("Российский сервер выходит через " + ru_ip + ", а зарубежный узел разрешает " + allowed_ru_ip +
                                     ". Сначала настройте зарубежный сервер с разрешённым исходящим IPv4 " + ru_ip + ".")
            with operation_step(6, 9, "Российский сервер и проверка полной цепочки"):
                ru = invoke_worker(session, directories["ru"], "ru", "install",
                                   host=config["servers"]["ru"]["host"], armenia_link=arm["link"],
                                   expected_exit_ip=arm_exit_ip, user_name="user1", manage_firewall=True,
                                   sni=config["servers"]["ru"]["sni"], **_port_arguments(config, "ru"))
                _cache_installed_port(config, config_path, "ru", ru)
            with operation_step(7, 9, "Сохранение клиентских профилей"):
                save_profiles(config_path, ru)
            UI.success("Российский узел настроен; проверка выхода через зарубежный сервер пройдена.")
            try:
                with operation_step(8, 9, "Включение ежедневного автообновления GeoIP"):
                    result = invoke_worker(session, directories["ru"], "ru", "setup-geoip")
                    _show_geoip_result(result)
            except (SetupError, OSError, KeyError, ValueError):
                UI.warning("VPN уже настроен; включить расписание автообновления GeoIP не удалось.")
                raise
            with operation_step(9, 9, "Доступность российского VPN-порта с этого компьютера"):
                _check_entry_port(config, ru)
            return ru
        finally:
            cleanup_remote(session, directories)


def _check_entry_port(config, result):
    try:
        with socket.create_connection((config["servers"]["ru"]["host"], result["endpoint"]["port"]), timeout=10):
            pass
    except OSError:
        UI.warning("Российский VPN-порт с этого компьютера не ответил. Внутренняя проверка цепочки прошла; "
                   "проверьте входящий TCP/" + str(result["endpoint"]["port"]) +
                   " в security group провайдера или ограничения вашей сети.")



def create_user(config, config_path, resources, name):
    validate_config(config, roles=("ru",))
    UI.section("Создание пользователя: " + name)
    with tempfile.TemporaryDirectory(prefix="vpn-super-") as temporary:
        session = SSHSession(config, config_path, Path(temporary))
        directories = {}
        try:
            with operation_step(1, 4, "Российский сервер: SSH root"):
                preflight(session, "ru")
            with operation_step(2, 4, "Подготовка управления пользователями"):
                directories["ru"] = upload_payload(session, "ru", resources)
            with operation_step(3, 4, "Создание пользователя на сервере"):
                result = invoke_worker(session, directories["ru"], "ru", "add-user", user_name=user_name(name))
            with operation_step(4, 4, "Сохранение профиля и VLESS-ссылки"):
                save_profiles(config_path, result)
        finally:
            cleanup_remote(session, directories)



def _show_geoip_result(result, update=False):
    """Report schedule and initial-download state as separate facts."""
    if update:
        if result.get("status") != "ok":
            raise SetupError("Сервер не подтвердил успешную проверку обновления GeoIP.")
        UI.success("Проверка обновления GeoIP завершена.")
        if result.get("detail"):
            UI.detail(str(result["detail"]))
        return
    if result.get("enabled") is not True:
        raise SetupError("Сервер не подтвердил включение таймера автообновления GeoIP.")
    UI.success("Автообновление GeoIP включено: " + str(result.get("schedule", "ежедневно")))
    if result.get("initial_update_status") == "warn":
        UI.warning("Первая проверка обновления GeoIP не прошла; сохранена прежняя база.")
        if result.get("initial_update_detail"):
            UI.detail(str(result["initial_update_detail"]))
    elif result.get("initial_update_status") == "ok":
        UI.info("Первая проверка обновления GeoIP завершена.")
        if result.get("initial_update_detail"):
            UI.detail(str(result["initial_update_detail"]))
    else:
        UI.warning("Таймер включён; свежесть базы первой проверкой не подтверждена.")


def manage_geoip(config, config_path, resources, update=False):
    """Manage the RU updater without ARM, bootstrap, apt or credential prompts."""
    validate_config(config, roles=("ru",))
    title = "Обновление GeoIP сейчас" if update else "Ежедневное автообновление GeoIP"
    action = "update-geoip" if update else "setup-geoip"
    UI.section(title)
    with tempfile.TemporaryDirectory(prefix="vpn-geoip-") as temporary:
        session = SSHSession(config, config_path, Path(temporary))
        directories = {}
        try:
            with operation_step(1, 3, "Российский сервер: SSH root"):
                preflight(session, "ru")
            with operation_step(2, 3, "Подготовка управления GeoIP"):
                directories["ru"] = upload_payload(session, "ru", resources)
            with operation_step(3, 3, title):
                result = invoke_worker(session, directories["ru"], "ru", action)
                _show_geoip_result(result, update=update)
            return result
        finally:
            cleanup_remote(session, directories)
