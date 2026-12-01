"""Installation and user-management workflows assembled from local modules."""
import contextlib
import copy
from pathlib import Path
import socket
import tempfile

from .config import domain_name, public_ipv4, server_address, user_name, validate_config
from .errors import SetupError
from .profiles import save_profiles
from .ssh import SSHSession
from .transport import cleanup_remote, invoke_worker, preflight, upload_payload
from .ui import UI


@contextlib.contextmanager
def operation_step(current, total, title):
    """Advance only after a real operation completes; spinner has no fake percent."""
    UI.progress(current - 1, total, "Этапы выполнения")
    with UI.step(title):
        yield
    UI.progress(current, total, "Этапы выполнения")



def validate_install_config(config):
    """Check every user choice and RU DNS before changing either VPS."""
    validate_config(config)
    prepared = copy.deepcopy(config)
    for role in ("arm", "ru"):
        server = prepared["servers"][role]
        server["host"] = server_address(server["host"], allow_domain=role == "ru")
        if "sni" not in server:
            raise SetupError("Перед установкой укажите REALITY-домен маскировки отдельно для обоих серверов.")
        server["sni"] = domain_name(server["sni"])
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


def install_all(config, config_path, resources):
    config = validate_install_config(config)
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
            UI.info("Российский исходящий IPv4: " + ru_ip)
            with operation_step(7, 11, "Настройка зарубежного сервера"):
                arm = invoke_worker(session, directories["arm"], "arm", "install",
                                    host=config["servers"]["arm"]["host"], ru_egress_ip=ru_ip,
                                    sni=config["servers"]["arm"]["sni"],
                                    manage_firewall=True)
            with operation_step(8, 11, "Российский сервер и проверка полной цепочки"):
                arguments = {"host": config["servers"]["ru"]["host"], "armenia_link": arm["link"],
                             "user_name": "user1", "manage_firewall": True,
                             "sni": config["servers"]["ru"]["sni"]}
                if arm.get("exit_ip"):
                    arguments["expected_exit_ip"] = public_ipv4(arm["exit_ip"])
                ru = invoke_worker(session, directories["ru"], "ru", "install", **arguments)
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



def create_user(config, config_path, resources, name):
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
