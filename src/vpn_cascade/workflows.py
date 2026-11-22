"""Installation and user-management workflows assembled from local modules."""
import contextlib
from pathlib import Path
import socket
import tempfile

from .config import public_ipv4, user_name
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



def install_all(config, config_path, resources):
    UI.section("Установка двух серверов")
    with tempfile.TemporaryDirectory(prefix="vpn-super-") as temporary:
        session = SSHSession(config, config_path, Path(temporary))
        directories = {}
        try:
            for number, (role, title) in enumerate((("ru", "Российский"), ("arm", "Зарубежный")), 1):
                with operation_step(number, 10, title + " сервер: SSH root"):
                    preflight(session, role)
            for number, (role, title) in enumerate((("ru", "Российский"), ("arm", "Зарубежный")), 3):
                with operation_step(number, 10, title + " сервер: зависимости и Docker"):
                    directories[role] = upload_payload(session, role, resources)
                    session.run(role, "bash " + directories[role] + "/bootstrap.sh", stream=True, timeout=2400)
            with operation_step(5, 10, "Исходящий IPv4 российского сервера"):
                probe = invoke_worker(session, directories["ru"], "ru", "probe")
                ru_ip = public_ipv4(probe["exit_ip"])
            UI.info("Российский исходящий IPv4: " + ru_ip)
            with operation_step(6, 10, "Настройка зарубежного сервера"):
                arm = invoke_worker(session, directories["arm"], "arm", "install",
                                    host=config["servers"]["arm"]["host"], ru_egress_ip=ru_ip,
                                    manage_firewall=True)
            with operation_step(7, 10, "Российский сервер и проверка полной цепочки"):
                arguments = {"host": config["servers"]["ru"]["host"], "armenia_link": arm["link"],
                             "user_name": "user1", "manage_firewall": True}
                if arm.get("exit_ip"):
                    arguments["expected_exit_ip"] = public_ipv4(arm["exit_ip"])
                ru = invoke_worker(session, directories["ru"], "ru", "install", **arguments)
            with operation_step(8, 10, "Сохранение клиентских профилей"):
                save_profiles(config_path, ru)
            UI.success("Оба узла настроены; проверка выхода через зарубежный сервер пройдена.")
            try:
                with operation_step(9, 10, "Включение ежедневного автообновления GeoIP"):
                    geoip = invoke_worker(session, directories["ru"], "ru", "setup-geoip")
                    _show_geoip_result(geoip)
            except (SetupError, OSError, KeyError, ValueError):
                UI.warning("VPN уже настроен; включить расписание автообновления GeoIP не удалось.")
                raise
            UI.progress(9, 10, "Этапы выполнения")
            try:
                with UI.step("Доступность российского VPN-порта с этого компьютера"):
                    with socket.create_connection((config["servers"]["ru"]["host"], ru["endpoint"]["port"]), timeout=10):
                        pass
            except OSError:
                UI.warning("Российский VPN-порт с этого компьютера не ответил. Внутренняя проверка цепочки прошла; "
                      "проверьте входящий TCP/" + str(ru["endpoint"]["port"]) +
                      " в security group провайдера или ограничения вашей сети.")
            UI.progress(10, 10, "Этапы выполнения")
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
