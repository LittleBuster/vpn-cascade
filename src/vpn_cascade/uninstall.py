"""Explicit, recoverable orchestration of VPN removal from both saved VPS."""
from pathlib import Path
import tempfile

from .config import server_address, validate_config
from .errors import SetupError
from .ssh import SSHSession
from .transport import cleanup_remote, invoke_worker, upload_payload
from .ui import UI


SERVER_NAMES = {"ru": "Российский VPS", "arm": "Зарубежный VPS"}


def _report_result(session, role, result):
    """Display a structured removal report without claiming partial work succeeded."""
    if not isinstance(result, dict) or result.get("role") != role:
        raise SetupError("Сервер вернул неверный отчёт об удалении.")
    for name in ("removed", "protected", "warnings"):
        if not isinstance(result.get(name), list) or not all(isinstance(item, str) for item in result[name]):
            raise SetupError("Сервер вернул повреждённый отчёт об удалении: " + name)
    for item in result["removed"]:
        UI.detail("Удалено: " + session.redact(item))
    for item in result["protected"]:
        UI.info("Сохранено: " + session.redact(item))
    for item in result["warnings"]:
        UI.warning(session.redact(item))
    if result.get("ok") is not True:
        raise SetupError("Сервер не подтвердил полное удаление VPN; проверьте предупреждения и повторите удаление.")


def uninstall_all(config, config_path, resources, assume_yes=False):
    """Confirm first, then independently remove only project-owned data on each VPS.

    Neither local credentials nor exported client profiles are removed. A failed
    attempt can therefore be repeated even when its remote configuration is gone.
    This path intentionally skips installation prerequisites, DNS and TLS probes.
    """
    validate_config(config)
    config_path = Path(config_path)
    UI.section("Удаление VPN с обоих серверов")
    for role in ("ru", "arm"):
        address = server_address(config["servers"][role]["host"], allow_domain=role == "ru")
        UI.info(SERVER_NAMES[role] + ": root@" + address)
    UI.warning("Удаление необратимо: на обоих VPS будут удалены VPN, его настройки, ключи и профили пользователей.")
    UI.detail("Общие службы Docker и посторонние приложения сохраняются. Локальные vpn.cfg и vpn-clients остаются для повторной попытки.")
    if not assume_yes:
        try:
            confirmation = UI.prompt("Для удаления введите DELETE; любой другой ответ отменяет действие")
        except EOFError:
            confirmation = ""
        if confirmation != "DELETE":
            UI.info("Удаление отменено. Подключений к серверам не было.")
            return {"ok": False, "cancelled": True}

    failures = []
    results = {}
    with tempfile.TemporaryDirectory(prefix="vpn-uninstall-") as temporary:
        session = SSHSession(config, config_path, Path(temporary))
        directories = {}
        try:
            for role in ("ru", "arm"):
                try:
                    with UI.step("Удаление VPN: " + SERVER_NAMES[role]):
                        directories[role] = upload_payload(session, role, resources)
                        result = invoke_worker(session, directories[role], role, "uninstall")
                        _report_result(session, role, result)
                        results[role] = result
                except Exception as error:
                    message = session.redact(str(error))
                    failures.append(SERVER_NAMES[role] + ": " + message)
                    UI.error(SERVER_NAMES[role] + ": " + message)
            if failures:
                UI.warning("Удаление завершено с ошибками. Часть VPN уже могла быть удалена; сохранённые локальные данные позволяют повторить попытку.")
                raise SetupError("Не удалось полностью удалить VPN с обоих серверов:\n" + "\n".join(failures))
        except KeyboardInterrupt:
            UI.warning("Удаление прервано. На VPS уже могли удалиться ключи и настройки; проверьте серверы или повторите удаление.")
            raise
        finally:
            cleanup_remote(session, directories)
    UI.success("VPN удалён с обоих серверов.")
    UI.detail("Локальные vpn.cfg и vpn-clients сохранены.")
    return {"ok": True, "cancelled": False, "servers": results}
