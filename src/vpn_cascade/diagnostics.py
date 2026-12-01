"""Read-only traffic checks, secret removal and plain diagnostic reports."""
import datetime
import json
import os
from pathlib import Path
import re
import secrets
import socket
import tempfile

from .config import atomic_private, validate_config
from .errors import SetupError
from .profiles import inspect_local_profiles
from .ssh import SSHSession
from .transport import cleanup_remote, invoke_worker, preflight, upload_payload
from .ui import UI
from .workflows import operation_step


def scrub_report(value, hidden=()):
    """Never include SSH passwords, credentials or import links in diagnostic exports."""
    if isinstance(value, dict):
        return {key: scrub_report(item, hidden) for key, item in value.items()
                if str(key).lower().replace("_", "").replace("-", "") not in
                ("password", "privatekey", "publickey", "shortid", "uuid", "link", "users", "clientid")}
    if isinstance(value, list):
        return [scrub_report(item, hidden) for item in value]
    if isinstance(value, str):
        for token in sorted((item for item in hidden if isinstance(item, str) and item), key=len, reverse=True):
            value = value.replace(token, "[скрыто]")
        value = re.sub(r"vless://[^\s\"<>]+", "[ссылка скрыта]", value)
        value = re.sub(r"(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", "[UUID скрыт]", value)
        value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
    return value



def diagnostic_secrets(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower().replace("_", "").replace("-", "") in ("password", "privatekey", "publickey", "shortid", "uuid", "link", "clientid") and isinstance(item, str):
                yield item
            else:
                yield from diagnostic_secrets(item)
    elif isinstance(value, list):
        for item in value:
            yield from diagnostic_secrets(item)



def compare_diagnostic_contexts(arm, ru):
    if not arm.get("installed") or not ru.get("installed"):
        return []
    expected, actual = arm.get("endpoint", {}), ru.get("armenia", {})
    mismatches = [key for key in ("host", "port", "sni", "public_key", "short_id", "uuid")
                  if expected.get(key) != actual.get(key)]
    return [{"id": "interserver_settings", "label": "Настройки соединения России с зарубежным узлом",
             "status": "fail" if mismatches else "ok",
             "detail": ("Расходятся поля: " + ", ".join(mismatches) +
                        ". «Установить / настроить VPN» синхронизирует узлы, сохраняя ключи и пользователей.") if mismatches else
                       "Адрес, порт, SNI и учётные данные совпадают."}]



def write_traffic_report(config_path, report):
    folder = Path(config_path).parent / "vpn-diagnostics"
    if folder.is_symlink() or (folder.exists() and (not folder.is_dir() or folder.stat().st_uid != os.geteuid())):
        raise SetupError("Небезопасный каталог vpn-diagnostics.")
    folder.mkdir(mode=0o700, exist_ok=True)
    folder.chmod(0o700)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%SZ") + "-" + secrets.token_hex(3)
    stem = "traffic-" + stamp
    report["counts"] = {status: sum(item.get("status") == status for item in report["checks"])
                        for status in ("ok", "fail", "warn", "skip")}
    lines = ["VPN: отчёт о проверке трафика", "Время UTC: " + report["created_at"],
             "Полнота серверных проверок: " + ("проверки выполнены" if report.get("complete", True) else "проверка неполная"), ""]
    labels = {"ok": "OK", "fail": "ОШИБКА", "warn": "ВНИМАНИЕ", "skip": "ПРОПУЩЕНО"}
    for check in report["checks"]:
        lines.append("[" + labels.get(check.get("status"), "?") + "] " + check.get("label", check.get("id", "")))
        lines.append("  " + str(check.get("detail", "")))
        metrics = [key + "=" + str(check[key]) for key in
                   ("http_code", "response_bytes", "seconds", "curl_code", "dns_mode", "pinned_ip", "answers",
                    "host", "port", "stage", "error_type", "ip", "protocol", "cipher", "tcp_connected", "tls_established")
                   if key in check and check[key] is not None]
        if metrics:
            lines.append("  " + "; ".join(metrics))
        for attempt in check.get("attempts", []):
            if isinstance(attempt, dict):
                if "url" in attempt or "detail" in attempt:
                    lines.append("  " + str(attempt.get("url", "")) + ": " + str(attempt.get("detail", "")))
                else:
                    lines.append("  " + "; ".join(key + "=" + str(attempt[key]) for key in
                                                  ("stage", "ip", "error_type", "error", "seconds") if key in attempt))
        if check.get("log_tail"):
            lines.append("  Журнал Xray:")
            lines.extend("    " + line for line in str(check["log_tail"]).splitlines())
    lines.extend(["", "Сводка: " + ", ".join(key + "=" + str(value) for key, value in report["counts"].items()), ""])
    for hint in report.get("hints", []):
        lines.append("• " + hint)
    text = "\n".join(lines) + "\n"
    log_path = folder / (stem + ".log")
    json_path = folder / (stem + ".json")
    atomic_private(log_path, text.encode())
    atomic_private(json_path, (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode())
    UI.section("Результаты проверки трафика")
    for line in lines:
        if line.startswith("[OK] "):
            UI.success(line[5:])
        elif line.startswith("[ОШИБКА] "):
            UI.error(line[9:])
        elif line.startswith("[ВНИМАНИЕ] "):
            UI.warning(line[11:])
        elif line.startswith("[ПРОПУЩЕНО] "):
            UI.detail("— " + line[12:])
        elif line:
            UI.detail(line)
    counts = report["counts"]
    UI.section("Сводка")
    UI.success("Успешно: " + str(counts["ok"]))
    (UI.error if counts["fail"] else UI.info)("Ошибок: " + str(counts["fail"]))
    if counts["warn"]:
        UI.warning("Предупреждений: " + str(counts["warn"]))
    UI.detail("Пропущено: " + str(counts["skip"]))
    UI.info("Отчёт: " + str(log_path))
    UI.info("JSON: " + str(json_path))
    return log_path



def diagnose_traffic(config, config_path, resources):
    """Upload diagnostic code only; never invoke bootstrap, install or add-user."""
    validate_config(config, roles=("arm", "ru"))
    UI.section("Диагностика трафика")
    report = {"created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "checks": [], "hints": []}
    hidden = list(diagnostic_secrets(config))
    contexts, remote_results = {}, {}
    with tempfile.TemporaryDirectory(prefix="vpn-super-test-") as temporary:
        session = SSHSession(config, config_path, Path(temporary))
        directories = {}
        try:
            for number, (role, title) in enumerate((("arm", "Зарубежный"), ("ru", "Российский")), 1):
                try:
                    with operation_step(number, 6, title + " сервер: SSH и чтение параметров"):
                        preflight(session, role)
                        directories[role] = upload_payload(session, role, resources)
                        contexts[role] = invoke_worker(session, directories[role], role, "diagnostic-context")
                    hidden.extend(diagnostic_secrets(contexts[role]))
                    report["checks"].append({"id": role + "_ssh", "label": title + " сервер: SSH",
                                             "status": "ok", "detail": "Root SSH доступен; настройки прочитаны."})
                except (SetupError, OSError, ValueError, KeyError) as error:
                    report["checks"].append({"id": role + "_ssh", "label": title + " сервер: SSH/чтение настроек",
                                             "status": "fail", "detail": str(error)})
            report["checks"].extend(compare_diagnostic_contexts(contexts.get("arm", {}), contexts.get("ru", {})))
            for number, (role, title) in enumerate((("arm", "Зарубежный"), ("ru", "Российский")), 3):
                if role not in contexts:
                    UI.warning(title + " сервер: тесты пропущены, параметры недоступны")
                    continue
                arguments = {}
                if role == "arm" and contexts.get("ru", {}).get("installed"):
                    arguments["ru_probe"] = contexts["ru"].get("endpoint", {})
                if role == "ru" and contexts.get("arm", {}).get("installed"):
                    arguments["expected_arm"] = dict(contexts["arm"]["endpoint"])
                    exit_ip = remote_results.get("arm", {}).get("summary", {}).get("exit_ip")
                    if exit_ip:
                        arguments["expected_arm"]["exit_ip"] = exit_ip
                try:
                    with operation_step(number, 6, title + " сервер: выполнение тестов трафика"):
                        result = invoke_worker(session, directories[role], role, "diagnose", **arguments)
                    remote_results[role] = result
                    checks = result.get("checks")
                    if not isinstance(checks, list):
                        raise SetupError("Сервер не вернул список тестов.")
                    for check in checks:
                        item = dict(check)
                        item["id"] = role + ":" + str(item.get("id", "check"))
                        item["label"] = title + ": " + str(item.get("label", item["id"]))
                        report["checks"].append(item)
                    report["hints"].extend(result.get("hints", []))
                except (SetupError, OSError, ValueError, KeyError) as error:
                    report["checks"].append({"id": role + "_diagnose", "label": title + " сервер: запуск тестов",
                                             "status": "fail", "detail": str(error)})
            ru_ip = remote_results.get("ru", {}).get("summary", {}).get("exit_ip")
            allowed = contexts.get("arm", {}).get("allowed_ru_ip")
            if ru_ip and allowed:
                report["checks"].append({"id": "ru_source_ip", "label": "Разрешённый IPv4 России на зарубежном сервере",
                                         "status": "ok" if ru_ip == allowed else "fail",
                                         "detail": ("Исходящий IPv4 России: " + str(ru_ip) + "; разрешён: " + str(allowed) +
                                                    (". Совпадают." if ru_ip == allowed else ". Не совпадают; «Установить / настроить VPN» синхронизирует адреса."))})
            endpoint = contexts.get("ru", {}).get("endpoint", {})
            UI.progress(4, 6, "Этапы диагностики")
            if endpoint:
                try:
                    with UI.step("VPN-порт России из текущей сети"):
                        with socket.create_connection((config["servers"]["ru"]["host"], int(endpoint["port"])), timeout=8):
                            pass
                    status, detail = "ok", "TCP-порт доступен. Это не проверка VLESS/REALITY из вашего приложения."
                except (OSError, ValueError) as error:
                    status, detail = "fail", "TCP-порт не ответил: " + str(error) + ". Проверьте security group и сеть клиента."
                report["checks"].append({"id": "client_ru_tcp", "label": "Компьютер запуска → VPN-порт России",
                                         "status": status, "detail": detail})
                report["checks"].extend(inspect_local_profiles(config_path, contexts["ru"]))
            UI.progress(5, 6, "Этапы диагностики")
        finally:
            cleanup_remote(session, directories)
    report["complete"] = len(remote_results) == 2 and all(result.get("summary", {}).get("complete", True)
                                                        for result in remote_results.values())
    report["hints"].append("Тесты используют IPv4/TCP. UDP, QUIC, IPv6 и маршруты конкретного приложения на iPhone/Mac отдельно не подтверждены.")
    if not report["complete"]:
        report["hints"].append("Диагностика неполная: часть обязательных серверных тестов не выполнена. Пропущенные пункты не подтверждают исправность VPN.")
    elif not any(check.get("status") == "fail" for check in report["checks"]):
        report["hints"].append("Серверные проверки не нашли транспортного сбоя. Если сайты всё ещё не открываются, импортируйте актуальную ссылку и проверьте DNS и полный режим VPN в клиентском приложении.")
    report = scrub_report(report, hidden)
    write_traffic_report(config_path, report)
    UI.progress(6, 6, "Этапы диагностики завершены")
    return report
