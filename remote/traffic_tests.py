#!/usr/bin/env python3
"""Read-only diagnostics for an installed two-server VLESS cascade.

Only temporary localhost SOCKS containers and their temporary configuration are
created. Installed state, configuration, services, packages and firewall rules
are never changed. All returned text is scrubbed of configuration credentials.
"""

import base64
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from urllib.parse import urlsplit


IP_URLS = ("https://api.ipify.org", "https://ipv4.icanhazip.com")
RU_URLS = ("https://ya.ru/", "https://www.gosuslugi.ru/")
FOREIGN_URLS = ("https://example.com/", "https://www.wikipedia.org/")
TLS_PROBE_PROGRAM = r'''
import json, socket, ssl, subprocess, sys, time

host, port = sys.argv[1], int(sys.argv[2])
started = time.monotonic()
deadline = started + 9.0
attempts = []

def remaining(limit):
    value = min(limit, deadline - time.monotonic())
    if value <= 0:
        raise TimeoutError("overall TLS probe deadline exceeded")
    return value

def error_kind(error, stage):
    if isinstance(error, ssl.SSLCertVerificationError):
        return "certificate_error"
    if isinstance(error, (TimeoutError, socket.timeout)):
        return "timeout"
    if stage == "DNS":
        return "dns_error"
    if isinstance(error, ssl.SSLError):
        return "tls_error"
    return "connection_error"

def finish(record):
    record["seconds"] = round(time.monotonic() - started, 3)
    record["attempts"] = attempts
    print(json.dumps(record, ensure_ascii=False), flush=True)

try:
    # libc getaddrinfo may not return promptly on signals. Give it a separate
    # bounded child so DNS timeout is reported as DNS, not an unknown outer timeout.
    dns_program = ("import json,socket,sys; print(json.dumps(list(dict.fromkeys("
                   "item[4][0] for item in socket.getaddrinfo(sys.argv[1],int(sys.argv[2]),"
                   "socket.AF_INET,socket.SOCK_STREAM)))))")
    try:
        dns_result = subprocess.run([sys.executable, "-c", dns_program, host, str(port)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                    check=False, timeout=remaining(3.0))
    except subprocess.TimeoutExpired:
        raise TimeoutError("DNS resolution timeout") from None
    if dns_result.returncode:
        raise socket.gaierror(dns_result.stderr.strip()[-1000:])
    addresses = json.loads(dns_result.stdout)[:2]
    if not addresses:
        raise socket.gaierror("DNS returned no IPv4 addresses")
except Exception as error:
    finish({"status": "fail", "stage": "DNS", "error_type": error_kind(error, "DNS"),
            "error": str(error), "resolved_ips": []})
    sys.exit(0)

context = ssl.create_default_context()
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.maximum_version = ssl.TLSVersion.TLSv1_3
context.set_alpn_protocols(["h2", "http/1.1"])
for address in addresses:
    raw = None
    stage = "TCP"
    attempt_started = time.monotonic()
    try:
        raw = socket.create_connection((address, port), timeout=remaining(2.0))
        stage = "TLS"
        raw.settimeout(remaining(3.0))
        with context.wrap_socket(raw, server_hostname=host) as secured:
            protocol = secured.version()
            if protocol != "TLSv1.3":
                raise ssl.SSLError("TLS 1.3 was not negotiated")
            # A REALITY target needs a TLS handshake, not an HTTP response.
            # Deliberately do not send/recv HTTP, application bytes or shutdown().
            cipher = secured.cipher()
            finish({"status": "ok", "stage": "TLS", "ip": address,
                    "protocol": protocol, "cipher": cipher[0] if cipher else None,
                    "alpn": secured.selected_alpn_protocol(), "resolved_ips": addresses})
            sys.exit(0)
    except Exception as error:
        attempts.append({"stage": stage, "ip": address, "error_type": error_kind(error, stage),
                         "error": str(error), "seconds": round(time.monotonic() - attempt_started, 3)})
    finally:
        if raw is not None:
            raw.close()
    if time.monotonic() >= deadline:
        break

# Report the furthest completed connection stage while preserving each IP's error.
furthest = max(attempts, key=lambda item: 2 if item["stage"] == "TLS" else 1)
finish({"status": "fail", "stage": furthest["stage"], "ip": furthest["ip"],
        "error_type": furthest["error_type"], "error": furthest["error"],
        "resolved_ips": addresses})
'''
SECRET_KEYS = {"id", "uuid", "serviceuuid", "privatekey", "publickey", "shortid",
               "password", "secret", "token", "link", "vlesslink", "sshpassword"}
MAX_FILE_BYTES = 2 * 1024 * 1024


class DiagnosticError(Exception):
    pass


class BudgetExpired(DiagnosticError):
    pass


def secret_values(*objects):
    values = set()

    def collect(obj):
        if isinstance(obj, dict):
            for key, value in obj.items():
                normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
                if normalized in SECRET_KEYS and isinstance(value, str) and value:
                    values.add(value)
                collect(value)
        elif isinstance(obj, (list, tuple)):
            for value in obj:
                collect(value)
        elif isinstance(obj, str) and obj.startswith("vless://"):
            values.add(obj)

    for obj in objects:
        collect(obj)
    return sorted(values, key=len, reverse=True)


def sanitize(value, hidden):
    if isinstance(value, dict):
        return {key: sanitize(item, hidden) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [sanitize(item, hidden) for item in value]
    if not isinstance(value, str):
        return value
    for secret in hidden:
        value = value.replace(secret, "[скрыто]")
    value = re.sub(r"vless://[^\s\"'<>]+", "[VLESS-ссылка скрыта]", value)
    value = re.sub(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
                   "[UUID скрыт]", value)
    # Avoid terminal escape sequences in server-controlled log/HTTP text.
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)


class Budget:
    def __init__(self, seconds=170):
        self.deadline = time.monotonic() + min(180, max(20, seconds))

    def remaining(self):
        return self.deadline - time.monotonic()

    def run(self, args, timeout=10, binary=False):
        remaining = self.remaining()
        if remaining < 0.5:
            raise BudgetExpired("Общий лимит времени диагностики исчерпан.")
        env = {key: value for key, value in os.environ.items()
               if key.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
        env["DOCKER_HOST"] = "unix:///var/run/docker.sock"
        env.pop("DOCKER_CONTEXT", None)
        try:
            result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=min(timeout, remaining), check=False, env=env)
        except subprocess.TimeoutExpired:
            raise DiagnosticError("Превышено время ожидания {}.".format(args[0])) from None
        except OSError as error:
            raise DiagnosticError("Не удалось запустить {}: {}".format(args[0], error)) from None
        stdout = result.stdout if binary else result.stdout.decode("utf-8", errors="replace")
        stderr = result.stderr.decode("utf-8", errors="replace")
        return result.returncode, stdout, stderr


class Report:
    def __init__(self, hidden=()):
        self.hidden = list(hidden)
        self.checks = []

    def add(self, check_id, label, status, detail, **fields):
        record = {"id": check_id, "label": label, "status": status,
                  "detail": detail, **fields}
        clean = sanitize(record, self.hidden)
        self.checks.append(clean)
        print("[{}] {}".format(status.upper(), clean["label"]), flush=True)
        return clean

    def attempt(self, check_id, label, operation):
        try:
            result = operation()
            if isinstance(result, dict):
                result = dict(result)
                return self.add(check_id, label, result.pop("status", "ok"),
                                result.pop("detail", "Проверка выполнена."), **result)
            return self.add(check_id, label, "ok", str(result))
        except BudgetExpired as error:
            return self.add(check_id, label, "skip", str(error))
        except Exception as error:
            return self.add(check_id, label, "fail", str(error))


def public_ip(value):
    try:
        address = ipaddress.IPv4Address(str(value).strip())
    except ipaddress.AddressValueError:
        raise DiagnosticError("Контрольный сайт вернул не IPv4-адрес.") from None
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise DiagnosticError("Контрольный сайт вернул непубличный IPv4-адрес.")
    return str(address)


def curl_error(code, stderr):
    explanations = {
        5: "Не удалось разрешить имя прокси.",
        6: "DNS не разрешил имя сайта.",
        7: "Не удалось установить TCP-соединение.",
        28: "Истекло время ожидания соединения или ответа.",
        35: "Ошибка TLS/SSL handshake; возможны разрыв канала, REALITY/UUID или удалённый сайт.",
        52: "Пустой ответ от удалённого узла.",
        56: "Ошибка получения данных или SOCKS-соединения.",
        60: "Не пройдена проверка TLS-сертификата.",
        97: "Ошибка согласования SOCKS-прокси.",
    }
    return "curl {}: {} {}".format(code, explanations.get(code, "Ошибка запроса."), stderr[-1600:].strip()).strip()


def curl_args(url, proxy=None, pinned_ip=None, tls13=False):
    args = ["curl", "--silent", "--show-error", "-4", "--connect-timeout", "3",
            "--max-time", "7", "--noproxy", "" if proxy else "*"]
    if proxy:
        args += ["--socks5" if pinned_ip else "--socks5-hostname", proxy]
    if pinned_ip:
        host = urlsplit(url).hostname
        args += ["--resolve", "{}:443:{}".format(host, public_ip(pinned_ip))]
    if tls13:
        args += ["--tlsv1.3", "--tls-max", "1.3"]
    return args


def http_check(budget, url, proxy=None, pinned_ip=None, tls13=False):
    args = curl_args(url, proxy, pinned_ip, tls13)
    args += ["--output", os.devnull, "--write-out", "__VPN_HTTP__%{http_code} %{size_download} %{time_total}\n", url]
    code, stdout, stderr = budget.run(args, timeout=9)
    match = re.search(r"__VPN_HTTP__(\d{3})\s+(\d+)\s+([0-9.]+)", stdout)
    status = int(match[1]) if match else 0
    fields = {"url": url, "http_code": status,
              "response_bytes": int(match[2]) if match else 0,
              "seconds": float(match[3]) if match else None,
              "curl_code": code, "tls_ok": bool(status and code == 0),
              "dns_mode": "pinned_ip" if pinned_ip else "proxy_hostname" if proxy else "system"}
    if pinned_ip:
        fields["pinned_ip"] = pinned_ip
    if code:
        return {"status": "fail", "detail": curl_error(code, stderr), **fields}
    if not status:
        return {"status": "fail", "detail": "Не получен HTTP-статус.", **fields}
    if tls13:
        return {"status": "ok", "detail": "TLS 1.3 установлен; HTTP {}.".format(status), **fields}
    if status in (403, 429, 451):
        return {"status": "warn", "detail": "TLS работает, но сайт ограничил доступ: HTTP {}.".format(status),
                "site_blocked": True, **fields}
    if status >= 400:
        return {"status": "fail", "detail": "TLS работает, но сайт вернул HTTP {}.".format(status), **fields}
    return {"status": "ok", "detail": "Получен HTTP {} (без перехода по редиректам).".format(status), **fields}


def tls_target_check(budget, hostname, port=443):
    """Validate a REALITY target's TLS1.3 handshake without sending HTTP."""
    if not isinstance(hostname, str) or not hostname or any(ord(char) < 33 for char in hostname):
        raise DiagnosticError("Некорректное DNS-имя REALITY target.")
    if not 1 <= int(port) <= 65535:
        raise DiagnosticError("Некорректный порт REALITY target.")
    code, stdout, stderr = budget.run(["python3", "-u", "-c", TLS_PROBE_PROGRAM,
                                      hostname, str(port)], timeout=11)
    if code:
        raise DiagnosticError("Не удалось выполнить TLS-проверку: " + (stderr or stdout)[-1800:])
    try:
        result = json.loads(stdout)
    except (ValueError, TypeError):
        raise DiagnosticError("TLS-проверка вернула некорректный результат.") from None
    if not isinstance(result, dict) or result.get("status") not in ("ok", "fail"):
        raise DiagnosticError("TLS-проверка вернула некорректный статус.")
    result["host"] = hostname
    result["port"] = int(port)
    result["http_tested"] = False
    if result["status"] == "ok":
        result["detail"] = "{}: TLS 1.3 установлен с проверкой сертификата и SNI. HTTP-запрос не отправлялся.".format(hostname)
    else:
        stage = result.get("stage", "unknown")
        kind = result.get("error_type")
        if kind == "timeout":
            message = {"DNS": "Истекло время разрешения DNS-имени.",
                       "TCP": "Истекло время установления TCP-соединения.",
                       "TLS": "TCP установлен, но истекло время TLS 1.3 handshake."}.get(stage, "Истекло время TLS-проверки.")
        elif kind == "certificate_error":
            message = "Не пройдена проверка TLS-сертификата или имени SNI."
        else:
            message = "Ошибка этапа {} проверки REALITY target.".format(stage)
        result["detail"] = hostname + ": " + message + " " + str(result.get("error", ""))[:1000]
    return result


def exit_ip_check(budget, proxy=None, expected=None):
    attempts = []
    for url in IP_URLS:
        try:
            args = curl_args(url, proxy) + ["--fail", "--max-filesize", "1024", url]
            code, stdout, stderr = budget.run(args, timeout=9)
            if code:
                raise DiagnosticError(curl_error(code, stderr))
            actual = public_ip(stdout)
            if expected and actual != expected:
                attempts.append({"url": url, "detail": "Ответил IPv4 {}, ожидался {}.".format(actual, expected)})
                continue
            return {"status": "ok", "detail": "Внешний IPv4: {}. {}".format(
                actual, "Совпадает с ожидаемым зарубежным выходом." if expected else "Географическая страна этим не подтверждена."),
                "exit_ip": actual, "test_url": url, "fallback_used": bool(attempts), "attempts": attempts}
        except BudgetExpired:
            raise
        except Exception as error:
            attempts.append({"url": url, "detail": str(error)})
    return {"status": "fail", "detail": "Оба контрольных HTTPS-сайта недоступны или вернули неожиданный IPv4.",
            "attempts": attempts}


def resolve_ipv4(budget, hostname):
    # Run getaddrinfo in a bounded child: libc DNS can otherwise exceed our deadline.
    script = ("import socket,sys,json; print(json.dumps(sorted(set(x[4][0] for x in "
              "socket.getaddrinfo(sys.argv[1],443,socket.AF_INET,socket.SOCK_STREAM)))))")
    code, stdout, stderr = budget.run(["python3", "-c", script, hostname], timeout=4)
    if code:
        raise DiagnosticError("Системный DNS не разрешил {}: {}".format(hostname, stderr[-800:]))
    try:
        addresses = [public_ip(address) for address in json.loads(stdout)]
    except (ValueError, TypeError):
        raise DiagnosticError("Некорректный ответ системного DNS для " + hostname) from None
    if not addresses:
        raise DiagnosticError("Нет IPv4-адресов для " + hostname)
    return addresses


def dns_query(name):
    labels = name.encode("ascii").split(b".")
    if any(not 0 < len(label) < 64 for label in labels):
        raise DiagnosticError("Некорректное DNS-имя.")
    return struct.pack("!HHHHHH", 0x4A51, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(label)]) + label for label in labels) + b"\0\0\1\0\1"


def _skip_dns_name(data, offset):
    for _ in range(128):
        if offset >= len(data):
            raise DiagnosticError("Обрезанный DNS-ответ.")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DiagnosticError("Обрезанный DNS-указатель.")
            return offset + 2
        offset += 1
        if not length:
            return offset
        if length > 63 or offset + length > len(data):
            raise DiagnosticError("Повреждённое DNS-имя.")
        offset += length
    raise DiagnosticError("Слишком длинное DNS-имя.")


def parse_dns_response(data):
    if len(data) < 12:
        raise DiagnosticError("DoH вернул не DNS-пакет.")
    message_id, flags, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
    if message_id != 0x4A51 or not flags & 0x8000:
        raise DiagnosticError("DoH вернул неожиданный DNS-пакет.")
    if flags & 0xF:
        raise DiagnosticError("DNS-сервер вернул RCODE {}.".format(flags & 0xF))
    offset = 12
    for _ in range(qd):
        offset = _skip_dns_name(data, offset) + 4
    addresses = []
    for _ in range(min(an, 100)):
        offset = _skip_dns_name(data, offset)
        if offset + 10 > len(data):
            raise DiagnosticError("Обрезанная DNS-запись.")
        record_type, record_class, _, length = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        if offset + length > len(data):
            raise DiagnosticError("Обрезанные DNS-данные.")
        if record_type == 1 and record_class == 1 and length == 4:
            addresses.append(str(ipaddress.IPv4Address(data[offset:offset + 4])))
        offset += length
    if not addresses:
        raise DiagnosticError("DoH ответил успешно, но не вернул A-записи.")
    return sorted(set(addresses))


def doh_check(budget, proxy, server, name):
    encoded = base64.urlsafe_b64encode(dns_query(name)).decode("ascii").rstrip("=")
    url = server + "?dns=" + encoded
    args = curl_args(url, proxy) + ["--fail", "--max-filesize", "8192", "--header",
                                    "Accept: application/dns-message", url]
    code, body, stderr = budget.run(args, timeout=9, binary=True)
    if code:
        return {"status": "fail", "detail": curl_error(code, stderr), "dns_name": name,
                "dns_server": server, "curl_code": code}
    return {"status": "ok", "detail": "DoH через установленный VLESS вернул A-записи.",
            "dns_name": name, "dns_server": server, "answers": parse_dns_response(body)}


def read_json(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise DiagnosticError("Не найден обычный файл " + str(path))
    if path.stat().st_size > MAX_FILE_BYTES:
        raise DiagnosticError("Слишком большой файл конфигурации.")
    return json.loads(path.read_text(encoding="utf-8"))


def run_required(budget, args, timeout=8):
    code, stdout, stderr = budget.run(args, timeout=timeout)
    if code:
        raise DiagnosticError("{}: {}".format(args[0], (stderr or stdout)[-2200:]))
    return stdout.strip()


def docker_logs(budget, container, tail="100", timeout=8):
    code, stdout, stderr = budget.run(["docker", "logs", "--tail", tail, container], timeout=timeout)
    combined = "\n".join(part for part in (stdout.strip(), stderr.strip()) if part)
    if code:
        raise DiagnosticError("docker logs: " + combined[-2200:])
    return combined


def tcp_check(host, port):
    with socket.create_connection((host, port), timeout=3):
        pass
    return {"status": "ok", "detail": "TCP/{} доступен на {}. Это ещё не подтверждение VLESS/REALITY.".format(port, host)}


def collect_docker_status(report, budget, deployment, state):
    role = state["role"]
    root = str(deployment.root)
    container = None

    def status():
        nonlocal container
        container = run_required(budget, ["docker", "compose", "--project-directory", root,
                                 "-p", "vless-" + role, "-f", root + "/compose.yaml",
                                 "ps", "-a", "-q", "xray"])
        if not re.fullmatch(r"[0-9a-f]{12,64}", container):
            raise DiagnosticError("Контейнер Xray не найден или Compose вернул несколько контейнеров.")
        value = run_required(budget, ["docker", "inspect", "--format",
                              "{{.State.Status}} {{.RestartCount}} {{.State.ExitCode}}", container])
        parts = value.split()
        running = bool(parts and parts[0] == "running")
        return {"status": "ok" if running else "fail", "detail": "Состояние / число перезапусков / exit code: " + value}

    report.attempt("docker.status", "Состояние установленного Xray", status)
    if container and re.fullmatch(r"[0-9a-f]{12,64}", container):
        def logs():
            text = docker_logs(budget, container)
            return {"status": "warn" if re.search(r"\b(error|failed|fatal|panic)\b", text, re.I) else "ok",
                    "detail": "Последние сообщения установленного Xray.", "log_tail": text[-6000:]}
        report.attempt("docker.logs", "Журнал установленного Xray", logs)

    def listener():
        port = int(state["port"])
        output = run_required(budget, ["ss", "-H", "-ltnp", "sport = :" + str(port)], timeout=4)
        if not output:
            raise DiagnosticError("На TCP/{} нет слушающего процесса.".format(port))
        return {"status": "ok", "detail": "Слушающий процесс TCP/{}: {}".format(port, output[:1500])}
    report.attempt("listener", "Слушающий TCP-порт VPN", listener)


class SocksProbe:
    """Reuse one bounded, disposable Xray client for multiple real HTTP tests."""
    def __init__(self, runtime, deployment, budget, image, endpoint, credential, hidden):
        self.runtime, self.deployment, self.budget = runtime, deployment, budget
        self.image, self.endpoint, self.credential = image, endpoint, credential
        self.hidden = hidden
        self.container = "vpn-super-diag-" + secrets.token_hex(6)
        self.temp = None
        self.started = False
        self.start_attempted = False
        self.validation_attempted = False
        self.proxy = None
        self.logs = ""
        self.cleanup_error = None

    def __enter__(self):
        self.temp = tempfile.TemporaryDirectory(prefix="vpn-super-diagnostics-")
        try:
            config = self.runtime.make_client_config(self.endpoint, self.credential)
            config["log"] = {"loglevel": "info"}
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            config["inbounds"][0]["port"] = port
            path = Path(self.temp.name) / "config.json"
            self.runtime.atomic_write(path, self.runtime.json_bytes(config), 0o600)
            mount = "type=bind,src={},dst=/usr/local/etc/xray,readonly".format(self.temp.name)
            base = ["docker", "run", "--pull=never", "--read-only", "--user=0:0", "--cap-drop=ALL",
                    "--security-opt=no-new-privileges:true", "--mount", mount]
            self.validation_attempted = True
            run_required(self.budget, base + ["--rm", "--name", self.container + "-validate", "--network=none", self.image,
                         "run", "-test", "-config", "/usr/local/etc/xray/config.json"], timeout=10)
            self.start_attempted = True
            run_required(self.budget, base + ["-d", "--name", self.container, "--network=host",
                         self.image, "run", "-config", "/usr/local/etc/xray/config.json"], timeout=10)
            self.started = True
            self.proxy = "127.0.0.1:" + str(port)
            for _ in range(20):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                        return self
                except OSError:
                    time.sleep(0.1)
            raise DiagnosticError("Временный Xray не открыл localhost SOCKS-порт.")
        except BaseException:
            self.__exit__(*sys_exc_info())
            raise

    def __exit__(self, exc_type, exc_value, traceback):
        if self.start_attempted or self.validation_attempted:
            # Cleanup must still run after the diagnostic budget expires.
            clean_budget = Budget(20)
            try:
                self.logs = docker_logs(clean_budget, self.container, "160", timeout=3)[-8000:] if self.start_attempted else ""
            except Exception as error:
                self.logs = "Не удалось получить журнал временного Xray: " + str(error)
            if self.start_attempted:
                try:
                    run_required(clean_budget, ["docker", "rm", "-f", self.container], timeout=5)
                except Exception as error:
                    self.cleanup_error = str(error)
            if self.validation_attempted:
                # --rm normally removed it already; a client timeout may leave it alive.
                with contextlib.suppress(Exception):
                    clean_budget.run(["docker", "rm", "-f", self.container + "-validate"], timeout=3)
            self.started = False
            self.start_attempted = False
            self.validation_attempted = False
        if self.temp:
            self.temp.cleanup()
            self.temp = None


def sys_exc_info():
    import sys
    return sys.exc_info()


def run_session(report, budget, runtime, deployment, state, endpoint, credential,
                prefix, label, expected_exit=None, websites=False, dns=False):
    probe = SocksProbe(runtime, deployment, budget, state["image"], endpoint, credential, report.hidden)
    try:
        with probe:
            report.add(prefix + ".start", label, "ok", "Временный SOCKS-клиент запущен; VLESS подтверждается следующими запросами. Конфиги сервера не менялись.")
            report.attempt(prefix + ".exit_ip", label + ": контроль внешнего IPv4",
                           lambda: exit_ip_check(budget, probe.proxy, expected_exit))
            if websites:
                for number, url in enumerate((*RU_URLS, *FOREIGN_URLS), 1):
                    host = urlsplit(url).hostname
                    report.attempt(prefix + ".site." + str(number), label + ": " + host,
                                   lambda u=url: http_check(budget, u, probe.proxy))
                # Pin one Russian and one foreign destination while retaining URL/SNI.
                for group, url in (("ru", RU_URLS[0]), ("foreign", FOREIGN_URLS[0])):
                    host = urlsplit(url).hostname
                    try:
                        addresses = resolve_ipv4(budget, host)
                        report.add(prefix + ".dns." + group, "Системный DNS: " + host, "ok",
                                   "Получены IPv4-адреса для сравнения DNS/фиксированного IP.", answers=addresses)
                    except Exception as error:
                        report.add(prefix + ".dns." + group, "Системный DNS: " + host, "fail", str(error))
                        report.add(prefix + ".pinned." + group, label + ": фиксированный IP " + host,
                                   "skip", "Не удалось получить IPv4 для независимого сравнения.")
                        continue
                    report.attempt(prefix + ".pinned." + group, label + ": фиксированный IP " + host,
                                   lambda u=url, address=addresses[0]: http_check(budget, u, probe.proxy, address))
            if dns:
                report.attempt(prefix + ".doh.ru", "DoH Yandex через VLESS: ya.ru",
                               lambda: doh_check(budget, probe.proxy, "https://common.dot.dns.yandex.net/dns-query", "ya.ru"))
                report.attempt(prefix + ".doh.foreign", "DoH Cloudflare через VLESS: example.com",
                               lambda: doh_check(budget, probe.proxy, "https://1.1.1.1/dns-query", "example.com"))
    except BudgetExpired as error:
        report.add(prefix + ".start", label, "skip", str(error))
    except Exception as error:
        report.add(prefix + ".start", label, "fail", str(error))
    finally:
        if probe.logs:
            report.add(prefix + ".logs", label + ": журнал тестового клиента", "ok",
                       "Журнал клиента показывает его собственный outbound; выбор outbound на сервере по нему не доказывается.",
                       log_tail=probe.logs)
        if probe.cleanup_error:
            report.add(prefix + ".cleanup", "Удаление временного диагностического контейнера", "warn", probe.cleanup_error)


def compare_runtime(runtime, deployment, state):
    actual = read_json(Path(deployment.root) / "runtime" / "config.json")
    wanted = runtime.make_config(state)
    differences = sorted(key for key in set(actual) | set(wanted) if actual.get(key) != wanted.get(key))
    if differences:
        return {"status": "warn", "detail": "Runtime отличается от конфигурации, создаваемой state.json. Разделы: " + ", ".join(differences),
                "different_sections": differences}
    return {"status": "ok", "detail": "runtime/config.json соответствует сохранённому state.json."}


def compare_arm(state, expected):
    fields = ("host", "port", "sni", "public_key", "short_id", "uuid")
    mismatches = [field for field in fields if field in expected and state["armenia"].get(field) != expected[field]]
    return {"status": "fail" if mismatches else "ok",
            "detail": "Параметры зарубежного узла различаются: " + ", ".join(mismatches) if mismatches
                      else "Параметры зарубежного узла совпадают между серверами.",
            "different_fields": mismatches}


def diagnose(runtime, deployment, request):
    role = request.get("role", getattr(deployment, "role", "ru"))
    if role not in ("ru", "arm"):
        raise DiagnosticError("Некорректная роль диагностики.")
    budget = Budget(request.get("timeout_seconds", 170))
    report = Report(secret_values(request))
    summary = {"exit_ip": None, "country_routing_proven": False}
    state = None
    try:
        state = deployment.load_state()
        if not state:
            raise DiagnosticError("Узел не установлен: state.json отсутствует.")
        report.hidden.extend(secret_values(state))
        actual_path = Path(deployment.root) / "runtime" / "config.json"
        if actual_path.is_file() and not actual_path.is_symlink():
            with contextlib.suppress(Exception):
                report.hidden.extend(secret_values(read_json(actual_path)))
        report.add("state", "Сохранённая конфигурация", "ok", "state.json прочитан; изменений не внесено.")
        if (Path(deployment.root) / "pending").exists():
            report.add("state.pending", "Незавершённая установка", "warn",
                       "Обнаружен pending. Диагностика не выполняет откат или восстановление автоматически.")
    except Exception as error:
        report.add("state", "Сохранённая конфигурация", "fail", str(error))

    host_ip = report.attempt("host.exit_ip", "Прямой выход сервера в интернет",
                             lambda: exit_ip_check(budget))
    summary["exit_ip"] = host_ip.get("exit_ip")

    def system_dns():
        output = run_required(budget, ["getent", "ahostsv4", "api.ipify.org"], timeout=4)
        addresses = sorted(set(line.split()[0] for line in output.splitlines() if line.split()))
        if not addresses:
            raise DiagnosticError("getent не вернул IPv4-адресов.")
        return {"status": "ok", "detail": "Системный DNS разрешает api.ipify.org.", "answers": addresses[:8]}
    report.attempt("host.dns", "Системный DNS сервера", system_dns)

    if state:
        report.attempt("state.runtime", "Соответствие runtime и state.json",
                       lambda: compare_runtime(runtime, deployment, state))
        collect_docker_status(report, budget, deployment, state)
        target = state.get("sni")
        if target:
            report.attempt("reality.target", "Доступность REALITY target по TLS 1.3",
                           lambda: tls_target_check(budget, target))

        if role == "arm":
            for number, url in enumerate(FOREIGN_URLS, 1):
                report.attempt("direct.site." + str(number), "Прямой HTTPS зарубежного сервера: " + urlsplit(url).hostname,
                               lambda u=url: http_check(budget, u))

        image_available = report.attempt("docker.image", "Наличие закреплённого Docker-образа",
            lambda: run_required(budget, ["docker", "image", "inspect", "--format", "{{.Id}}", state["image"]], timeout=5))
        if image_available["status"] == "ok":
            if role == "arm":
                ru_probe = request.get("ru_probe")
                if isinstance(ru_probe, dict) and ru_probe.get("uuid"):
                    report.attempt("ru_public.tcp", "Российский VPN-порт извне",
                                   lambda: tcp_check(ru_probe["host"], int(ru_probe["port"])))
                    run_session(report, budget, runtime, deployment, state, ru_probe, ru_probe["uuid"],
                                "ru_public", "Российский VLESS-вход извне", summary["exit_ip"],
                                websites=False, dns=False)
                else:
                    report.add("ru_public.start", "Российский VLESS-вход извне", "skip",
                               "Не передан тестовый профиль российского входа.")
            else:
                expected = request.get("expected_arm") or {}
                if expected:
                    report.attempt("arm.credentials", "Согласованность зарубежного подключения",
                                   lambda: compare_arm(state, expected))
                else:
                    report.add("arm.credentials", "Согласованность зарубежного подключения", "skip",
                               "Не переданы текущие параметры зарубежного сервера для сравнения.")
                remote = state.get("armenia")
                if remote:
                    report.attempt("arm.tcp", "TCP-порт зарубежного сервера с российского",
                                   lambda: tcp_check(remote["host"], int(remote["port"])))
                    run_session(report, budget, runtime, deployment, state, remote, remote["uuid"],
                                "arm_hop", "VLESS Россия → зарубежный узел", expected.get("exit_ip"),
                                websites=False, dns=False)
                else:
                    report.add("arm_hop.start", "VLESS Россия → зарубежный узел", "fail", "В state.json нет зарубежного подключения.")
                users = state.get("users") or []
                if users:
                    endpoint = runtime.endpoint(state)
                    endpoint["host"] = "127.0.0.1"
                    run_session(report, budget, runtime, deployment, state, endpoint, users[0]["uuid"],
                                "full", "Полная установленная VLESS-цепочка", expected.get("exit_ip"),
                                websites=True, dns=True)
                else:
                    report.add("full.start", "Полная установленная VLESS-цепочка", "fail", "Нет пользователя для проверки входа.")
        else:
            report.add("traffic.start", "Проверка пользовательского трафика", "skip",
                       "Закреплённый образ отсутствует. Диагностика не скачивает и не устанавливает пакеты.")
    report.add("routing.country", "Проверка страны маршрута", "skip",
               "Домен .ru не доказывает российский маршрут. Полученный внешний IP и доступность сайтов проверены отдельно; "
               "выбор outbound установленного сервера недоступен без его подробного журнала/API.")
    if role == "ru":
        required_ids = ["arm_hop.exit_ip", "full.exit_ip", "full.pinned.ru", "full.pinned.foreign",
                        "full.doh.ru", "full.doh.foreign"] + ["full.site." + str(number) for number in range(1, 5)]
    else:
        required_ids = ["direct.site.1", "direct.site.2"]
        if request.get("ru_probe"):
            required_ids.append("ru_public.exit_ip")
    completed = {check["id"] for check in report.checks if check["status"] in ("ok", "warn", "fail")}
    missing = [check_id for check_id in required_ids if check_id not in completed]
    complete = not missing
    if missing:
        report.add("diagnostic.incomplete", "Полнота диагностики пользовательского трафика", "warn",
                   "Не все обязательные проверки выполнены: истёк лимит времени или недоступна предпосылка для теста.",
                   missing_checks=missing)
    counts = {status: sum(check["status"] == status for check in report.checks)
              for status in ("ok", "warn", "fail", "skip")}
    summary.update({"ok": complete and counts["fail"] == 0 and counts["warn"] == 0,
                    "complete": complete,
                    "counts": counts,
                    "website_checks": sum(".site." in check["id"] or ".pinned." in check["id"] for check in report.checks),
                    "website_successes": sum(check["status"] == "ok" and (".site." in check["id"] or ".pinned." in check["id"]) for check in report.checks)})
    return sanitize({"role": role, "checks": report.checks, "summary": summary}, report.hidden)
