#!/usr/bin/env bash
# Local prerequisites and help; sourced only by the root entry point.

vpn_show_help() {
    cat <<'HELP'
VPN Cascade — VLESS / REALITY через два VPS

Использование: bash vpn.sh [--config /путь/vpn.cfg] [--diagnose|--setup-geoip|--update-geoip] [--plain]
              bash vpn.sh --test [имя_теста ...]
              bash vpn.sh --build

Без параметров: меню ↑/↓, Enter — выбрать, Esc/Q — выйти.
  Установить / настроить VPN — оба VPS автоматически по SSH root, TCP/22.
  Создать пользователя — отдельный профиль на российском VPS.
  Проверить трафик — диагностика и отчёты без переустановки VPN.
  Автообновление GeoIP — ежедневный таймер на российском VPS.

--diagnose   Проверить трафик с сохранённым vpn.cfg и завершить работу.
--setup-geoip Включить ежедневный таймер обновления GeoIP (03:30–04:00 UTC).
--update-geoip Проверить обновление GeoIP сейчас; ошибка даёт ненулевой код.
--config     Использовать указанный JSON-файл параметров вместо ./vpn.cfg.
--plain      Простой вывод без анимации и меню со стрелками.
--test       Запустить локальные тесты; на VPS не подключается.
--build      Собрать dist/vpn-cascade.zip из исходников без конфигураций и паролей.
--help       Показать справку, ничего не устанавливая.

NO_COLOR=1 отключает цвета; VPN_PLAIN=1 включает простой режим.
VPN_PYTHON=/путь/python3 задаёт интерпретатор (Python 3.9+).
Нужна вся папка проекта. vpn.sh только подключает модули и запускает действие.
vpn.cfg, vpn.known_hosts, vpn-clients и vpn-diagnostics создаются рядом с vpn.cfg.
HELP
}

vpn_require_python() {
    if [[ -z "${VPN_PYTHON:-}" ]]; then
        VPN_PYTHON="$(command -v python3 || true)"
    fi
    if [[ -z "$VPN_PYTHON" ]] || ! command -v "$VPN_PYTHON" >/dev/null 2>&1; then
        printf '%s\n' 'Нужен Python 3.9 или новее. Установите Python 3 и повторите запуск.' >&2
        return 1
    fi
    "$VPN_PYTHON" -B -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || {
        printf '%s\n' 'Нужен Python 3.9 или новее.' >&2
        return 1
    }
}

vpn_ensure_local_runtime() {
    local vpn_missing=()
    if [[ -z "${VPN_PYTHON:-}" ]] && ! command -v python3 >/dev/null 2>&1; then
        vpn_missing+=(python3)
    fi
    command -v ssh >/dev/null 2>&1 || vpn_missing+=(openssh-client)
    if [[ ${#vpn_missing[@]} -gt 0 ]]; then
        if [[ "$(uname -s)" != Linux ]] || ! command -v apt-get >/dev/null 2>&1; then
            printf '%s\n' 'Нужны Python 3.9+ и OpenSSH. Установите недостающие программы и повторите запуск.' >&2
            return 1
        fi
        if [[ "$EUID" -eq 0 ]]; then
            apt-get update
            DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${vpn_missing[@]}"
        elif command -v sudo >/dev/null 2>&1; then
            sudo apt-get update
            sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${vpn_missing[@]}"
        else
            printf '%s\n' 'Для установки Python/OpenSSH нужны root или sudo.' >&2
            return 1
        fi
    fi
    vpn_require_python
}
