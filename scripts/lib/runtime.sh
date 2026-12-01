#!/usr/bin/env bash
# Local prerequisites and help; sourced only by the root entry point.

vpn_show_help() {
    cat <<'HELP'
VPN Cascade — VLESS / REALITY через два VPS

Использование: bash vpn.sh [--config /путь/vpn.cfg] [--diagnose|--setup-geoip|--update-geoip] [--plain]
              bash vpn.sh [--config /путь/vpn.cfg] --uninstall [--yes]
              bash vpn.sh --test [имя_теста ...]
              bash vpn.sh --build

Без параметров: меню ↑/↓, Enter — выбрать, Esc/Q — выйти.
  Установить / настроить VPN — оба VPS автоматически по SSH root, TCP/22.
    Зарубежный: IPv4, пароль root, маска REALITY [www.microsoft.com].
    Российский: IPv4 / DNS-имя, пароль root, маска REALITY [ya.ru].
    Enter сохраняет предложенные значения; маски узлов независимы.
  Создать пользователя — отдельный профиль на российском VPS.
  Проверить трафик — диагностика и отчёты без переустановки VPN.
  Автообновление GeoIP — ежедневный таймер на российском VPS.
  Удалить VPN с обоих серверов — очистка VPN и ключей после ввода DELETE.

--diagnose   Проверить трафик с сохранённым vpn.cfg и завершить работу.
--setup-geoip Включить ежедневный таймер обновления GeoIP (03:30–04:00 UTC).
--update-geoip Проверить обновление GeoIP сейчас; ошибка даёт ненулевой код.
--uninstall  Удалить VPN с обоих адресов vpn.cfg; требует подтверждение DELETE.
--yes        Только с --uninstall: не спрашивать DELETE (для автоматизации).
--config     Использовать указанный JSON-файл параметров вместо ./vpn.cfg.
--plain      Простой вывод без анимации и меню со стрелками.
--test       Запустить локальные тесты; на VPS не подключается.
--build      Собрать dist/vpn-cascade.zip из исходников без конфигураций и паролей.
--help       Показать справку, ничего не устанавливая.

NO_COLOR=1 отключает цвета; VPN_PLAIN=1 включает простой режим.
VPN_PYTHON=/путь/python3 задаёт интерпретатор (Python 3.9+).
Нужна вся папка проекта. vpn.sh только подключает модули и запускает действие.
vpn.cfg, vpn.known_hosts, vpn-clients и vpn-diagnostics создаются рядом с vpn.cfg.
DNS-имя российского VPS: A-запись на его публичный IPv4, режим DNS only.
Адрес входа и домен маскировки — разные настройки; зарубежному VPS свой домен не нужен.
Удаление убирает серверные ключи, пользователей и backups; локальный vpn.cfg сохраняется.
Общий Docker, Python и посторонние приложения при удалении VPN сохраняются.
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
