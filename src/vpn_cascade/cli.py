"""Argument parsing and interactive menu routing; no server logic lives here."""
import argparse
import os
from pathlib import Path
import shutil
import sys

from .config import controller_lock, load_config, prompt_config, user_name
from .diagnostics import diagnose_traffic
from .errors import SetupError
from .resources import read_resources
from .targets import selected_roles
from .ui import Console, UI
from .uninstall import uninstall_all
from .workflows import create_user, install_all, manage_geoip


def main(argv=None):
    parser = argparse.ArgumentParser(description="VPN: автоматическая установка двух VLESS/REALITY VPS по SSH root.")
    parser.add_argument("--launcher", required=True)
    parser.add_argument("--config", help="Путь vpn.cfg; по умолчанию рядом с vpn.sh")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--install", action="store_true", help="Установить / настроить VPN на выбранных серверах")
    actions.add_argument("--diagnose", action="store_true", help="Проверить трафик без установки и выйти")
    actions.add_argument("--setup-geoip", action="store_true", help="Включить ежедневное автообновление GeoIP на российском VPS")
    actions.add_argument("--update-geoip", action="store_true", help="Проверить обновление GeoIP на российском VPS сейчас")
    actions.add_argument("--uninstall", action="store_true", help="Полностью удалить VPN с выбранных сохранённых VPS")
    parser.add_argument("--server", choices=("arm", "ru", "all"),
                        help="Серверы для --install / --uninstall: arm, ru или all (по умолчанию all)")
    parser.add_argument("--yes", action="store_true", help="Пропустить подтверждение DELETE только вместе с --uninstall")
    parser.add_argument("--plain", action="store_true", help="Простой текстовый вывод без анимации и управления стрелками")
    args = parser.parse_args(argv)
    if args.yes and not args.uninstall:
        parser.error("--yes допускается только вместе с --uninstall")
    if args.server is not None and not (args.install or args.uninstall):
        parser.error("--server допускается только вместе с --install или --uninstall")
    target = args.server or "all"
    if args.plain:
        os.environ["VPN_PLAIN"] = "1"
    launcher = Path(args.launcher).resolve()
    config_path = Path(args.config).absolute() if args.config else launcher.parent / "vpn.cfg"
    if sys.version_info < (3, 9):
        raise SetupError("Нужен Python 3.9 или новее.")
    if not shutil.which("ssh"):
        raise SetupError("Не найден OpenSSH client.")
    resources = read_resources()
    if args.install:
        UI.banner()
        with controller_lock(config_path.parent / ".vpn-super.lock"):
            install_all(prompt_config(config_path, target=target), config_path, resources, target=target)
        return 0
    if args.diagnose or args.setup_geoip or args.update_geoip or args.uninstall:
        UI.banner()
        config = load_config(config_path)
        if config is None:
            raise SetupError("Не найден vpn.cfg с сохранёнными параметрами серверов.")
        with controller_lock(config_path.parent / ".vpn-super.lock"):
            if args.diagnose:
                report = diagnose_traffic(config, config_path, resources)
                return 1 if report["counts"]["fail"] or report.get("complete") is False else 0
            if args.uninstall:
                uninstall_all(config, config_path, resources, assume_yes=args.yes, target=target)
                return 0
            manage_geoip(config, config_path, resources, update=args.update_geoip)
        return 0
    while True:
        choice = UI.menu()
        if choice == "0":
            UI.info("До встречи.")
            return 0
        if choice not in ("1", "2", "3", "4", "5"):
            UI.warning("Выберите действие из меню.")
            continue
        try:
            if choice in ("1", "5"):
                target = UI.select_servers("install" if choice == "1" else "uninstall")
                if target is None:
                    continue
                selected_roles(target)
            with controller_lock(config_path.parent / ".vpn-super.lock"):
                if choice == "1":
                    install_all(prompt_config(config_path, target=target), config_path, resources, target=target)
                else:
                    config = load_config(config_path)
                    if config is None:
                        raise SetupError("Сначала выберите «Установить / настроить»: параметры серверов ещё не сохранены.")
                    if choice == "3":
                        diagnose_traffic(config, config_path, resources)
                    elif choice == "4":
                        manage_geoip(config, config_path, resources)
                    elif choice == "5":
                        uninstall_all(config, config_path, resources, target=target)
                    else:
                        name = user_name(UI.prompt("Имя нового пользователя").strip())
                        create_user(config, config_path, resources, name)
        except (SetupError, OSError, KeyError, ValueError) as error:
            Console(stream=sys.stderr).error("Ошибка: " + str(error))
            UI.detail("Сохранённые параметры остаются в vpn.cfg. После устранения причины повторите нужный пункт.")



def run(argv=None):
    """Entry-point boundary that restores readable errors and exit codes."""
    try:
        return main(argv)
    except (KeyboardInterrupt, EOFError):
        UI.warning("Операция остановлена. Проверьте результат перед повторным запуском.")
        return 130
    except (SetupError, OSError) as error:
        Console(stream=sys.stderr).error("Ошибка: " + str(error))
        return 1
