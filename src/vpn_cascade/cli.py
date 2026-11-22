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
from .ui import Console, UI
from .workflows import create_user, install_all


def main(argv=None):
    parser = argparse.ArgumentParser(description="VPN: автоматическая установка двух VLESS/REALITY VPS по SSH root.")
    parser.add_argument("--launcher", required=True)
    parser.add_argument("--config", help="Путь vpn.cfg; по умолчанию рядом с vpn.sh")
    parser.add_argument("--diagnose", action="store_true", help="Проверить трафик без установки и выйти")
    parser.add_argument("--plain", action="store_true", help="Простой текстовый вывод без анимации и управления стрелками")
    args = parser.parse_args(argv)
    if args.plain:
        os.environ["VPN_PLAIN"] = "1"
    launcher = Path(args.launcher).resolve()
    config_path = Path(args.config).absolute() if args.config else launcher.parent / "vpn.cfg"
    if sys.version_info < (3, 9):
        raise SetupError("Нужен Python 3.9 или новее.")
    if not shutil.which("ssh"):
        raise SetupError("Не найден OpenSSH client.")
    resources = read_resources()
    if args.diagnose:
        UI.banner()
        config = load_config(config_path)
        if config is None:
            raise SetupError("Не найден vpn.cfg с сохранёнными параметрами серверов.")
        with controller_lock(config_path.parent / ".vpn-super.lock"):
            report = diagnose_traffic(config, config_path, resources)
        return 1 if report["counts"]["fail"] or report.get("complete") is False else 0
    while True:
        choice = UI.menu()
        if choice == "0":
            UI.info("До встречи.")
            return 0
        if choice not in ("1", "2", "3"):
            UI.warning("Выберите действие из меню.")
            continue
        try:
            with controller_lock(config_path.parent / ".vpn-super.lock"):
                if choice == "1":
                    install_all(prompt_config(config_path), config_path, resources)
                else:
                    config = load_config(config_path)
                    if config is None:
                        raise SetupError("Сначала выберите «Установить / настроить»: параметры серверов ещё не сохранены.")
                    if choice == "3":
                        diagnose_traffic(config, config_path, resources)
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
        UI.warning("Остановлено. Сохранённые ключи и пользователи не удаляются.")
        return 130
    except (SetupError, OSError) as error:
        Console(stream=sys.stderr).error("Ошибка: " + str(error))
        return 1
