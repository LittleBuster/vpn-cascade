"""Private client exports and comparison with the active server profile."""
import json
import os
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .config import atomic_private, user_name
from .errors import SetupError
from .ui import UI


def save_profiles(config_path, result):
    folder = Path(config_path).parent / "vpn-clients"
    if folder.exists() and (folder.is_symlink() or not folder.is_dir() or folder.stat().st_uid != os.geteuid()):
        raise SetupError("Каталог vpn-clients должен принадлежать текущему пользователю, без symlink.")
    folder.mkdir(mode=0o700, exist_ok=True)
    folder.chmod(0o700)
    profiles = result.get("profiles")
    if not isinstance(profiles, list) or not profiles:
        raise SetupError("Сервер не вернул клиентские профили.")
    for profile in profiles:
        name = user_name(profile["name"])
        link = profile["link"]
        if not isinstance(link, str) or not link.startswith("vless://") or "\n" in link:
            raise SetupError("Получена неверная ссылка пользователя.")
        atomic_private(folder / (name + ".txt"), (link + "\n").encode())
        atomic_private(folder / (name + ".json"), (json.dumps(profile["config"], ensure_ascii=False, indent=2) + "\n").encode())
        UI.section("Пользователь: " + name)
        # A bare, unwrapped line remains easy to copy into a VPN client.
        UI.raw_line(link)
    UI.success("Профили сохранены: " + str(folder))



def inspect_local_profiles(config_path, context):
    folder = Path(config_path).parent / "vpn-clients"
    endpoint = context.get("endpoint", {})
    users = {item["name"]: item["uuid"] for item in context.get("users", [])}
    checks = []
    if folder.is_symlink() or not folder.is_dir() or not users:
        return [{"id": "local_profiles", "label": "Сохранённые клиентские профили",
                 "status": "skip", "detail": "Нет локальных профилей для сравнения с текущим сервером."}]
    for path in sorted(folder.glob("*.txt"))[:100]:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 16384:
            continue
        try:
            parsed = urlsplit(path.read_text(encoding="utf-8").strip())
            query = parse_qs(parsed.query)
            actual = {"host": parsed.hostname, "port": parsed.port, "uuid": parsed.username,
                      "sni": query.get("sni", [None])[0], "public_key": query.get("pbk", [None])[0],
                      "short_id": query.get("sid", [None])[0]}
            expected = {key: endpoint.get(key) for key in actual}
            expected["uuid"] = users.get(path.stem)
            transport_ok = (query.get("security", [None])[0] == "reality" and
                            query.get("type", ["tcp"])[0] in ("tcp", "raw") and
                            query.get("flow", [None])[0] in ("xtls-rprx-vision", "xtls-rprx-vision-udp443") and
                            query.get("encryption", ["none"])[0] == "none" and
                            query.get("fp", [endpoint.get("fingerprint", "chrome")])[0] == endpoint.get("fingerprint", "chrome") and
                            all(len(values) == 1 for values in query.values()))
            matches = parsed.scheme == "vless" and expected["uuid"] is not None and actual == expected and transport_ok
            checks.append({"id": "local_profile_" + path.stem, "label": "Профиль " + path.name,
                           "status": "ok" if matches else "fail",
                           "detail": "Соответствует текущему серверу." if matches else
                                     "Профиль устарел или отличается от сервера. «Создать пользователя» с прежним именем вернёт актуальную ссылку."})
        except (OSError, ValueError):
            checks.append({"id": "local_profile_" + path.stem, "label": "Профиль " + path.name,
                           "status": "fail", "detail": "Не удалось прочитать VLESS-ссылку."})
    return checks or [{"id": "local_profiles", "label": "Сохранённые клиентские профили",
                       "status": "skip", "detail": "В vpn-clients нет файлов .txt для сравнения."}]
