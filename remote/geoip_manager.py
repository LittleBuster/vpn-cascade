"""Enable the RU server's GeoIP maintenance timer without changing VPN identity."""
import copy
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile


SERVICE = "vpn-cascade-geoip-update.service"
TIMER = "vpn-cascade-geoip-update.timer"
SYSTEMD_DIR = Path("/etc/systemd/system")
ASSET_LOCATION = "/usr/local/share/xray"
MAX_ASSET_BYTES = 128 * 1024 * 1024
MAX_UPDATER_BYTES = 2 * 1024 * 1024
SCHEDULE = "Ежедневно 03:30–04:00 UTC"


def _ordinary_file(runtime, path, limit, label):
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise runtime.SetupError("Не найден " + label + ": " + str(path)) from None
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or not 0 < info.st_size <= limit):
        raise runtime.SetupError("Нужен обычный непустой файл текущего пользователя: " + label)
    return path


def _private_directory(runtime, path):
    path = Path(path)
    if path.is_symlink():
        raise runtime.SetupError("Каталог не должен быть символической ссылкой: " + str(path))
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise runtime.SetupError("Небезопасный каталог: " + str(path))
    path.chmod(0o700)
    return path


def _existing_ru(runtime, deployment):
    if deployment.role != "ru":
        raise runtime.SetupError("Автообновление GeoIP настраивается на российском VPS.")
    state = deployment.load_state()
    if not isinstance(state, dict) or state.get("role") != "ru":
        raise runtime.SetupError("Сначала установите российский узел VPN.")
    image = state.get("image", "")
    if not re.fullmatch(r"ghcr\.io/xtls/xray-core@sha256:[0-9a-f]{64}", image):
        raise runtime.SetupError("Для GeoIP нужен сохранённый официальный образ Xray с digest.")
    return state


def _seed_assets(runtime, deployment, state):
    """Copy only missing assets from the already pinned image, without pulling."""
    assets = _private_directory(runtime, deployment.root / "assets")
    missing = []
    for name in ("geoip.dat", "geosite.dat"):
        path = assets / name
        if path.exists() or path.is_symlink():
            _ordinary_file(runtime, path, MAX_ASSET_BYTES, name)
        else:
            missing.append(name)
    if not missing:
        return False
    name = "vpn-geoip-seed-" + secrets.token_hex(12)
    created = False
    try:
        runtime.run_command([
            "docker", "create", "--name", name, "--pull=never", "--network=none",
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true", state["image"],
        ])
        created = True
        # Stage every missing file first. A failed second copy must not leave a
        # partially committed replacement or touch previously managed assets.
        with tempfile.TemporaryDirectory(prefix=".geoip-seed-", dir=str(deployment.root)) as temporary:
            directory = Path(temporary)
            for filename in missing:
                destination = directory / filename
                runtime.run_command(["docker", "cp", name + ":" + ASSET_LOCATION + "/" + filename,
                                     str(destination)])
                _ordinary_file(runtime, destination, MAX_ASSET_BYTES, filename)
            for filename in missing:
                runtime.atomic_write(assets / filename, (directory / filename).read_bytes(), 0o600)
        return True
    finally:
        if created:
            runtime.run_command(["docker", "rm", "-f", name], timeout=30)


def _systemd_quote(runtime, value):
    value = str(value)
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise runtime.SetupError("Некорректный путь для systemd unit.")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'


def _unit_files(runtime, root, updater):
    root_arg = _systemd_quote(runtime, root)
    updater_arg = _systemd_quote(runtime, updater)
    service = """[Unit]
Description=VPN Cascade: verified GeoIP update
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
User=root
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
TimeoutStartSec=900
ExecStart=/usr/bin/python3 {updater} --root {root}
""".format(updater=updater_arg, root=root_arg)
    timer = """[Unit]
Description=VPN Cascade: daily GeoIP update schedule

[Timer]
OnCalendar=*-*-* 03:30:00 UTC
RandomizedDelaySec=30m
AccuracySec=1m
Persistent=true
Unit={service}

[Install]
WantedBy=timers.target
""".format(service=SERVICE)
    return service.encode("utf-8"), timer.encode("utf-8")


def configure(runtime, deployment, updater_source):
    """Migrate to managed assets, enable the timer and try the first update.

    The initial download runs after releasing the deployment lock. A transient
    upstream error keeps the seeded working database and the enabled timer.
    """
    # Deployment.locked() may recover an interrupted installation. Reject an
    # unrelated node before entering it, so an ARM request remains read-only.
    if deployment.role != "ru":
        raise runtime.SetupError("Автообновление GeoIP настраивается на российском VPS.")
    source = _ordinary_file(runtime, updater_source, MAX_UPDATER_BYTES, "исходник обновления GeoIP")
    updater_bytes = source.read_bytes()
    try:
        compile(updater_bytes, str(source), "exec")
    except (SyntaxError, ValueError):
        raise runtime.SetupError("Повреждён исходник обновления GeoIP.") from None
    migrated = False
    with deployment.locked():
        state = _existing_ru(runtime, deployment)
        if (deployment.root / "geoip-pending").exists() or (deployment.root / "geoip-pending").is_symlink():
            raise runtime.SetupError("Незавершённое обновление GeoIP: сначала запустите " + SERVICE)
        seeded = _seed_assets(runtime, deployment, state)
        maintenance = _private_directory(runtime, deployment.root / "maintenance")
        updater = maintenance / "geoip_update.py"
        if updater.exists() or updater.is_symlink():
            _ordinary_file(runtime, updater, MAX_UPDATER_BYTES, "установленный updater GeoIP")
        runtime.atomic_write(updater, updater_bytes, 0o700)
        if state.get("geoip_updates") is not True or seeded:
            updated = copy.deepcopy(state)
            updated["geoip_updates"] = True
            deployment.apply_state(updated)
            migrated = True
        if SYSTEMD_DIR.is_symlink() or not SYSTEMD_DIR.is_dir():
            raise runtime.SetupError("Не найден обычный каталог systemd units.")
        service, timer = _unit_files(runtime, deployment.root, updater)
        for filename, content in ((SERVICE, service), (TIMER, timer)):
            destination = SYSTEMD_DIR / filename
            if destination.is_symlink():
                raise runtime.SetupError("Unit systemd не должен быть символической ссылкой: " + filename)
            runtime.atomic_write(destination, content, 0o644)
        runtime.run_command(["systemctl", "daemon-reload"], timeout=30)
        runtime.run_command(["systemctl", "enable", "--now", TIMER], timeout=60)
    result = {"enabled": True, "service": SERVICE, "timer": TIMER, "migrated": migrated,
              "schedule": SCHEDULE, "initial_update_status": "ok",
              "initial_update_detail": "Сервис обновления завершил первую проверку."}
    try:
        run_update(runtime, deployment)
    except (runtime.SetupError, OSError) as error:
        pending = deployment.root / "geoip-pending"
        if pending.exists() or pending.is_symlink():
            raise runtime.SetupError(
                "Критическая ошибка обновления GeoIP: восстановление не завершено; "
                "нельзя подтвердить работу Xray. Журнал сохранён в " + str(pending)
                + ". Выполните восстановление через " + SERVICE
                + "; подробности: journalctl -u " + SERVICE) from error
        result["initial_update_status"] = "warn"
        result["initial_update_detail"] = (
            "Первое обновление не выполнено. Рабочая база сохранена, таймер включён; "
            "подробности: journalctl -u " + SERVICE)
    return result


def run_update(runtime, deployment):
    """Run the already installed service without holding the deployment lock."""
    state = _existing_ru(runtime, deployment)
    if state.get("geoip_updates") is not True:
        raise runtime.SetupError("Сначала включите автообновление GeoIP.")
    _ordinary_file(runtime, deployment.root / "maintenance/geoip_update.py", MAX_UPDATER_BYTES,
                   "установленный updater GeoIP")
    runtime.run_command(["systemctl", "start", SERVICE], timeout=960)
    return {"status": "ok", "service": SERVICE,
            "detail": "Проверка обновления GeoIP завершена. Если база не изменилась, Xray не перезапускается."}
