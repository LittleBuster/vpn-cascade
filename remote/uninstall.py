"""Remove this project's VPN resources without pruning a shared Docker host."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess


SYSTEMD_DIR = Path("/etc/systemd/system")
SCRATCH_ROOT = Path("/root/.vpn-super")
SERVICE = "vpn-cascade-geoip-update.service"
TIMER = "vpn-cascade-geoip-update.timer"
OFFICIAL_IMAGE = re.compile(r"ghcr\.io/xtls/xray-core(?:@sha256:[0-9a-f]{64}|:[A-Za-z0-9_.-]+)$")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}$")
CONTAINER_ID = re.compile(r"[0-9a-f]{12,64}$")
PROBE_NAME = re.compile(
    r"(?:vpn-super-probe-[0-9a-f]{12}|vless-uplink-test-[0-9a-f]{12}|"
    r"vpn-super-diag-[0-9a-f]{12}(?:-validate)?|"
    r"vpn-cascade-geoip-validate-[0-9a-f]{12}|vpn-geoip-seed-[0-9a-f]{24})$")


class UninstallError(Exception):
    pass


def run(arguments, timeout=120):
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["DOCKER_HOST"] = "unix:///var/run/docker.sock"
    for name in ("DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
        env.pop(name, None)
    try:
        return subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, timeout=timeout, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise UninstallError("Не завершилась команда " + arguments[0] + ".") from error


def checked(arguments, timeout=120):
    result = run(arguments, timeout=timeout)
    if result.returncode:
        raise UninstallError("Ошибка " + " ".join(arguments[:3]) + ":\n" + result.stdout[-3000:])
    return result.stdout.strip()


def missing(result):
    return any(message in result.stdout.lower() for message in
               ("no such", "not found", "not loaded", "does not exist", "could not be found"))


def ordinary_directory(path, required=False):
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        if required:
            raise UninstallError("Не найден каталог: " + str(path)) from None
        return False
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise UninstallError("Нужен обычный каталог текущего владельца, без symlink: " + str(path))
    return True


def ordinary_file(path):
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
        raise UninstallError("Нужен обычный файл текущего владельца, без symlink: " + str(path))
    return info


@contextlib.contextmanager
def installation_lock(root):
    ordinary_directory(root)
    root.mkdir(mode=0o700, exist_ok=True)
    ordinary_directory(root, required=True)
    lock = root / ".lock"
    if lock.exists() or lock.is_symlink():
        ordinary_file(lock)
    descriptor = os.open(str(lock), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise UninstallError("Установщик или обновление GeoIP уже работает. Повторите удаление позже.") from None
        yield
    finally:
        os.close(descriptor)


class Removal:
    def __init__(self, role, root, systemd_dir, scratch_root):
        self.role, self.root = role, root
        self.project = "vless-" + role
        self.systemd_dir, self.scratch_root = systemd_dir, scratch_root
        self.result = {"ok": True, "role": role, "removed": [], "protected": [], "warnings": []}
        self.systemctl = shutil.which("systemctl")
        self.docker = shutil.which("docker")
        self.ufw = shutil.which("ufw")
        self.unit_loaded = {}

    def unit_paths(self):
        return [self.systemd_dir / SERVICE, self.systemd_dir / TIMER]

    def stop_schedule(self):
        if self.role != "ru":
            return
        ordinary_directory(self.systemd_dir)
        for path in self.unit_paths():
            if path.exists() or path.is_symlink():
                ordinary_file(path)
        if not self.systemctl:
            if any(path.exists() for path in self.unit_paths()):
                raise UninstallError("Нет systemctl: нельзя безопасно остановить установленное обновление GeoIP.")
            return
        # Stop the updater before acquiring its lock; systemd waits while its
        # SIGTERM handler restores any interrupted database transaction.
        for name in (TIMER, SERVICE):
            state = run([self.systemctl, "show", "--property=LoadState", "--value", name], timeout=30)
            if state.returncode and not missing(state):
                raise UninstallError("Не удалось определить состояние systemd unit: " + name)
            loaded = state.returncode == 0 and state.stdout.strip() not in ("", "not-found")
            self.unit_loaded[name] = loaded
            if loaded:
                checked([self.systemctl, "stop", name], timeout=180)
        if (self.systemd_dir / TIMER).exists():
            checked([self.systemctl, "disable", TIMER], timeout=30)

    def remove_schedule(self):
        if self.role != "ru":
            return
        removed = False
        for path in self.unit_paths():
            if path.exists() or path.is_symlink():
                ordinary_file(path)
                path.unlink()
                self.result["removed"].append(str(path))
                removed = True
        link = self.systemd_dir / "timers.target.wants" / TIMER
        if link.exists() or link.is_symlink():
            info = link.lstat()
            target = Path(os.path.normpath(str(link.parent / os.readlink(link)))) if stat.S_ISLNK(info.st_mode) else None
            if info.st_uid != os.geteuid() or target != self.systemd_dir / TIMER:
                raise UninstallError("Неожиданная ссылка таймера systemd: " + str(link))
            link.unlink()
            self.result["removed"].append(str(link))
            removed = True
        if self.systemctl and (removed or any(self.unit_loaded.values())):
            checked([self.systemctl, "daemon-reload"], timeout=30)
            for name in (SERVICE, TIMER):
                result = run([self.systemctl, "reset-failed", name], timeout=30)
                if result.returncode and not missing(result):
                    raise UninstallError("Не удалось сбросить состояние systemd unit: " + name)

    def saved_image(self):
        state = self.root / "state.json"
        if not state.exists() and not state.is_symlink():
            return None
        try:
            if ordinary_file(state).st_size > 1024 * 1024:
                raise ValueError()
            content = json.loads(state.read_text(encoding="utf-8"))
            image = content.get("image") if isinstance(content, dict) else None
            if isinstance(image, str) and OFFICIAL_IMAGE.fullmatch(image):
                return image
        except (OSError, ValueError, UninstallError):
            pass
        self.result["warnings"].append("Образ из state.json не определён; поиск Xray ограничен контейнерами этого проекта.")
        return None

    def inspect_container(self, identifier):
        result = run([self.docker, "inspect", identifier], timeout=30)
        if result.returncode:
            if missing(result):
                return None
            raise UninstallError("Не удалось проверить контейнер " + identifier)
        try:
            records = json.loads(result.stdout)
            if not isinstance(records, list) or len(records) != 1 or not isinstance(records[0], dict):
                raise ValueError()
            return records[0]
        except (ValueError, TypeError):
            raise UninstallError("Docker вернул неверное описание контейнера.") from None

    def remove_containers(self):
        project_ids = set(checked([self.docker, "ps", "-a", "--filter",
                                  "label=com.docker.compose.project=" + self.project, "--format", "{{.ID}}"], timeout=30).split())
        if any(not CONTAINER_ID.fullmatch(identifier) for identifier in project_ids):
            raise UninstallError("Docker вернул неверные идентификаторы контейнеров.")
        candidates = set(project_ids)
        rows = checked([self.docker, "ps", "-a", "--format", "{{json .}}"], timeout=30)
        try:
            for line in rows.splitlines():
                record = json.loads(line)
                name = str(record.get("Names", "")).lstrip("/")
                identifier = str(record.get("ID", ""))
                if PROBE_NAME.fullmatch(name) and CONTAINER_ID.fullmatch(identifier):
                    candidates.add(identifier)
        except (ValueError, AttributeError):
            raise UninstallError("Docker вернул неверный список контейнеров.") from None
        images = set()
        for identifier in sorted(candidates):
            record = self.inspect_container(identifier)
            if record is None:
                continue
            config = record.get("Config") or {}
            labels = config.get("Labels") or {}
            name = str(record.get("Name", "")).lstrip("/")
            reference = config.get("Image", "")
            own_project = labels.get("com.docker.compose.project") == self.project
            own_probe = bool(PROBE_NAME.fullmatch(name) and isinstance(reference, str)
                             and OFFICIAL_IMAGE.fullmatch(reference))
            if not own_project and not own_probe:
                self.result["protected"].append("Контейнер " + name + ": принадлежность VPN не подтверждена.")
                continue
            if isinstance(reference, str) and OFFICIAL_IMAGE.fullmatch(reference):
                images.add(reference)
                image_id = record.get("Image", "")
                if isinstance(image_id, str) and IMAGE_ID.fullmatch(image_id):
                    images.add(image_id)
            checked([self.docker, "rm", "-f", "-v", identifier], timeout=60)
            self.result["removed"].append("Контейнер " + name)
        return images

    def remove_labelled_resources(self):
        for kind, field in (("network", "{{.ID}}"), ("volume", "{{.Name}}")):
            identifiers = checked([self.docker, kind, "ls", "--filter",
                                   "label=com.docker.compose.project=" + self.project, "--format", field], timeout=30).split()
            for identifier in identifiers:
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,255}", identifier):
                    raise UninstallError("Docker вернул неверный идентификатор ресурса.")
                result = run([self.docker, kind, "rm", identifier], timeout=60)
                if result.returncode:
                    if missing(result):
                        continue
                    if any(term in result.stdout.lower() for term in ("in use", "active endpoints", "being used")):
                        self.result["protected"].append(kind + " " + identifier + ": используется другими ресурсами.")
                        continue
                    raise UninstallError("Не удалось удалить " + kind + " " + identifier)
                self.result["removed"].append(kind + " " + identifier)

    def inspect_image(self, reference):
        result = run([self.docker, "image", "inspect", reference], timeout=30)
        if result.returncode:
            if missing(result):
                return None
            raise UninstallError("Не удалось проверить Docker-образ Xray.")
        try:
            records = json.loads(result.stdout)
            if not isinstance(records, list) or len(records) != 1 or not isinstance(records[0], dict):
                raise ValueError()
            return records[0]
        except (ValueError, TypeError):
            raise UninstallError("Docker вернул неверное описание образа.") from None

    def remove_images(self, references):
        handled = set()
        for reference in sorted(references):
            image = self.inspect_image(reference)
            if image is None:
                continue
            image_id = image.get("Id", "")
            if not isinstance(image_id, str) or not IMAGE_ID.fullmatch(image_id):
                raise UninstallError("Docker вернул неверный идентификатор образа.")
            if image_id in handled:
                continue
            handled.add(image_id)
            users = checked([self.docker, "ps", "-a", "--filter", "ancestor=" + image_id, "-q"], timeout=30)
            if users:
                self.result["protected"].append("Образ Xray " + image_id + ": используется другим контейнером.")
                continue
            aliases = set((image.get("RepoTags") or []) + (image.get("RepoDigests") or [])) - {"<none>:<none>"}
            own_aliases = sorted(alias for alias in aliases if isinstance(alias, str) and OFFICIAL_IMAGE.fullmatch(alias))
            foreign_aliases = aliases - set(own_aliases)
            if foreign_aliases:
                self.result["protected"].append("Образ " + image_id + ": сохранены сторонние теги.")
            targets = own_aliases or ([image_id] if not aliases else [])
            if not foreign_aliases and image_id not in targets:
                # Untag the version and digest first, then remove a remaining
                # dangling image object if Docker did not already delete it.
                targets.append(image_id)
            for target in targets:
                result = run([self.docker, "image", "rm", target], timeout=90)
                if result.returncode:
                    if missing(result):
                        continue
                    if any(term in result.stdout.lower() for term in ("in use", "being used", "used by", "referenced")):
                        self.result["protected"].append("Образ Xray " + target + ": удаление защищено Docker.")
                        break
                    raise UninstallError("Не удалось удалить Docker-образ Xray.")
                self.result["removed"].append("Образ Xray " + target)

    def remove_firewall(self):
        if not self.ufw:
            return
        pattern = re.compile(r"^\[\s*(\d+)\]\s+.*?#\s*vpn-super-" + self.role + r"\s*$")
        for _ in range(256):
            status = checked([self.ufw, "status", "numbered"], timeout=30)
            numbers = [int(match.group(1)) for line in status.splitlines()
                       for match in [pattern.fullmatch(line.strip())] if match]
            if numbers:
                number = max(numbers)
                checked([self.ufw, "--force", "delete", str(number)], timeout=30)
                self.result["removed"].append("Правило UFW vpn-super-" + self.role + " #" + str(number))
                continue
            if re.search(r"(?m)^Status:\s*inactive\s*$", status):
                # Inactive UFW does not show numbered rules. Parse its own
                # replayable output as argv, never as an executable shell line.
                added = checked([self.ufw, "show", "added"], timeout=30)
                removed_rule = False
                for line in added.splitlines():
                    try:
                        words = shlex.split(line)
                    except ValueError:
                        continue
                    if not words or words[0] != "ufw" or "comment" not in words:
                        continue
                    comment = words.index("comment")
                    if words[comment + 1:] != ["vpn-super-" + self.role]:
                        continue
                    arguments = words[1:]
                    if len(arguments) >= 3 and arguments[0] == "insert" and arguments[1].isdigit():
                        arguments = arguments[2:]
                    if not arguments or arguments[0] != "allow":
                        continue
                    checked([self.ufw, "--force", "delete", *arguments], timeout=30)
                    self.result["removed"].append("Правило UFW vpn-super-" + self.role)
                    removed_rule = True
                    break
                if removed_rule:
                    continue
            return
        raise UninstallError("Список правил UFW меняется во время удаления; повторите операцию.")

    def remove_scratch(self):
        if ordinary_directory(self.scratch_root):
            shutil.rmtree(self.scratch_root)
            self.result["removed"].append(str(self.scratch_root))

    def execute(self):
        ordinary_directory(self.root)
        ordinary_directory(self.scratch_root)
        self.stop_schedule()
        with installation_lock(self.root):
            image = self.saved_image()
            if self.docker:
                images = self.remove_containers()
                if image:
                    images.add(image)
                self.remove_labelled_resources()
                self.remove_images(images)
            elif any(path.name != ".lock" for path in self.root.iterdir()):
                raise UninstallError("Нет Docker CLI: нельзя подтвердить удаление контейнеров. Файлы VPN сохранены для повторной попытки.")
            self.remove_firewall()
            self.remove_schedule()
            # Keep the installation lock until every host operation is over.
            # A new installer can create its own lock only after root is gone.
            self.remove_scratch()
            ordinary_directory(self.root, required=True)
            shutil.rmtree(self.root)
            self.result["removed"].append(str(self.root))
        return self.result


def uninstall(role, root=None, systemd_dir=None, scratch_root=None):
    """Delete only resources belonging to one configured VPN server role."""
    if role not in ("ru", "arm"):
        raise UninstallError("Неизвестная роль удаления VPN.")
    root = Path("/opt/vless-" + role) if root is None else Path(root).absolute()
    if root.name != "vless-" + role:
        raise UninstallError("Неверный каталог установки для удаления VPN.")
    units = SYSTEMD_DIR if systemd_dir is None else Path(systemd_dir).absolute()
    scratch = SCRATCH_ROOT if scratch_root is None else Path(scratch_root).absolute()
    if scratch.name != ".vpn-super":
        raise UninstallError("Неверный каталог временных файлов для удаления VPN.")
    return Removal(role, root, units, scratch).execute()
