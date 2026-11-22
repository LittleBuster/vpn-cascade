#!/usr/bin/env python3
"""Update the installed Russian Xray GeoIP database with validation and rollback.

The systemd service runs this file independently of the user's computer. Only
GeoIP assets and their update journal change; VPN identities and configuration
are never rewritten. Downloads use the same Full ruleset as the official image.
"""
import argparse
import contextlib
import datetime
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote, urlsplit
import urllib.error
import urllib.request
import zlib


SOURCE = "XTLS/Xray-rules-dat"
LATEST_URL = "https://api.github.com/repos/" + SOURCE + "/releases/latest"
MAX_METADATA = 1024 * 1024
MAX_COMPRESSED = 64 * 1024 * 1024
MAX_UNCOMPRESSED = 128 * 1024 * 1024
MAX_ASSET = 256 * 1024 * 1024
DOWNLOAD_SECONDS = 240
CHUNK = 256 * 1024


class UpdateError(Exception):
    pass


class UpdateInterrupted(UpdateError):
    pass


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def sync_directory(path):
    descriptor = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def require_regular(path):
    path = Path(path)
    try:
        information = path.lstat()
    except OSError as error:
        raise UpdateError("Не найден файл: " + str(path)) from error
    if not stat.S_ISREG(information.st_mode) or information.st_uid != os.geteuid():
        raise UpdateError("Нужен обычный файл текущего владельца, без symlink: " + str(path))
    return information


def atomic_write(path, content):
    path = Path(path)
    if path.exists() or path.is_symlink():
        require_regular(path)
    descriptor, temporary = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)


def atomic_json(path, value):
    atomic_write(path, (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode())


def read_json(path):
    information = require_regular(path)
    if information.st_size > MAX_METADATA:
        raise UpdateError("Слишком большой JSON-файл: " + str(path))
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (ValueError, OSError) as error:
        raise UpdateError("Не удалось прочитать JSON: " + str(path)) from error
    if not isinstance(data, dict):
        raise UpdateError("В JSON ожидается объект: " + str(path))
    return data


def file_sha256(path, limit=MAX_ASSET):
    information = require_regular(path)
    if information.st_size > limit:
        raise UpdateError("Слишком большой файл базы: " + str(path))
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_copy(source, destination, limit=MAX_ASSET):
    source, destination = Path(source), Path(destination)
    if require_regular(source).st_size > limit:
        raise UpdateError("Слишком большой файл резервной копии.")
    if destination.exists() or destination.is_symlink():
        require_regular(destination)
    descriptor, temporary = tempfile.mkstemp(prefix="." + destination.name + ".", dir=str(destination.parent))
    try:
        os.fchmod(descriptor, 0o600)
        total = 0
        with os.fdopen(descriptor, "wb") as target, source.open("rb") as origin:
            for chunk in iter(lambda: origin.read(CHUNK), b""):
                total += len(chunk)
                if total > limit:
                    raise UpdateError("Слишком большой файл резервной копии.")
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, destination)
        sync_directory(destination.parent)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)


class HTTPSOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        if urlsplit(new_url).scheme != "https":
            raise UpdateError("Источник GeoIP перенаправил загрузку с HTTPS на другой протокол.")
        return super().redirect_request(request, fp, code, message, headers, new_url)


def fetch(url, target, limit, deadline):
    """Copy one HTTPS response to a file-like target, enforcing a total limit."""
    if urlsplit(url).scheme != "https":
        raise UpdateError("Для загрузки GeoIP разрешён только HTTPS.")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise UpdateError("Истекло общее время загрузки GeoIP.")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), HTTPSOnlyRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    request = urllib.request.Request(url, headers={
        "User-Agent": "vpn-cascade-geoip-updater",
        "Accept": "application/vnd.github+json" if url == LATEST_URL else "application/octet-stream"})
    total = 0
    try:
        with opener.open(request, timeout=min(30, remaining)) as response:
            if urlsplit(response.geturl()).scheme != "https":
                raise UpdateError("Конечный адрес загрузки не использует HTTPS.")
            length = response.headers.get("Content-Length")
            if length and int(length) > limit:
                raise UpdateError("Файл GeoIP превышает допустимый размер загрузки.")
            while True:
                if time.monotonic() >= deadline:
                    raise UpdateError("Истекло общее время загрузки GeoIP.")
                chunk = response.read(min(CHUNK, limit - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise UpdateError("Файл GeoIP превышает допустимый размер загрузки.")
                target.write(chunk)
    except (OSError, ValueError, urllib.error.URLError) as error:
        raise UpdateError("Не удалось скачать GeoIP по HTTPS: " + str(error)) from error
    if total == 0:
        raise UpdateError("Источник GeoIP вернул пустой файл.")


def parse_checksum(data, filename="geoip-full.dat"):
    try:
        text = data.decode("ascii").strip()
    except (UnicodeError, AttributeError) as error:
        raise UpdateError("Неверный формат контрольной суммы GeoIP.") from error
    match = re.fullmatch(r"([a-fA-F0-9]{64}) [ *]" + re.escape(filename), text)
    if not match:
        raise UpdateError("Неверный формат контрольной суммы GeoIP.")
    return match.group(1).lower()


def decompress_gzip(source, destination, expected_sha256, max_bytes=MAX_UNCOMPRESSED):
    if not re.fullmatch(r"[a-f0-9]{64}", expected_sha256):
        raise UpdateError("Неверная контрольная сумма GeoIP.")
    digest, total = hashlib.sha256(), 0
    try:
        with gzip.open(source, "rb") as origin, Path(destination).open("wb") as target:
            for chunk in iter(lambda: origin.read(CHUNK), b""):
                total += len(chunk)
                if total > max_bytes:
                    raise UpdateError("Распакованная GeoIP превышает допустимый размер.")
                digest.update(chunk)
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
        if not total or digest.hexdigest() != expected_sha256:
            raise UpdateError("Не совпадает SHA-256 распакованной GeoIP.")
        Path(destination).chmod(0o600)
    except (OSError, EOFError, zlib.error, UpdateError) as error:
        with contextlib.suppress(FileNotFoundError):
            Path(destination).unlink()
        if isinstance(error, UpdateError):
            raise
        raise UpdateError("Повреждён gzip-файл GeoIP.") from error


def download_candidate(destination):
    """Resolve latest once; fetch data and both hashes from the selected tag."""
    deadline = time.monotonic() + DOWNLOAD_SECONDS
    metadata = io.BytesIO()
    fetch(LATEST_URL, metadata, MAX_METADATA, deadline)
    try:
        release = json.loads(metadata.getvalue())
    except (ValueError, TypeError) as error:
        raise UpdateError("GitHub не вернул ожидаемое описание выпуска GeoIP.") from error
    if not isinstance(release, dict) or not isinstance(release.get("assets"), list):
        raise UpdateError("GitHub не вернул ожидаемое описание выпуска GeoIP.")
    tag = release.get("tag_name")
    if any(not isinstance(item, dict) or not isinstance(item.get("name"), str)
           for item in release["assets"]):
        raise UpdateError("GitHub не вернул ожидаемый список файлов GeoIP.")
    assets = {item["name"] for item in release["assets"]}
    if (not isinstance(tag, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", tag)
            or release.get("draft") or release.get("prerelease")):
        raise UpdateError("Неверный выпуск GeoIP.")
    required = {"geoip-full.dat.gz", "geoip-full.dat.sha256sum", "geoip-full.dat.gz.sha256sum"}
    if not required.issubset(assets):
        raise UpdateError("В выпуске отсутствуют Full GeoIP и её контрольная сумма.")
    base = "https://github.com/" + SOURCE + "/releases/download/" + quote(tag, safe="") + "/"
    checksum = io.BytesIO()
    fetch(base + "geoip-full.dat.sha256sum", checksum, 4096, deadline)
    digest = parse_checksum(checksum.getvalue())
    gzip_checksum = io.BytesIO()
    fetch(base + "geoip-full.dat.gz.sha256sum", gzip_checksum, 4096, deadline)
    compressed_digest = parse_checksum(gzip_checksum.getvalue(), "geoip-full.dat.gz")
    with tempfile.TemporaryDirectory(prefix=".geoip-download-", dir=str(Path(destination).parent)) as temporary:
        compressed = Path(temporary) / "geoip-full.dat.gz"
        with compressed.open("wb") as stream:
            fetch(base + "geoip-full.dat.gz", stream, MAX_COMPRESSED, deadline)
        if file_sha256(compressed, MAX_COMPRESSED) != compressed_digest:
            raise UpdateError("Не совпадает SHA-256 gzip-файла GeoIP.")
        decompress_gzip(compressed, destination, digest)
    return {"release": tag, "sha256": digest}


def secret_values(value):
    hidden = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower().replace("_", "") in ("privatekey", "publickey", "uuid", "shortid", "password", "id"):
                if isinstance(item, str) and item:
                    hidden.append(item)
            hidden.extend(secret_values(item))
    elif isinstance(value, list):
        for item in value:
            hidden.extend(secret_values(item))
    return hidden


class Updater:
    def __init__(self, root=Path("/opt/vless-ru"), downloader=None):
        self.root = Path(root).absolute()
        self.assets = self.root / "assets"
        self.active = self.assets / "geoip.dat"
        self.metadata = self.root / "geoip-update.json"
        self.pending = self.root / "geoip-pending"
        self.downloader = download_candidate if downloader is None else downloader
        self.hidden = []

    @contextlib.contextmanager
    def locked(self):
        for folder in (self.root, self.assets):
            if folder.is_symlink() or not folder.is_dir() or folder.stat().st_uid != os.geteuid():
                raise UpdateError("Небезопасный или отсутствующий каталог установки: " + str(folder))
        lock = self.root / ".lock"
        if lock.exists() or lock.is_symlink():
            require_regular(lock)
        descriptor = os.open(str(lock), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise UpdateError("Установщик или другой GeoIP updater уже работает.") from None
            if (self.root / "pending").exists() or (self.root / "pending").is_symlink():
                raise UpdateError("Не завершено изменение VPN: сначала восстановите установку (pending).")
            yield
        finally:
            os.close(descriptor)

    def load_state(self):
        state = read_json(self.root / "state.json")
        if state.get("version") != 1 or state.get("role") != "ru" or state.get("geoip_updates") is not True:
            raise UpdateError("Автообновление GeoIP не настроено для российского узла.")
        if not re.fullmatch(r"ghcr\.io/xtls/xray-core@sha256:[a-f0-9]{64}", str(state.get("image", ""))):
            raise UpdateError("Нужен установленный Xray, закреплённый по digest.")
        require_regular(self.root / "runtime/config.json")
        require_regular(self.root / "compose.yaml")
        self.hidden = secret_values(state)
        return state

    def command(self, arguments, timeout=120):
        env = os.environ.copy()
        env["DOCKER_HOST"] = "unix:///var/run/docker.sock"
        for name in ("DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
            env.pop(name, None)
        try:
            result = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, timeout=timeout, check=False, env=env)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise UpdateError("Не завершилась команда " + arguments[0] + ".") from error
        if result.returncode:
            detail = result.stdout[-4000:]
            for value in sorted(self.hidden, key=len, reverse=True):
                detail = detail.replace(value, "[скрыто]")
            raise UpdateError("Ошибка " + arguments[0] + ":\n" + detail)
        return result.stdout.strip()

    def validate_candidate(self, candidate_assets, state):
        name = "vpn-cascade-geoip-validate-" + secrets.token_hex(6)
        try:
            self.command([
                "docker", "run", "--rm", "--pull=never", "--name", name,
                "--network=none", "--read-only", "--user=0:0", "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--env", "XRAY_LOCATION_ASSET=/usr/local/share/xray",
                "--mount", "type=bind,src={},dst=/usr/local/etc/xray,readonly".format(self.root / "runtime"),
                "--mount", "type=bind,src={},dst=/usr/local/share/xray,readonly".format(candidate_assets),
                state["image"], "run", "-test", "-config", "/usr/local/etc/xray/config.json",
            ])
        finally:
            # Killing a timed-out docker CLI does not stop its daemon-side
            # container. A bounded forced removal also covers that path.
            try:
                self.command(["docker", "rm", "-f", name], timeout=15)
            except (UpdateError, OSError) as error:
                if "no such container" not in str(error).lower():
                    print("Предупреждение: не удалось подтвердить удаление тестового контейнера "
                          + name + ".", file=sys.stderr, flush=True)

    def compose(self, *arguments):
        return self.command(["docker", "compose", "--project-directory", str(self.root),
                             "-p", "vless-ru", "-f", str(self.root / "compose.yaml"), *arguments])

    def activate(self):
        self.compose("restart", "xray")
        container = self.compose("ps", "-a", "-q", "xray")
        if not container or "\n" in container:
            raise UpdateError("Не найден единственный контейнер Xray после перезапуска.")
        baseline = None
        for _ in range(3):
            time.sleep(1)
            status = self.command(["docker", "inspect", "--format",
                                   "{{.State.Status}} {{.RestartCount}}", container], timeout=20)
            parts = status.split()
            if len(parts) != 2 or parts[0] != "running" or not parts[1].isdigit():
                raise UpdateError("После обновления GeoIP Xray не запустился устойчиво.")
            if baseline is None:
                baseline = parts[1]
            elif parts[1] != baseline:
                raise UpdateError("После обновления GeoIP Xray перезапускается.")

    def recover_pending(self):
        """A durable prepared journal always means restore the previous database."""
        if not self.pending.exists() and not self.pending.is_symlink():
            return False
        if (self.pending.is_symlink() or not self.pending.is_dir()
                or self.pending.stat().st_uid != os.geteuid()):
            raise UpdateError("Небезопасный журнал geoip-pending.")
        manifest_path = self.pending / "manifest.json"
        if not manifest_path.exists():
            shutil.rmtree(self.pending)
            sync_directory(self.root)
            return False
        manifest = read_json(manifest_path)
        if (manifest.get("version") != 1 or manifest.get("phase") not in ("prepared", "committed")
                or not isinstance(manifest.get("had_metadata"), bool)
                or not re.fullmatch(r"[a-f0-9]{64}", str(manifest.get("previous_sha256", "")))):
            raise UpdateError("Неизвестный формат журнала geoip-pending.")
        if manifest["phase"] == "prepared":
            backup = self.pending / "geoip.dat"
            if file_sha256(backup, MAX_UNCOMPRESSED) != manifest.get("previous_sha256"):
                raise UpdateError("Повреждена резервная GeoIP; журнал оставлен для восстановления.")
            atomic_copy(backup, self.active, MAX_UNCOMPRESSED)
            if manifest.get("had_metadata") is True:
                atomic_copy(self.pending / "metadata.json", self.metadata, MAX_METADATA)
            elif self.metadata.exists() or self.metadata.is_symlink():
                require_regular(self.metadata)
                self.metadata.unlink()
                sync_directory(self.root)
            self.activate()
        shutil.rmtree(self.pending)
        sync_directory(self.root)
        return manifest["phase"] == "prepared"

    def update(self):
        with self.locked():
            state = self.load_state()
            self.recover_pending()
            old_sha = file_sha256(self.active, MAX_UNCOMPRESSED)
            previous_metadata = read_json(self.metadata) if self.metadata.exists() else {}
            with tempfile.TemporaryDirectory(prefix=".geoip-candidate-", dir=str(self.root)) as temporary:
                candidate_assets = Path(temporary)
                geosite = self.assets / "geosite.dat"
                if geosite.exists() or geosite.is_symlink():
                    require_regular(geosite)
                    os.link(geosite, candidate_assets / "geosite.dat")
                candidate = candidate_assets / "geoip.dat"
                release = self.downloader(candidate)
                new_sha = file_sha256(candidate, MAX_UNCOMPRESSED)
                if (not isinstance(release, dict) or new_sha != release.get("sha256") or
                        not isinstance(release.get("release"), str)):
                    raise UpdateError("Не совпадает контрольная сумма кандидата GeoIP.")
                checked_at = utc_now()
                metadata = {"version": 1, "source": SOURCE, "release": release["release"],
                            "sha256": new_sha, "checked_at": checked_at,
                            "updated_at": previous_metadata.get("updated_at")}
                if new_sha == old_sha:
                    metadata["status"] = "unchanged"
                    atomic_json(self.metadata, metadata)
                    return metadata
                self.validate_candidate(candidate_assets, state)
                self.pending.mkdir(mode=0o700)
                atomic_copy(self.active, self.pending / "geoip.dat", MAX_UNCOMPRESSED)
                had_metadata = self.metadata.exists()
                if had_metadata:
                    atomic_copy(self.metadata, self.pending / "metadata.json", MAX_METADATA)
                manifest = {"version": 1, "phase": "prepared", "previous_sha256": old_sha,
                            "had_metadata": had_metadata}
                atomic_json(self.pending / "manifest.json", manifest)
                sync_directory(self.root)
                try:
                    atomic_copy(candidate, self.active, MAX_UNCOMPRESSED)
                    self.activate()
                    metadata.update(status="updated", updated_at=checked_at)
                    atomic_json(self.metadata, metadata)
                    atomic_copy(self.pending / "geoip.dat", self.assets / "geoip.previous.dat", MAX_UNCOMPRESSED)
                except BaseException as error:
                    try:
                        self.recover_pending()
                    except BaseException as rollback_error:
                        raise UpdateError("Обновление GeoIP не применено; автоматический откат не завершён. "
                                          "Сохранён журнал geoip-pending; требуется восстановление сервиса.") from rollback_error
                    raise UpdateError("Обновление GeoIP отменено: предыдущая база и работа Xray восстановлены. "
                                      + str(error)) from error
                # Mark the transaction committed only after all live files and
                # the previous database are durable. Failure to persist this
                # marker leaves a recoverable journal, not a false rollback.
                manifest["phase"] = "committed"
                atomic_json(self.pending / "manifest.json", manifest)
                shutil.rmtree(self.pending)
                sync_directory(self.root)
                return metadata

    def status(self):
        """Read-only status suitable for maintenance diagnostics."""
        state = read_json(self.root / "state.json")
        metadata = read_json(self.metadata) if self.metadata.exists() else {}
        allowed = ("source", "release", "sha256", "checked_at", "updated_at", "status")
        result = {key: metadata.get(key) for key in allowed if key in metadata}
        result["enabled"] = state.get("geoip_updates") is True and state.get("role") == "ru"
        result["pending"] = self.pending.exists()
        if self.active.exists():
            result["active_sha256"] = file_sha256(self.active, MAX_UNCOMPRESSED)
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/opt/vless-ru"))
    parser.add_argument("--check", action="store_true", help="Read current status without changes")
    args = parser.parse_args(argv)
    previous_handler = None
    handler_installed = False
    try:
        if not args.check and os.geteuid() != 0:
            raise UpdateError("Обновление установленной GeoIP запускается от root.")
        if not args.check:
            # systemd stop/timeout can arrive after the live file was replaced.
            # Raising enters the same rollback boundary as a failed restart.
            def interrupted(_signum, _frame):
                raise UpdateInterrupted("Обновление GeoIP остановлено сигналом SIGTERM.")
            previous_handler = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGTERM, interrupted)
            handler_installed = True
        updater = Updater(args.root)
        result = updater.status() if args.check else updater.update()
        print(json.dumps(result, ensure_ascii=False, sort_keys=True), flush=True)
        return 0
    except (UpdateError, OSError, ValueError) as error:
        print("Ошибка обновления GeoIP: " + str(error), file=sys.stderr, flush=True)
        return 1
    except KeyboardInterrupt:
        print("Обновление GeoIP прервано; следующая попытка восстановит незавершённый журнал.",
              file=sys.stderr, flush=True)
        return 130
    finally:
        if handler_installed:
            signal.signal(signal.SIGTERM, previous_handler)


if __name__ == "__main__":
    raise SystemExit(main())
