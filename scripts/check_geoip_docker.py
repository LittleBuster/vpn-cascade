#!/usr/bin/env python3
"""Integration smoke check: real pinned Xray accepts valid DAT and rejects corrupt DAT."""
import importlib.util
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def command(arguments, timeout=120):
    result = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError(result.stdout[-6000:])
    return result.stdout.strip()


def main():
    runtime = load_module("geoip_smoke_runtime", ROOT / "server/cascade.py")
    updater_module = load_module("geoip_smoke_updater", ROOT / "server/geoip_update.py")
    command(["docker", "pull", runtime.DEFAULT_IMAGE], timeout=600)
    digests = json.loads(command(["docker", "image", "inspect", runtime.DEFAULT_IMAGE,
                                  "--format", "{{json .RepoDigests}}"] ))
    image = next(value for value in digests if re.fullmatch(r"ghcr\.io/xtls/xray-core@sha256:[a-f0-9]{64}", value))
    container = "vpn-geoip-smoke-" + secrets.token_hex(6)
    command(["docker", "create", "--name", container, "--pull=never", "--network=none", image])
    try:
        with tempfile.TemporaryDirectory(prefix="vpn-geoip-docker-") as temporary:
            root = Path(temporary)
            config_dir = root / "runtime"
            assets = root / "candidate"
            config_dir.mkdir(mode=0o755)
            assets.mkdir(mode=0o755)
            config = {"log": {"loglevel": "warning"}, "outbounds": [
                {"protocol": "freedom", "tag": "direct"},
                {"protocol": "blackhole", "tag": "block"}],
                "routing": {"rules": [
                    {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
                    {"type": "field", "ip": ["geoip:ru"], "outboundTag": "direct"}]}}
            (config_dir / "config.json").write_text(json.dumps(config))
            (config_dir / "config.json").chmod(0o644)
            command(["docker", "cp", container + ":/usr/local/share/xray/geoip.dat", str(assets / "geoip.dat")])
            (assets / "geoip.dat").chmod(0o644)
            updater = updater_module.Updater(root)
            updater.validate_candidate(assets, {"image": image})
            print("Real Xray accepted GeoIP Full with RU and PRIVATE categories.")
            (assets / "geoip.dat").write_bytes(b"deliberately invalid GeoIP data")
            try:
                updater.validate_candidate(assets, {"image": image})
            except updater_module.UpdateError:
                print("Real Xray rejected corrupt mounted GeoIP instead of falling back to bundled data.")
            else:
                raise AssertionError("Xray unexpectedly accepted corrupt mounted GeoIP")
    finally:
        command(["docker", "rm", "-f", container], timeout=30)


if __name__ == "__main__":
    main()
