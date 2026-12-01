#!/usr/bin/env python3
"""Exercise scoped VPN removal against real Docker on a fresh GitHub Linux runner.

No installed VPS is used. Only temporary fixtures and explicitly recorded Docker
objects are cleaned up; this check never invokes Docker prune or host services.
"""
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent
PROJECT = "vless-arm"
PROJECT_LABEL = "com.docker.compose.project=" + PROJECT


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def command(arguments, timeout=120, required=True):
    environment = os.environ.copy()
    environment["LC_ALL"] = "C"
    environment["DOCKER_HOST"] = "unix:///var/run/docker.sock"
    for name in ("DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
        environment.pop(name, None)
    result = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=timeout, check=False, env=environment)
    if required and result.returncode:
        raise RuntimeError("Command failed: " + " ".join(arguments[:3]) + "\n" + result.stdout[-6000:])
    return result


def output(arguments, timeout=120):
    return command(arguments, timeout=timeout).stdout.strip()


def inspect(kind, identifier):
    arguments = ["docker", "inspect", identifier] if kind == "container" else ["docker", kind, "inspect", identifier]
    result = command(arguments, timeout=30, required=False)
    if result.returncode:
        if "no such" in result.stdout.lower() or "not found" in result.stdout.lower():
            return None
        raise RuntimeError("Cannot inspect " + kind + " " + identifier + ":\n" + result.stdout[-3000:])
    records = json.loads(result.stdout)
    if not isinstance(records, list) or len(records) != 1 or not isinstance(records[0], dict):
        raise AssertionError("Unexpected Docker inspection response")
    return records[0]


def project_resources():
    return {
        "container": output(["docker", "ps", "-a", "--filter", "label=" + PROJECT_LABEL, "-q"]).split(),
        "network": output(["docker", "network", "ls", "--filter", "label=" + PROJECT_LABEL, "-q"]).split(),
        "volume": output(["docker", "volume", "ls", "--filter", "label=" + PROJECT_LABEL, "-q"]).split(),
    }


def refuse_existing_project(removal):
    if any(project_resources().values()):
        raise RuntimeError("Refusing smoke check: vless-arm Docker resources already exist")
    for kind, name in (("network", PROJECT + "_default"), ("volume", PROJECT + "_fixture-data")):
        if inspect(kind, name) is not None:
            raise RuntimeError("Refusing smoke check: fixture resource name is already in use: " + name)
    # The uninstaller also recognises stale probe names. Never let a smoke check
    # adopt probes that another process created before this isolated fixture.
    names = output(["docker", "ps", "-a", "--format", "{{.Names}}"]).splitlines()
    if any(removal.PROBE_NAME.fullmatch(name) for name in names):
        raise RuntimeError("Refusing smoke check: a VPN probe container already exists")


@contextlib.contextmanager
def without_host_service_tools(removal):
    original = shutil.which

    def scoped_which(name, *args, **kwargs):
        if Path(name).name in ("systemctl", "ufw"):
            return None
        return original(name, *args, **kwargs)

    removal.shutil.which = scoped_which
    try:
        yield
    finally:
        removal.shutil.which = original


class Fixtures:
    def __init__(self):
        self.containers = set()
        self.networks = set()
        self.volumes = set()
        self.image_references = []

    def remember_container(self, identifier):
        record = inspect("container", identifier)
        if record is None:
            raise AssertionError("Fixture container was not created")
        self.containers.add(record["Id"])
        self.volumes.update(mount["Name"] for mount in record.get("Mounts", []) if mount.get("Type") == "volume")
        return record

    def create_installation(self, root, scratch, image):
        root.mkdir(mode=0o700)
        (root / "runtime").mkdir(mode=0o700)
        (root / "state.json").write_text(json.dumps({"version": 1, "role": "arm", "image": image}))
        scratch.mkdir(mode=0o700)
        (scratch / "fixture.txt").write_text("Owned scratch fixture")
        compose = """services:
  xray:
    image: {image}
    pull_policy: never
    command: ["version"]
    volumes:
      - /smoke-anonymous
      - fixture-data:/smoke-data
volumes:
  fixture-data: {{}}
""".format(image=json.dumps(image))
        (root / "compose.yaml").write_text(compose)
        try:
            command(["docker", "compose", "--project-directory", str(root), "-p", PROJECT,
                     "-f", str(root / "compose.yaml"), "create", "--no-build"], timeout=120)
        finally:
            # Preflight excluded this project before the fixture started. Keep
            # exact IDs even if Compose stopped after creating only some of it.
            owned = project_resources()
            self.containers.update(owned["container"])
            self.networks.update(owned["network"])
            self.volumes.update(owned["volume"])
            for identifier in owned["container"]:
                self.remember_container(identifier)
        if len(owned["container"]) != 1 or not owned["network"] or not owned["volume"]:
            raise AssertionError("Compose did not create the expected fixture resources")
        record = self.remember_container(owned["container"][0])
        labels = record.get("Config", {}).get("Labels", {})
        if labels.get("com.docker.compose.project") != PROJECT or labels.get("com.docker.compose.service") != "xray":
            raise AssertionError("Fixture is missing genuine Compose ownership labels")
        mounts = {mount["Name"] for mount in record.get("Mounts", []) if mount.get("Type") == "volume"}
        anonymous = mounts - set(owned["volume"])
        if not anonymous:
            raise AssertionError("Fixture must include an anonymous Docker volume")
        return {"container": record["Id"], "network": owned["network"], "volume": mounts}

    def cleanup(self):
        # Every target here was recorded immediately after this script created
        # it. Docker still protects resources used by any unexpected consumer.
        for identifier in sorted(self.containers):
            command(["docker", "rm", "-f", "-v", identifier], timeout=30, required=False)
        for identifier in sorted(self.networks):
            command(["docker", "network", "rm", identifier], timeout=30, required=False)
        for identifier in sorted(self.volumes):
            command(["docker", "volume", "rm", identifier], timeout=30, required=False)
        for reference in self.image_references:
            command(["docker", "image", "rm", reference], timeout=90, required=False)


def assert_installation_removed(root, scratch, owned):
    if root.exists() or scratch.exists() or inspect("container", owned["container"]) is not None:
        raise AssertionError("VPN installation files, scratch or container survived removal")
    for kind in ("network", "volume"):
        for identifier in owned[kind]:
            if inspect(kind, identifier) is not None:
                raise AssertionError("Owned " + kind + " survived removal: " + identifier)
    if any(project_resources().values()):
        raise AssertionError("Project-labelled resources survived removal")


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_OS") != "Linux"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("This destructive fixture check runs only on a fresh GitHub-hosted Linux CI runner.")
    runtime = load_module("uninstall_smoke_runtime", ROOT / "server/cascade.py")
    removal = load_module("uninstall_smoke_removal", ROOT / "remote/uninstall.py")
    output(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=30)
    refuse_existing_project(removal)
    output(["docker", "pull", runtime.DEFAULT_IMAGE], timeout=600)
    image = inspect("image", runtime.DEFAULT_IMAGE)
    digest = next(value for value in image.get("RepoDigests", [])
                  if re.fullmatch(r"ghcr\.io/xtls/xray-core@sha256:[a-f0-9]{64}", value))
    aliases = set(image.get("RepoTags", []) + image.get("RepoDigests", []))
    if any(not removal.OFFICIAL_IMAGE.fullmatch(value) for value in aliases):
        raise RuntimeError("Refusing smoke check: the Xray image has unrelated aliases")
    if output(["docker", "ps", "-a", "--filter", "ancestor=" + image["Id"], "-q"]):
        raise RuntimeError("Refusing smoke check: a pre-existing container already uses the Xray image")
    fixtures = Fixtures()
    fixtures.image_references = [runtime.DEFAULT_IMAGE, digest, image["Id"]]
    try:
        with tempfile.TemporaryDirectory(prefix="vpn-uninstall-docker-") as temporary:
            base = Path(temporary)
            root, scratch = base / "vless-arm", base / ".vpn-super"
            units = base / "systemd"
            units.mkdir()
            marker = base / "unrelated-file.txt"
            marker.write_text("Preserve unrelated files")
            shared = output(["docker", "create", "--name", "vpn-uninstall-shared-" + secrets.token_hex(6),
                             "--pull=never", "--network=none", digest, "version"])
            shared_record = fixtures.remember_container(shared)
            shared_volumes = {mount["Name"] for mount in shared_record.get("Mounts", []) if mount.get("Type") == "volume"}
            first = fixtures.create_installation(root, scratch, digest)
            with without_host_service_tools(removal):
                result = removal.uninstall("arm", root=root, systemd_dir=units, scratch_root=scratch)
            assert_installation_removed(root, scratch, first)
            if not result["ok"] or not result["protected"] or inspect("container", shared) is None:
                raise AssertionError("Shared consumer or its protected image was not preserved")
            for reference in fixtures.image_references:
                if inspect("image", reference) is None:
                    raise AssertionError("Shared Xray image alias was removed: " + reference)
            for volume in shared_volumes:
                if inspect("volume", volume) is None:
                    raise AssertionError("Unrelated shared consumer's volume was removed")
            if marker.read_text() != "Preserve unrelated files":
                raise AssertionError("Unrelated fixture file was modified")
            print("Scoped removal deleted owned Compose/anonymous volumes and preserved the shared consumer/image.")
            command(["docker", "rm", "-f", "-v", shared], timeout=30)

            # A protected image becomes another application's resource after
            # phase one. Create a separate fresh installation to prove complete
            # removal once this project is its only consumer again.
            refuse_existing_project(removal)
            second = fixtures.create_installation(root, scratch, digest)
            with without_host_service_tools(removal):
                result = removal.uninstall("arm", root=root, systemd_dir=units, scratch_root=scratch)
            assert_installation_removed(root, scratch, second)
            if not result["ok"] or result["protected"]:
                raise AssertionError("Exclusive fixture unexpectedly left protected resources")
            for reference in fixtures.image_references:
                if inspect("image", reference) is not None:
                    raise AssertionError("Exclusive Xray image/tag/digest survived removal: " + reference)
            with without_host_service_tools(removal):
                retry = removal.uninstall("arm", root=root, systemd_dir=units, scratch_root=scratch)
            if not retry["ok"] or root.exists() or scratch.exists():
                raise AssertionError("Repeated removal is not idempotent")
            print("Exclusive removal deleted the version tag, digest and image ID; repeated removal succeeded.")
    finally:
        fixtures.cleanup()


if __name__ == "__main__":
    main()
