"""Remote removal must target this project and preserve unrelated resources."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest import mock

import uninstall as removal


IMAGE_ID = "sha256:" + "a" * 64
IMAGE_REF = "ghcr.io/xtls/xray-core@sha256:" + "b" * 64
IMAGE_TAG = "ghcr.io/xtls/xray-core:26.11.9"
OWN_ID = "1" * 64
OTHER_ID = "2" * 64
SERVICE = "vpn-cascade-geoip-update.service"
TIMER = "vpn-cascade-geoip-update.timer"


def container(identifier, name, project=None, image=IMAGE_REF, image_id=IMAGE_ID):
    labels = {} if project is None else {"com.docker.compose.project": project}
    return {"Id": identifier, "Name": "/" + name, "Image": image_id,
            "Config": {"Image": image, "Labels": labels}}


class Backend:
    def __init__(self):
        self.calls = []
        self.containers = {}
        self.images = {IMAGE_ID: {"Id": IMAGE_ID, "RepoTags": [IMAGE_TAG], "RepoDigests": [IMAGE_REF]}}
        self.networks = {}
        self.volumes = {}
        self.loaded_units = set()
        self.rules = []
        self.ufw_active = True
        self.added_rules = []
        self.ufw_deletions = []
        self.fail_container = None

    @staticmethod
    def result(arguments, stdout="", code=0):
        return subprocess.CompletedProcess(arguments, code, stdout=stdout, stderr="")

    def run(self, arguments, timeout=120):
        args = [str(value) for value in arguments]
        self.calls.append(args)
        if args[:2] == ["env", "LC_ALL=C"]:
            args = args[2:]
        name = Path(args[0]).name
        if name == "systemctl":
            if "show" in args:
                unit = next((value for value in args if value.endswith((".service", ".timer"))), "")
                return self.result(args, "loaded\n" if unit in self.loaded_units else "not-found\n")
            return self.result(args)
        if name == "ufw":
            if "status" in args:
                if not self.ufw_active:
                    return self.result(args, "Status: inactive\n")
                body = "Status: active\n\n" + "\n".join("[{:2}] {}".format(index, rule)
                                                              for index, rule in enumerate(self.rules, 1))
                return self.result(args, body)
            if args[1:] == ["show", "added"]:
                return self.result(args, "Added user rules (see 'ufw status' for running firewall):\n" + "\n".join(self.added_rules))
            if "delete" in args:
                arguments = args[args.index("delete") + 1:]
                if arguments[0].isdigit():
                    number = int(arguments[0])
                    self.ufw_deletions.append(number)
                    self.rules.pop(number - 1)
                else:
                    for rule in self.added_rules:
                        words = shlex.split(rule)[1:]
                        if words[:1] == ["insert"]:
                            words = words[2:]
                        if arguments == words:
                            self.added_rules.remove(rule)
                            self.ufw_deletions.append(arguments)
                            break
                    else:
                        raise AssertionError("Unknown stored UFW rule: " + repr(args))
                return self.result(args, "Rule deleted\n")
            raise AssertionError("Unexpected UFW command: " + repr(args))
        if name != "docker":
            raise AssertionError("Unexpected command: " + repr(args))
        if args[1] == "info":
            return self.result(args, "{}")
        if args[1] == "ps":
            records = list(self.containers.values())
            filters = [args[index + 1] for index, item in enumerate(args[:-1]) if item in ("--filter", "-f")]
            for value in filters:
                if value.startswith("label=com.docker.compose.project="):
                    project = value.split("=", 2)[2]
                    records = [record for record in records if record["Config"]["Labels"].get("com.docker.compose.project") == project]
                elif value.startswith("ancestor="):
                    image = value.split("=", 1)[1]
                    records = [record for record in records if record["Image"] == image or record["Config"]["Image"] == image]
            if "--format" in args:
                form = args[args.index("--format") + 1]
                if "json" in form:
                    data = [{"ID": record["Id"], "Names": record["Name"].lstrip("/"),
                             "Image": record["Config"]["Image"], "Labels": ",".join(key + "=" + value for key, value in record["Config"]["Labels"].items())}
                            for record in records]
                    return self.result(args, "\n".join(json.dumps(record) for record in data))
            return self.result(args, "\n".join(record["Id"] for record in records))
        if args[1] in ("inspect", "container") and "inspect" in args:
            identifiers = args[args.index("inspect") + 1:]
            values = [self.containers[identifier] for identifier in identifiers if identifier in self.containers]
            return self.result(args, json.dumps(values), 0 if len(values) == len(identifiers) else 1)
        if args[1] in ("rm", "container") and (args[1] == "rm" or "rm" in args):
            identifiers = [value for value in args[args.index("rm") + 1:] if not value.startswith("-")]
            for identifier in identifiers:
                if identifier == self.fail_container:
                    return self.result(args, "container removal failed", 1)
                self.containers.pop(identifier, None)
            return self.result(args)
        if args[1:3] == ["image", "inspect"]:
            reference = args[-1]
            value = self.images.get(reference) or next((image for image in self.images.values()
                if reference in (image.get("RepoTags") or []) + (image.get("RepoDigests") or [])), None)
            return self.result(args, json.dumps([value]) if value else "Error: No such image", 0 if value else 1)
        if args[1:3] == ["image", "rm"] or args[1] == "rmi":
            references = [value for value in args[3 if args[1] == "image" else 2:] if not value.startswith("-")]
            for reference in references:
                value = self.images.get(reference) or next((image for image in self.images.values()
                    if reference in (image.get("RepoTags") or []) + (image.get("RepoDigests") or [])), None)
                if not value:
                    return self.result(args, "Error: No such image", 1)
                if any(record["Image"] == value["Id"] for record in self.containers.values()):
                    return self.result(args, "image is used by a container", 1)
                if reference == value["Id"]:
                    self.images.pop(value["Id"], None)
                else:
                    for field in ("RepoTags", "RepoDigests"):
                        if reference in value.get(field, []):
                            value[field].remove(reference)
                    if not value.get("RepoTags") and not value.get("RepoDigests"):
                        self.images.pop(value["Id"], None)
            return self.result(args)
        if len(args) > 2 and args[1] in ("network", "volume"):
            store = self.networks if args[1] == "network" else self.volumes
            if args[2] == "ls":
                project = next((args[index + 1].split("=", 2)[2] for index, item in enumerate(args[:-1])
                                if item == "--filter" and args[index + 1].startswith("label=com.docker.compose.project=")), None)
                values = [value for value in store.values() if project is None or value["Labels"].get("com.docker.compose.project") == project]
                return self.result(args, "\n".join(value.get("Id", value["Name"]) for value in values))
            if args[2] == "inspect":
                value = store.get(args[-1])
                return self.result(args, json.dumps([value]) if value else "No such object", 0 if value else 1)
            if args[2] == "rm":
                for value in args[3:]:
                    store.pop(value, None)
                return self.result(args)
        raise AssertionError("Unexpected Docker command: " + repr(args))


class UninstallTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="vpn-uninstall-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / "vless-ru"
        self.root.mkdir(mode=0o700)
        self.units = self.base / "systemd"
        self.units.mkdir()
        self.scratch = self.base / ".vpn-super"
        self.scratch.mkdir(mode=0o700)
        self.backend = Backend()
        self.programs = {"docker", "systemctl", "ufw"}
        self.patches = [mock.patch.object(removal, "run", side_effect=self.backend.run),
                        mock.patch.object(removal.shutil, "which", side_effect=lambda name: name if name in self.programs else None)]
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)

    def state(self, content=None):
        (self.root / "state.json").write_text(json.dumps({"role": "ru", "image": IMAGE_REF}) if content is None else content)
        (self.root / "clients").mkdir(exist_ok=True)
        (self.root / "clients/user1.txt").write_text("private user profile")

    def uninstall(self):
        return removal.uninstall("ru", root=self.root, systemd_dir=self.units, scratch_root=self.scratch)

    def test_removes_project_containers_images_and_data_without_global_prune(self):
        self.state()
        self.backend.containers[OWN_ID] = container(OWN_ID, "vless-ru-xray-1", "vless-ru")
        self.backend.containers[OTHER_ID] = container(OTHER_ID, "web", "web", "nginx:stable", "sha256:" + "c" * 64)
        result = self.uninstall()
        self.assertTrue(result["ok"])
        self.assertNotIn(OWN_ID, self.backend.containers)
        self.assertIn(OTHER_ID, self.backend.containers)
        self.assertNotIn(IMAGE_ID, self.backend.images)
        self.assertFalse(self.root.exists())
        self.assertFalse(self.scratch.exists())
        self.assertFalse(any("prune" in call for call in self.backend.calls))
        removals = [call for call in self.backend.calls if call[:2] == ["docker", "rm"]]
        self.assertEqual(len(removals), 1)
        self.assertIn("-v", removals[0])
        image_removals = [call for call in self.backend.calls if call[:3] == ["docker", "image", "rm"]]
        self.assertEqual({call[-1] for call in image_removals}, {IMAGE_TAG, IMAGE_REF, IMAGE_ID})
        self.assertFalse(any(flag in call for call in image_removals for flag in ("--force", "-f")))

    def test_foreign_image_alias_is_preserved_while_vpn_aliases_are_removed(self):
        self.state()
        foreign_tag = "registry.example/another-project/xray-cache:latest"
        self.backend.images[IMAGE_ID]["RepoTags"].append(foreign_tag)
        result = self.uninstall()
        self.assertTrue(result["ok"])
        self.assertEqual(self.backend.images[IMAGE_ID]["RepoTags"], [foreign_tag])
        self.assertEqual(self.backend.images[IMAGE_ID]["RepoDigests"], [])
        self.assertTrue(result["protected"])
        image_removals = [call for call in self.backend.calls if call[:3] == ["docker", "image", "rm"]]
        self.assertEqual({call[-1] for call in image_removals}, {IMAGE_TAG, IMAGE_REF})

    def test_shared_xray_image_and_other_project_container_are_preserved(self):
        self.state()
        self.backend.containers[OWN_ID] = container(OWN_ID, "vless-ru-xray-1", "vless-ru")
        self.backend.containers[OTHER_ID] = container(OTHER_ID, "other-xray", "other-project")
        result = self.uninstall()
        self.assertTrue(result["ok"])
        self.assertIn(OTHER_ID, self.backend.containers)
        self.assertIn(IMAGE_ID, self.backend.images)
        self.assertTrue(result["protected"])
        self.assertFalse(any(call[:3] == ["docker", "image", "rm"] for call in self.backend.calls))

    def test_broken_state_does_not_prevent_container_based_removal(self):
        self.state('{"broken":')
        self.backend.containers[OWN_ID] = container(OWN_ID, "vless-ru-xray-1", "vless-ru")
        result = self.uninstall()
        self.assertTrue(result["ok"])
        self.assertFalse(self.backend.containers)
        self.assertFalse(self.root.exists())

    def test_unknown_image_in_state_cannot_delete_an_unrelated_image(self):
        self.state(json.dumps({"image": "nginx:stable"}))
        foreign_id = "sha256:" + "c" * 64
        self.backend.images[foreign_id] = {"Id": foreign_id, "RepoTags": ["nginx:stable"], "RepoDigests": []}
        result = self.uninstall()
        self.assertTrue(result["ok"])
        self.assertIn(foreign_id, self.backend.images)
        self.assertFalse(any(call[:3] == ["docker", "image", "rm"] for call in self.backend.calls))

    def test_scoped_networks_and_volumes_do_not_touch_other_projects(self):
        self.state()
        own_network, other_network = "a" * 12, "b" * 12
        self.backend.networks = {
            own_network: {"Id": own_network, "Name": "vless-ru_default", "Labels": {"com.docker.compose.project": "vless-ru"}},
            other_network: {"Id": other_network, "Name": "web_default", "Labels": {"com.docker.compose.project": "web"}},
        }
        self.backend.volumes = {
            "vless-ru_data": {"Name": "vless-ru_data", "Labels": {"com.docker.compose.project": "vless-ru"}},
            "web_data": {"Name": "web_data", "Labels": {"com.docker.compose.project": "web"}},
        }
        self.uninstall()
        self.assertNotIn(own_network, self.backend.networks)
        self.assertIn(other_network, self.backend.networks)
        self.assertNotIn("vless-ru_data", self.backend.volumes)
        self.assertIn("web_data", self.backend.volumes)
        for call in self.backend.calls:
            if call[:3] in (["docker", "network", "ls"], ["docker", "volume", "ls"]):
                self.assertIn("label=com.docker.compose.project=vless-ru", call)

    def test_container_removal_failure_keeps_private_state_for_retry(self):
        self.state()
        before = (self.root / "state.json").read_bytes()
        self.backend.containers[OWN_ID] = container(OWN_ID, "vless-ru-xray-1", "vless-ru")
        self.backend.fail_container = OWN_ID
        with self.assertRaises(removal.UninstallError):
            self.uninstall()
        self.assertEqual((self.root / "state.json").read_bytes(), before)
        self.assertTrue((self.root / "clients/user1.txt").exists())

    def test_ufw_removes_only_exact_role_comments_in_reverse_order(self):
        self.state()
        self.backend.rules = ["22/tcp ALLOW IN Anywhere", "443/tcp ALLOW IN Anywhere # vpn-super-ru",
                              "443/tcp ALLOW IN 1.1.1.1 # vpn-super-arm"]
        self.backend.rules += ["80/tcp ALLOW IN Anywhere # web"] * 8
        self.backend.rules += ["443/tcp (v6) ALLOW IN Anywhere (v6) # vpn-super-ru",
                               "443/tcp ALLOW IN Anywhere # vpn-super-ru-extra"]
        self.uninstall()
        self.assertEqual(self.backend.ufw_deletions, [12, 2])
        self.assertTrue(any("22/tcp" in value for value in self.backend.rules))
        self.assertTrue(any("# vpn-super-arm" in value for value in self.backend.rules))
        self.assertTrue(any("vpn-super-ru-extra" in value for value in self.backend.rules))

    def test_inactive_ufw_removes_only_owned_allow_rules_and_refreshes(self):
        self.state()
        self.backend.ufw_active = False
        kept = ["ufw allow 22/tcp", "ufw allow 443/tcp comment 'vpn-super-arm'",
                "ufw allow 443/tcp comment 'vpn-super-ru-extra'", "ufw deny 443/tcp comment 'vpn-super-ru'"]
        owned = ["ufw allow 443/tcp comment 'vpn-super-ru'",
                 "ufw insert 2 allow from 1.2.3.4 to any port 443 proto tcp comment 'vpn-super-ru'"]
        self.backend.added_rules = kept + owned
        self.uninstall()
        self.assertEqual(self.backend.added_rules, kept)
        self.assertEqual(len(self.backend.ufw_deletions), 2)
        commands = [call for call in self.backend.calls if call[0] == "ufw"]
        self.assertEqual(sum(call[1:] == ["show", "added"] for call in commands), 3)
        self.assertFalse(any("reset" in call or "disable" in call for call in commands))

    def test_geoip_stops_before_shared_installation_lock_is_acquired(self):
        self.state()
        for name in (SERVICE, TIMER):
            (self.units / name).write_text("[Unit]\nDescription=fixture\n")
            self.backend.loaded_units.add(name)
        events = []
        original_run = self.backend.run

        def run(arguments, timeout=120):
            events.append(tuple(arguments))
            return original_run(arguments, timeout)

        original_flock = removal.fcntl.flock

        def flock(descriptor, operation):
            if operation & removal.fcntl.LOCK_EX:
                events.append(("INSTALL_LOCK",))
            return original_flock(descriptor, operation)

        with mock.patch.object(removal, "run", side_effect=run), mock.patch.object(removal.fcntl, "flock", side_effect=flock):
            self.uninstall()
        stop = next(index for index, event in enumerate(events) if "stop" in event and SERVICE in event)
        locked = events.index(("INSTALL_LOCK",))
        self.assertLess(stop, locked)
        self.assertFalse((self.units / SERVICE).exists())
        self.assertFalse((self.units / TIMER).exists())

    def test_repeated_removal_of_missing_install_is_idempotent(self):
        self.programs.clear()
        self.root.rmdir()
        first = self.uninstall()
        second = self.uninstall()
        self.assertTrue(first["ok"])
        self.assertTrue(second["ok"])
        self.assertFalse(self.root.exists())

    def test_symlink_or_foreign_owned_install_root_is_rejected(self):
        self.state()
        destination = self.base / "other-install"
        self.root.rename(destination)
        self.root.symlink_to(destination, target_is_directory=True)
        with self.assertRaises(removal.UninstallError):
            self.uninstall()
        self.assertTrue((destination / "state.json").exists())
        self.root.unlink()
        destination.rename(self.root)
        with mock.patch.object(removal.os, "geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(removal.UninstallError):
                self.uninstall()
        self.assertTrue((self.root / "state.json").exists())

    def test_symlink_scratch_is_rejected_before_removing_host_resources(self):
        self.state()
        destination = self.base / "another-project"
        destination.mkdir()
        (destination / "keep.txt").write_text("unrelated data")
        self.scratch.rmdir()
        self.scratch.symlink_to(destination, target_is_directory=True)
        with self.assertRaises(removal.UninstallError):
            self.uninstall()
        self.assertEqual((destination / "keep.txt").read_text(), "unrelated data")
        self.assertTrue((self.root / "state.json").exists())
        self.assertEqual(self.backend.calls, [])

    def test_arbitrary_scratch_parent_is_rejected_before_mutating_host(self):
        self.state()
        with self.assertRaises(removal.UninstallError):
            removal.uninstall("ru", root=self.root, systemd_dir=self.units, scratch_root=self.base)
        self.assertTrue((self.root / "state.json").exists())
        self.assertTrue(self.scratch.exists())
        self.assertEqual(self.backend.calls, [])

    def test_only_exact_probe_names_on_official_xray_images_are_removed(self):
        self.state()
        probe = "3" * 64
        impostor = "4" * 64
        other_image = "5" * 64
        self.backend.containers[probe] = container(probe, "vpn-super-diag-" + "a" * 12 + "-validate")
        self.backend.containers[impostor] = container(impostor, "vpn-super-diag-not-a-token")
        self.backend.containers[other_image] = container(other_image, "vpn-super-probe-" + "b" * 12,
                                                       image="other/app:latest", image_id="sha256:" + "c" * 64)
        self.uninstall()
        self.assertNotIn(probe, self.backend.containers)
        self.assertIn(impostor, self.backend.containers)
        self.assertIn(other_image, self.backend.containers)


if __name__ == "__main__":
    unittest.main()
