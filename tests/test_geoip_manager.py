"""GeoIP scheduling must preserve identities and never download under the install lock."""
import contextlib
import copy
import json
import os
from pathlib import Path
import stat
import tempfile
import types
import unittest
from unittest import mock

import geoip_manager as manager


class SetupError(Exception):
    pass


class FakeDeployment:
    def __init__(self, root, state):
        self.root = Path(root)
        self.role = "ru"
        self.project = "vless-ru"
        self.state = copy.deepcopy(state)
        self.applied = []
        self.lock_depth = 0
        self.lock_entries = 0

    @contextlib.contextmanager
    def locked(self):
        self.lock_entries += 1
        self.lock_depth += 1
        try:
            yield self
        finally:
            self.lock_depth -= 1

    def load_state(self):
        return copy.deepcopy(self.state)

    def apply_state(self, state):
        self.applied.append(copy.deepcopy(state))
        self.state = copy.deepcopy(state)


class GeoIPManagerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="vpn-geoip-manager-")
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        self.root = self.folder / "vless-ru"
        self.root.mkdir(mode=0o700)
        self.units = self.folder / "systemd"
        self.units.mkdir()
        self.updater = self.folder / "geoip_update.py"
        self.updater.write_text("#!/usr/bin/env python3\nprint('fixture updater')\n")
        self.state = {
            "version": 1, "role": "ru", "host": "8.8.8.8", "port": 8443,
            "image": "ghcr.io/xtls/xray-core@sha256:" + "a" * 64,
            "private_key": "PRIVATE_KEY_KEEP", "public_key": "PUBLIC_KEY_KEEP",
            "short_id": "00112233", "users": [{"name": "user1", "uuid": "USER_UUID_KEEP"}],
            "armenia": {"uuid": "SERVICE_UUID_KEEP", "host": "1.1.1.1"},
            "sni": "www.microsoft.com",
        }
        self.deployment = FakeDeployment(self.root, self.state)
        self.commands = []
        self.fail_copy = None
        self.fail_update = False
        self.pending_on_update_failure = False
        self.runtime = types.SimpleNamespace(
            SetupError=SetupError, run_command=self.command,
            atomic_write=self.atomic_write,
            json_bytes=lambda value: (json.dumps(value) + "\n").encode(),
        )
        self.patch = mock.patch.object(manager, "SYSTEMD_DIR", self.units)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    @staticmethod
    def atomic_write(path, data, mode=0o600):
        path = Path(path)
        if path.is_symlink():
            raise SetupError("Refuse symlink")
        path.write_bytes(data)
        path.chmod(mode)

    def command(self, arguments, timeout=120):
        args = list(arguments)
        self.commands.append((args, timeout, self.deployment.lock_depth))
        if args[:2] == ["docker", "create"]:
            return "c" * 64
        if args[:2] == ["docker", "cp"]:
            name = args[2].rsplit("/", 1)[-1]
            if name == self.fail_copy:
                raise SetupError("Fixture copy failed")
            Path(args[3]).write_bytes(("bundled " + name).encode())
            return ""
        if args[:2] == ["systemctl", "start"] and self.fail_update:
            if self.pending_on_update_failure:
                (self.root / "geoip-pending").mkdir()
            raise SetupError("Fixture source download failed")
        if args[:2] == ["systemctl", "show"]:
            return "Mon 2026-11-23 03:35:00 UTC"
        return ""

    def configure(self):
        return manager.configure(self.runtime, self.deployment, self.updater)

    def test_first_setup_preserves_identity_and_installs_seeded_directory(self):
        before = copy.deepcopy(self.deployment.state)
        result = self.configure()
        self.assertTrue(result["enabled"])
        self.assertTrue(result["migrated"])
        self.assertEqual(result["initial_update_status"], "ok")
        self.assertEqual(len(self.deployment.applied), 1)
        after = copy.deepcopy(self.deployment.state)
        self.assertIs(after.pop("geoip_updates"), True)
        self.assertEqual(after, before)
        for name in ("geoip.dat", "geosite.dat"):
            self.assertEqual((self.root / "assets" / name).read_bytes(), ("bundled " + name).encode())
        copied = self.root / "maintenance/geoip_update.py"
        self.assertEqual(copied.read_bytes(), self.updater.read_bytes())
        self.assertEqual(stat.S_IMODE(copied.stat().st_mode), 0o700)
        create = next(args for args, _, _ in self.commands if args[:2] == ["docker", "create"])
        self.assertIn("--pull=never", create)
        self.assertIn(self.state["image"], create)
        self.assertFalse(any(args[:2] == ["docker", "pull"] for args, _, _ in self.commands))

    def test_schedule_and_first_update_do_not_hold_deployment_lock(self):
        self.configure()
        start_calls = [(args, depth) for args, _, depth in self.commands if args[:2] == ["systemctl", "start"]]
        self.assertEqual(len(start_calls), 1)
        self.assertEqual(start_calls[0][1], 0)
        service = (self.units / "vpn-cascade-geoip-update.service").read_text()
        timer = (self.units / "vpn-cascade-geoip-update.timer").read_text()
        self.assertIn("Type=oneshot", service)
        self.assertIn("/usr/bin/python3", service)
        self.assertIn(str(self.root / "maintenance/geoip_update.py"), service)
        self.assertIn("--root", service)
        self.assertIn("UMask=0077", service)
        self.assertIn("TimeoutStartSec=900", service)
        self.assertEqual(next(timeout for args, timeout, _ in self.commands
                              if args[:2] == ["systemctl", "start"]), 960)
        self.assertIn("OnCalendar=*-*-* 03:30:00 UTC", timer)
        self.assertIn("RandomizedDelaySec=30m", timer)
        self.assertIn("Persistent=true", timer)
        self.assertTrue(any(args[:3] == ["systemctl", "enable", "--now"] for args, _, _ in self.commands))

    def test_repeat_setup_keeps_updated_assets_and_avoids_reapplying_state(self):
        self.configure()
        (self.root / "assets/geoip.dat").write_bytes(b"already updated live database")
        (self.root / "assets/geosite.dat").write_bytes(b"unchanged geosite")
        self.commands.clear()
        self.deployment.applied.clear()
        result = self.configure()
        self.assertFalse(result["migrated"])
        self.assertEqual(self.deployment.applied, [])
        self.assertEqual((self.root / "assets/geoip.dat").read_bytes(), b"already updated live database")
        self.assertEqual((self.root / "assets/geosite.dat").read_bytes(), b"unchanged geosite")
        self.assertFalse(any(args[:2] in (["docker", "create"], ["docker", "cp"]) for args, _, _ in self.commands))

    def test_seed_copy_failure_cleans_container_before_any_state_migration(self):
        self.fail_copy = "geosite.dat"
        with self.assertRaises(SetupError):
            self.configure()
        self.assertEqual(self.deployment.applied, [])
        self.assertNotIn("geoip_updates", self.deployment.state)
        self.assertTrue(any(args[:3] == ["docker", "rm", "-f"] for args, _, _ in self.commands))
        self.assertFalse(any(args[0] == "systemctl" for args, _, _ in self.commands))

    def test_initial_update_failure_keeps_schedule_and_bundled_database(self):
        self.fail_update = True
        result = self.configure()
        self.assertTrue(result["enabled"])
        self.assertEqual(result["initial_update_status"], "warn")
        self.assertTrue((self.root / "assets/geoip.dat").is_file())
        self.assertTrue((self.units / "vpn-cascade-geoip-update.timer").is_file())
        self.assertIs(self.deployment.state["geoip_updates"], True)
        self.assertEqual(self.deployment.lock_depth, 0)

    def test_failed_update_with_pending_recovery_is_critical_not_preserved_database_warning(self):
        self.fail_update = True
        self.pending_on_update_failure = True
        with self.assertRaisesRegex(SetupError, "Критическая ошибка обновления GeoIP") as raised:
            self.configure()
        self.assertIn("нельзя подтвердить работу Xray", str(raised.exception))
        self.assertTrue((self.root / "geoip-pending").is_dir())
        self.assertTrue((self.units / manager.TIMER).is_file())
        self.assertEqual(self.deployment.lock_depth, 0)

    def test_arm_role_and_missing_state_are_rejected_without_commands(self):
        self.deployment.role = "arm"
        with self.assertRaises(SetupError):
            self.configure()
        self.assertEqual(self.commands, [])
        self.assertEqual(self.deployment.lock_entries, 0)
        self.deployment.role = "ru"
        self.deployment.state = None
        with self.assertRaises(SetupError):
            self.configure()
        self.assertEqual(self.commands, [])

    def test_symlinked_asset_directory_is_rejected(self):
        elsewhere = self.folder / "elsewhere"
        elsewhere.mkdir()
        (self.root / "assets").symlink_to(elsewhere, target_is_directory=True)
        with self.assertRaises(SetupError):
            self.configure()
        self.assertEqual(self.deployment.applied, [])
        self.assertFalse(list(elsewhere.iterdir()))

    def test_symlinked_updater_source_is_rejected(self):
        linked = self.folder / "linked.py"
        linked.symlink_to(self.updater)
        with self.assertRaises(SetupError):
            manager.configure(self.runtime, self.deployment, linked)
        self.assertEqual(self.commands, [])

    def test_pending_geoip_transaction_blocks_migration_without_touching_assets(self):
        (self.root / "geoip-pending").mkdir()
        with self.assertRaises(SetupError):
            self.configure()
        self.assertEqual(self.commands, [])
        self.assertEqual(self.deployment.applied, [])
        self.assertFalse((self.root / "assets").exists())

    def test_manual_run_uses_existing_service_without_reinstalling(self):
        self.configure()
        self.commands.clear()
        self.deployment.applied.clear()
        result = manager.run_update(self.runtime, self.deployment)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.deployment.applied, [])
        self.assertTrue(any(args[:2] == ["systemctl", "start"] for args, _, _ in self.commands))
        self.assertFalse(any(args[0] == "docker" or args[1:2] == ["enable"] for args, _, _ in self.commands))
        self.assertTrue(all(depth == 0 for args, _, depth in self.commands if args[:2] == ["systemctl", "start"]))

    def test_manual_run_requires_enabled_existing_installation(self):
        with self.assertRaises(SetupError):
            manager.run_update(self.runtime, self.deployment)
        self.assertEqual(self.commands, [])


if __name__ == "__main__":
    unittest.main()
