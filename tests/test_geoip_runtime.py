"""Ensure GeoIP maintenance and the installed Xray use the same assets/lock."""
import importlib.util
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

import geoip_manager
import remote_worker


ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("geoip_server_runtime", ROOT / "server/cascade.py")
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)
IMAGE = "ghcr.io/xtls/xray-core@sha256:" + "a" * 64


class RuntimeGeoIPTests(unittest.TestCase):
    def test_managed_compose_binds_directory_and_legacy_compose_keeps_image_assets(self):
        legacy = runtime.compose_text({"role": "ru", "image": IMAGE})
        managed = runtime.compose_text({"role": "ru", "image": IMAGE, "geoip_updates": True})
        self.assertNotIn("./assets", legacy)
        self.assertIn("./assets:/usr/local/share/xray:ro", managed)
        self.assertIn("XRAY_LOCATION_ASSET: /usr/local/share/xray", managed)
        self.assertNotIn("./assets/geoip.dat:", managed)
        self.assertIn('pull_policy: never', managed)

    def test_validation_uses_live_managed_assets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "assets").mkdir()
            (root / "assets/geoip.dat").write_bytes(b"candidate-data")
            deployment = runtime.Deployment(root, "ru")
            with mock.patch.object(runtime, "run_command") as run:
                deployment.validate({"image": IMAGE, "geoip_updates": True}, root / "candidate")
            arguments = run.call_args.args[0]
            self.assertIn("type=bind,src=" + str(root / "assets") + ",dst=/usr/local/share/xray,readonly", arguments)
            self.assertIn("XRAY_LOCATION_ASSET=/usr/local/share/xray", arguments)
            self.assertIn("-test", arguments)

    def test_missing_empty_or_symlinked_asset_cannot_fall_back_to_builtin_data(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            assets = root / "assets"
            assets.mkdir()
            geoip = assets / "geoip.dat"
            deployment = runtime.Deployment(root, "ru")
            for state in ("missing", "empty", "symlink"):
                with self.subTest(state=state):
                    if state == "empty":
                        geoip.write_bytes(b"")
                    elif state == "symlink":
                        geoip.unlink()
                        source = root / "other.dat"
                        source.write_bytes(b"other")
                        geoip.symlink_to(source)
                    with mock.patch.object(runtime, "run_command") as run:
                        with self.assertRaises(runtime.SetupError):
                            deployment.validate({"image": IMAGE, "geoip_updates": True}, root / "candidate")
                        run.assert_not_called()

    def test_pending_geoip_transaction_blocks_installer_recovery_and_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "geoip-pending").mkdir()
            deployment = runtime.Deployment(root, "ru")
            with mock.patch.object(deployment, "recover") as recover:
                with self.assertRaisesRegex(runtime.SetupError, "GeoIP"):
                    with deployment.locked():
                        self.fail("Pending GeoIP transaction must block installation")
                recover.assert_not_called()


class WorkerGeoIPDispatchTests(unittest.TestCase):
    def test_setup_and_manual_update_dispatch_without_outer_installation_lock(self):
        fake_runtime = types.SimpleNamespace()
        deployment = mock.Mock()
        deployment.locked.side_effect = AssertionError("The GeoIP manager owns its lock")
        for action, method, payload in (("setup-geoip", "configure", {"enabled": True}),
                                        ("update-geoip", "run_update", {"status": "ok"})):
            with self.subTest(action=action), mock.patch.object(geoip_manager, method, return_value=payload) as manager:
                result = remote_worker.execute({"role": "ru", "action": action, "installer": "/payload/install_ru.sh"},
                                               runtime=fake_runtime, deployment=deployment)
                self.assertTrue(result["ok"])
                self.assertEqual(result["action"], action)
                self.assertEqual(manager.call_args.args[:2], (fake_runtime, deployment))
                if action == "setup-geoip":
                    self.assertEqual(manager.call_args.args[2].name, "geoip_update.py")
        deployment.locked.assert_not_called()

    def test_arm_geoip_action_refused_before_runtime_or_other_node_access(self):
        with mock.patch.object(remote_worker, "load_runtime") as load:
            for action in ("setup-geoip", "update-geoip"):
                with self.subTest(action=action), self.assertRaises(remote_worker.WorkerError):
                    remote_worker.execute({"role": "arm", "action": action})
            load.assert_not_called()


if __name__ == "__main__":
    unittest.main()
