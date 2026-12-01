"""Verify source composition preserves the deployed installer contract."""
import subprocess
import tempfile
import unittest
from pathlib import Path

import remote_worker
from vpn_cascade import resources


class ResourceAssemblyTests(unittest.TestCase):
    def test_payload_contains_only_the_required_flat_remote_files(self):
        payload = resources.read_resources()
        self.assertEqual(set(payload), {
            "install_arm.sh", "install_ru.sh", "remote_worker.py", "traffic_tests.py",
            "geoip_manager.py", "geoip_update.py", "uninstall.py"})
        self.assertTrue(all(isinstance(value, bytes) and value for value in payload.values()))
        for name, directory in (("remote_worker.py", "remote"), ("geoip_manager.py", "remote"),
                                ("geoip_update.py", "server"), ("uninstall.py", "remote")):
            self.assertEqual(payload[name], (resources.PROJECT_ROOT / directory / name).read_bytes())

    def test_generated_installers_embed_the_readable_runtime_for_the_correct_role(self):
        source = (resources.PROJECT_ROOT / "server/cascade.py").read_text()
        for role in ("ru", "arm"):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as directory:
                installer = Path(directory) / ("install_" + role + ".sh")
                payload = resources.build_installer(role)
                installer.write_bytes(payload)
                text = payload.decode()
                self.assertIn("ROLE='" + role + "'", text[:1000])
                self.assertEqual(text.count(resources.PYTHON_START), 1)
                embedded = text.split(resources.PYTHON_START, 1)[1].split(resources.PYTHON_END, 1)[0]
                self.assertEqual(embedded + "\n", source)
                runtime = remote_worker.load_runtime(installer, role)
                self.assertTrue(callable(runtime.make_config))
                with self.assertRaisesRegex(remote_worker.WorkerError, "Роль"):
                    remote_worker.load_runtime(installer, "arm" if role == "ru" else "ru")

    def test_generated_installers_are_valid_shell_and_help_does_not_install(self):
        for role in ("ru", "arm"):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as directory:
                installer = Path(directory) / ("install_" + role + ".sh")
                installer.write_bytes(resources.build_installer(role))
                subprocess.run(["bash", "-n", str(installer)], check=True,
                               capture_output=True, timeout=5)
                result = subprocess.run(["bash", str(installer), "--help"], check=True,
                                        capture_output=True, text=True, timeout=5)
                self.assertIn("install_" + role + ".sh", result.stdout)
                self.assertEqual(list(Path(directory).iterdir()), [installer])

    def test_unknown_role_is_rejected_before_any_assembly(self):
        with self.assertRaises(ValueError):
            resources.build_installer("unexpected-role")


if __name__ == "__main__":
    unittest.main()
