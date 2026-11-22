"""Source releases must remain usable and must never include private data."""
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile


ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("vpn_release_builder", ROOT / "scripts/build.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class ReleaseTests(unittest.TestCase):
    def test_release_contains_sources_but_excludes_credentials_profiles_and_logs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            files = {
                "vpn.sh": "#!/bin/bash\n",
                "README.md": ("# VPN Cascade\n"
                              "![Console menu](docs/assets/console-menu.png)\n"
                              "![VPN topology](docs/assets/cascade-topology.png)\n"),
                ".gitignore": "vpn.cfg\n",
                "src/vpn_cascade/cli.py": "# source\n",
                "remote/remote_worker.py": "# source\n",
                "server/cascade.py": "# source\n",
                "scripts/lib/runtime.sh": "# source\n",
                "vpn.cfg": "ROOT_PASSWORD_MUST_STAY_LOCAL",
                "vpn.known_hosts": "SAVED_HOST_KEY_MUST_STAY_LOCAL",
                "vpn-clients/user1.txt": "VLESS_LINK_MUST_STAY_LOCAL",
                "vpn-diagnostics/report.json": "PRIVATE_REPORT_MUST_STAY_LOCAL",
                ".env": "OTHER_SECRET_MUST_STAY_LOCAL",
            }
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            images = {
                "docs/assets/console-menu.png": b"\x89PNG\r\n\x1a\nconsole menu fixture",
                "docs/assets/cascade-topology.png": b"\x89PNG\r\n\x1a\ntopology fixture",
            }
            for name, content in images.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            output = root / "dist/vpn-cascade.zip"
            with mock.patch.object(builder, "ROOT", root), mock.patch.object(builder, "OUTPUT", output), \
                    mock.patch("sys.stdout", new=io.StringIO()):
                builder.build()
                first = output.read_bytes()
                builder.build()
            self.assertEqual(first, output.read_bytes())
            with zipfile.ZipFile(output) as archive:
                names = set(archive.namelist())
                self.assertIn("vpn-cascade/vpn.sh", names)
                self.assertIn("vpn-cascade/scripts/lib/runtime.sh", names)
                for name, content in images.items():
                    self.assertEqual(archive.read("vpn-cascade/" + name), content)
                payload = b"".join(archive.read(name) for name in names)
                for name, content in files.items():
                    if "MUST_STAY_LOCAL" in content:
                        self.assertNotIn(content.encode(), payload, name)
                        self.assertNotIn("vpn-cascade/" + name, names)

    def test_release_rejects_symlinked_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "README.md").write_text("# VPN\n")
            (root / ".gitignore").write_text("vpn.cfg\n")
            target = root / "local.cfg"
            target.write_text("secret")
            (root / "vpn.sh").symlink_to(target)
            with self.assertRaisesRegex(ValueError, "regular source"):
                list(builder.source_files(root))


if __name__ == "__main__":
    unittest.main()
