"""GeoIP updates must preserve a working database across failures and restarts."""
import fcntl
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("vpn_geoip_updater_tests_target", ROOT / "server/geoip_update.py")
geoip = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = geoip
spec.loader.exec_module(geoip)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.assets = self.root / "assets"
        self.assets.mkdir(mode=0o700)
        self.old = b"previous working GeoIP database"
        self.new = b"fresh candidate GeoIP database"
        (self.assets / "geoip.dat").write_bytes(self.old)
        (self.assets / "geosite.dat").write_bytes(b"geosite must stay unchanged")
        (self.root / "runtime").mkdir(mode=0o700)
        (self.root / "runtime/config.json").write_text(json.dumps({"routing": {"rules": [
            {"ip": ["geoip:private"], "outboundTag": "block"},
            {"ip": ["geoip:ru"], "outboundTag": "direct"}]}}))
        self.state = {"version": 1, "role": "ru", "geoip_updates": True,
                      "image": "ghcr.io/xtls/xray-core@sha256:" + "a" * 64,
                      "users": [{"name": "user1", "uuid": "keep-user-uuid"}],
                      "private_key": "keep-private-key"}
        (self.root / "state.json").write_text(json.dumps(self.state))
        (self.root / "compose.yaml").write_text("services:\n  xray: {}\n")
        self.immutable = {name: (self.root / name).read_bytes()
                          for name in ("state.json", "compose.yaml", "runtime/config.json")}

    def download(self, destination):
        Path(destination).write_bytes(self.new)
        return {"release": "20261122010000", "sha256": digest(self.new)}

    def updater(self, downloader=None):
        return geoip.Updater(self.root, downloader=downloader or self.download)

    def assert_runtime_untouched(self):
        for name, data in self.immutable.items():
            self.assertEqual((self.root / name).read_bytes(), data, name)
        self.assertEqual((self.assets / "geosite.dat").read_bytes(), b"geosite must stay unchanged")

    def test_valid_update_changes_only_geoip_and_metadata(self):
        updater = self.updater()
        with mock.patch.object(updater, "validate_candidate") as validate, \
                mock.patch.object(updater, "activate") as activate:
            result = updater.update()
        self.assertEqual(result["status"], "updated")
        self.assertEqual(result["sha256"], digest(self.new))
        self.assertEqual((self.assets / "geoip.dat").read_bytes(), self.new)
        self.assertEqual((self.assets / "geoip.previous.dat").read_bytes(), self.old)
        self.assertEqual(json.loads((self.root / "geoip-update.json").read_text())["sha256"], digest(self.new))
        self.assertFalse((self.root / "geoip-pending").exists())
        validate.assert_called_once()
        activate.assert_called_once_with()
        self.assert_runtime_untouched()

    def test_unchanged_hash_never_restarts_xray(self):
        self.new = self.old
        updater = self.updater()
        with mock.patch.object(updater, "validate_candidate"), \
                mock.patch.object(updater, "activate") as activate:
            result = updater.update()
        self.assertEqual(result["status"], "unchanged")
        activate.assert_not_called()
        self.assertEqual((self.assets / "geoip.dat").read_bytes(), self.old)
        self.assert_runtime_untouched()

    def test_invalid_xray_candidate_does_not_replace_active_database(self):
        updater = self.updater()
        with mock.patch.object(updater, "validate_candidate", side_effect=geoip.UpdateError("invalid GeoIP")), \
                mock.patch.object(updater, "activate") as activate:
            with self.assertRaises(geoip.UpdateError):
                updater.update()
        activate.assert_not_called()
        self.assertEqual((self.assets / "geoip.dat").read_bytes(), self.old)
        self.assertFalse((self.root / "geoip-pending").exists())
        self.assert_runtime_untouched()

    def test_failed_activation_rolls_back_database_and_restarts_previous_version(self):
        old_metadata = {"release": "older", "sha256": digest(self.old), "status": "updated"}
        (self.root / "geoip-update.json").write_text(json.dumps(old_metadata))
        updater = self.updater()
        with mock.patch.object(updater, "validate_candidate"), \
                mock.patch.object(updater, "activate", side_effect=[geoip.UpdateError("unhealthy"), None]) as activate:
            with self.assertRaises(geoip.UpdateError):
                updater.update()
        self.assertEqual(activate.call_count, 2)
        self.assertEqual((self.assets / "geoip.dat").read_bytes(), self.old)
        self.assertEqual(json.loads((self.root / "geoip-update.json").read_text()), old_metadata)
        self.assertFalse((self.root / "geoip-pending").exists())
        self.assert_runtime_untouched()

    def test_failed_rollback_retains_recovery_journal(self):
        updater = self.updater()
        with mock.patch.object(updater, "validate_candidate"), \
                mock.patch.object(updater, "activate", side_effect=geoip.UpdateError("cannot restart")):
            with self.assertRaises(geoip.UpdateError):
                updater.update()
        self.assertTrue((self.root / "geoip-pending/manifest.json").is_file())
        self.assertEqual((self.assets / "geoip.dat").read_bytes(), self.old)
        self.assert_runtime_untouched()

    def test_installer_pending_refuses_update_before_download(self):
        (self.root / "pending").mkdir()
        downloader = mock.Mock(side_effect=AssertionError("must not download during installer recovery"))
        with self.assertRaises(geoip.UpdateError):
            self.updater(downloader).update()
        downloader.assert_not_called()
        self.assertEqual((self.assets / "geoip.dat").read_bytes(), self.old)

    def test_installer_and_updater_share_same_exclusive_lock(self):
        fd = os.open(self.root / ".lock", os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        downloader = mock.Mock(side_effect=AssertionError("must not download while locked"))
        with self.assertRaises(geoip.UpdateError):
            self.updater(downloader).update()
        downloader.assert_not_called()
        self.assertEqual((self.assets / "geoip.dat").read_bytes(), self.old)

    def test_interrupted_update_recovers_previous_database_and_metadata(self):
        previous_metadata = {"release": "older", "sha256": digest(self.old)}
        pending = self.root / "geoip-pending"
        pending.mkdir(mode=0o700)
        (pending / "geoip.dat").write_bytes(self.old)
        (pending / "metadata.json").write_text(json.dumps(previous_metadata))
        (pending / "manifest.json").write_text(json.dumps({
            "version": 1, "phase": "prepared", "previous_sha256": digest(self.old), "had_metadata": True}))
        (self.assets / "geoip.dat").write_bytes(self.new)
        (self.root / "geoip-update.json").write_text(json.dumps({"release": "interrupted"}))
        updater = self.updater()
        with mock.patch.object(updater, "activate") as activate:
            updater.recover_pending()
        activate.assert_called_once_with()
        self.assertEqual((self.assets / "geoip.dat").read_bytes(), self.old)
        self.assertEqual(json.loads((self.root / "geoip-update.json").read_text()), previous_metadata)
        self.assertFalse(pending.exists())
        self.assert_runtime_untouched()

    def test_committed_journal_cleans_up_without_rolling_back_working_database(self):
        pending = self.root / "geoip-pending"
        pending.mkdir(mode=0o700)
        (pending / "geoip.dat").write_bytes(self.old)
        (pending / "manifest.json").write_text(json.dumps({
            "version": 1, "phase": "committed", "previous_sha256": digest(self.old), "had_metadata": False}))
        (self.assets / "geoip.dat").write_bytes(self.new)
        updater = self.updater()
        with mock.patch.object(updater, "activate") as activate:
            updater.recover_pending()
        activate.assert_not_called()
        self.assertEqual((self.assets / "geoip.dat").read_bytes(), self.new)
        self.assertFalse(pending.exists())

    def test_validation_uses_candidate_asset_directory_and_existing_pinned_image(self):
        candidate = self.root / "candidate assets"
        candidate.mkdir()
        updater = self.updater()
        with mock.patch.object(updater, "command") as command:
            updater.validate_candidate(candidate, self.state)
        arguments = command.call_args_list[0].args[0]
        self.assertIn("--pull=never", arguments)
        self.assertIn("--network=none", arguments)
        self.assertIn("XRAY_LOCATION_ASSET=/usr/local/share/xray", arguments)
        self.assertIn("type=bind,src={},dst=/usr/local/etc/xray,readonly".format(self.root / "runtime"), arguments)
        self.assertIn("type=bind,src={},dst=/usr/local/share/xray,readonly".format(candidate), arguments)
        self.assertIn(self.state["image"], arguments)
        self.assertIn("-test", arguments)
        self.assertNotIn(self.state["private_key"], " ".join(arguments))
        name = arguments[arguments.index("--name") + 1]
        self.assertRegex(name, r"^vpn-cascade-geoip-validate-[a-f0-9]{12}$")
        self.assertEqual(command.call_args_list[1], mock.call(["docker", "rm", "-f", name], timeout=15))

    def test_timed_out_validation_removes_daemon_container_and_keeps_primary_error(self):
        updater = self.updater()
        missing = mock.Mock(returncode=1, stdout="Error response from daemon: No such container")
        with mock.patch.object(geoip.subprocess, "run", side_effect=[
                subprocess.TimeoutExpired(["docker", "run"], 120), missing]) as run:
            with self.assertRaisesRegex(geoip.UpdateError, "Не завершилась команда docker"):
                updater.validate_candidate(self.assets, self.state)
        validation, cleanup = run.call_args_list
        arguments = validation.args[0]
        name = arguments[arguments.index("--name") + 1]
        self.assertEqual(cleanup.args[0], ["docker", "rm", "-f", name])
        self.assertEqual(cleanup.kwargs["timeout"], 15)
        self.assertEqual((self.assets / "geoip.dat").read_bytes(), self.old)


class DownloadValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def decompress(self, compressed, expected, max_bytes=None):
        source = self.root / "geoip.dat.gz"
        destination = self.root / "geoip.dat"
        source.write_bytes(compressed)
        kwargs = {"max_bytes": max_bytes} if max_bytes is not None else {}
        geoip.decompress_gzip(source, destination, expected, **kwargs)
        return destination

    def test_valid_gzip_is_decoded_with_matching_uncompressed_digest(self):
        data = b"valid dat bytes" * 30
        destination = self.decompress(gzip.compress(data), digest(data))
        self.assertEqual(destination.read_bytes(), data)

    def test_published_checksum_mismatch_is_rejected(self):
        with self.assertRaises(geoip.UpdateError):
            self.decompress(gzip.compress(b"tampered database"), "0" * 64)

    def test_truncated_gzip_is_rejected(self):
        data = b"GeoIP payload" * 30
        with self.assertRaises(geoip.UpdateError):
            self.decompress(gzip.compress(data)[:-6], digest(data))

    def test_invalid_deflate_stream_is_reported_as_an_update_error(self):
        # Header is a valid gzip envelope, but its deflate body is corrupt.
        corrupt = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" + b"\xff" * 20
        with self.assertRaises(geoip.UpdateError):
            self.decompress(corrupt, "0" * 64)
        self.assertFalse((self.root / "geoip.dat").exists())

    def test_decompression_bomb_is_bounded(self):
        data = b"x" * 10000
        with self.assertRaises(geoip.UpdateError):
            self.decompress(gzip.compress(data), digest(data), max_bytes=128)

    def test_checksum_must_identify_expected_full_database(self):
        value = digest(b"payload")
        self.assertEqual(geoip.parse_checksum((value + "  geoip-full.dat\n").encode()), value)
        for text in (value + "  geoip.dat\n", "not-a-digest  geoip-full.dat\n",
                     value + "  geoip-full.dat\n" + value + "  another.dat\n"):
            with self.subTest(text=text):
                with self.assertRaises(geoip.UpdateError):
                    geoip.parse_checksum(text.encode())

    def test_download_pins_checksum_and_database_to_one_release_tag(self):
        tag = "20261122010000"
        data = b"full GeoIP payload"
        compressed = gzip.compress(data)
        urls = []
        release = {"tag_name": tag, "assets": [{"name": name} for name in
                   ("geoip-full.dat.gz", "geoip-full.dat.sha256sum", "geoip-full.dat.gz.sha256sum")]}

        def fetch(url, target, limit, deadline):
            urls.append(url)
            if url == geoip.LATEST_URL:
                target.write(json.dumps(release).encode())
            elif url.endswith(".gz.sha256sum"):
                target.write((digest(compressed) + "  geoip-full.dat.gz\n").encode())
            elif url.endswith(".sha256sum"):
                target.write((digest(data) + "  geoip-full.dat\n").encode())
            elif url.endswith(".gz"):
                target.write(compressed)
            else:
                self.fail("Unexpected download URL: " + url)

        target = self.root / "geoip.dat"
        with mock.patch.object(geoip, "fetch", side_effect=fetch):
            metadata = geoip.download_candidate(target)
        self.assertEqual(target.read_bytes(), data)
        self.assertEqual(metadata["release"], tag)
        base = "https://github.com/XTLS/Xray-rules-dat/releases/download/" + tag + "/"
        self.assertEqual(urls, [geoip.LATEST_URL, base + "geoip-full.dat.sha256sum",
                               base + "geoip-full.dat.gz.sha256sum", base + "geoip-full.dat.gz"])

    def test_compressed_checksum_mismatch_fails_before_decompression(self):
        data = b"full GeoIP payload"
        release = {"tag_name": "20261122010000", "assets": [{"name": name} for name in
                   ("geoip-full.dat.gz", "geoip-full.dat.sha256sum", "geoip-full.dat.gz.sha256sum")]}

        def fetch(url, target, limit, deadline):
            if url == geoip.LATEST_URL:
                target.write(json.dumps(release).encode())
            elif url.endswith(".gz.sha256sum"):
                target.write(("0" * 64 + "  geoip-full.dat.gz\n").encode())
            elif url.endswith(".sha256sum"):
                target.write((digest(data) + "  geoip-full.dat\n").encode())
            else:
                target.write(gzip.compress(data))

        target = self.root / "geoip.dat"
        with mock.patch.object(geoip, "fetch", side_effect=fetch), \
                mock.patch.object(geoip, "decompress_gzip") as decompress:
            with self.assertRaises(geoip.UpdateError):
                geoip.download_candidate(target)
        decompress.assert_not_called()
        self.assertFalse(target.exists())

    def test_release_metadata_requires_object_and_named_asset_objects(self):
        for data in (None, [], "release", {"assets": "not-list"},
                     {"tag_name": "20261122010000", "assets": [None]}):
            with self.subTest(data=data):
                with mock.patch.object(geoip, "fetch", side_effect=lambda url, target, limit, deadline:
                                       target.write(json.dumps(data).encode())):
                    with self.assertRaises(geoip.UpdateError):
                        geoip.download_candidate(self.root / "geoip.dat")

    def test_download_refuses_release_without_full_ruleset(self):
        release = {"tag_name": "20261122010000", "assets": [{"name": "geoip.dat.gz"}]}
        with mock.patch.object(geoip, "fetch", side_effect=lambda url, target, limit, deadline:
                               target.write(json.dumps(release).encode())) as fetch:
            with self.assertRaises(geoip.UpdateError):
                geoip.download_candidate(self.root / "geoip.dat")
        self.assertEqual(fetch.call_count, 1)

    def test_plain_http_source_and_downgrade_redirect_are_rejected(self):
        with mock.patch.object(geoip.urllib.request, "build_opener") as opener:
            with self.assertRaises(geoip.UpdateError):
                geoip.fetch("http://example.test/database", io.BytesIO(), 32, time.monotonic() + 10)
        opener.assert_not_called()
        with self.assertRaises(geoip.UpdateError):
            geoip.HTTPSOnlyRedirect().redirect_request(None, None, 302, "Found", {},
                                                       "http://example.test/database")

    def test_download_rejects_stream_larger_than_limit_without_content_length(self):
        response = mock.MagicMock()
        response.geturl.return_value = "https://example.test/database"
        response.headers = {}
        response.read.return_value = b"123456"
        response.__enter__.return_value = response
        opener = mock.Mock()
        opener.open.return_value = response
        target = io.BytesIO()
        with mock.patch.object(geoip.urllib.request, "build_opener", return_value=opener):
            with self.assertRaises(geoip.UpdateError):
                geoip.fetch("https://example.test/database", target, 5, time.monotonic() + 10)
        self.assertEqual(target.getvalue(), b"")


class CLIInterruptionTests(unittest.TestCase):
    def test_sigterm_returns_error_and_restores_original_signal_handler(self):
        original_handler = object()
        installed = []
        updater = mock.Mock()

        def install(sig, handler):
            installed.append((sig, handler))
            return original_handler

        def interrupt_update():
            handler = installed[-1][1]
            handler(geoip.signal.SIGTERM, None)

        updater.update.side_effect = interrupt_update
        stderr = io.StringIO()
        with mock.patch.object(geoip.os, "geteuid", return_value=0), \
                mock.patch.object(geoip, "Updater", return_value=updater), \
                mock.patch.object(geoip.signal, "getsignal", return_value=original_handler), \
                mock.patch.object(geoip.signal, "signal", side_effect=install), \
                mock.patch("sys.stderr", new=stderr), mock.patch("sys.stdout", new=io.StringIO()):
            code = geoip.main([])
        self.assertEqual(code, 1)
        self.assertEqual(installed[0][0], geoip.signal.SIGTERM)
        self.assertTrue(callable(installed[0][1]))
        self.assertEqual(installed[-1], (geoip.signal.SIGTERM, original_handler))
        self.assertIn("SIGTERM", stderr.getvalue())

    def test_read_only_status_never_installs_signal_handler(self):
        updater = mock.Mock()
        updater.status.return_value = {"enabled": True}
        with mock.patch.object(geoip.os, "geteuid", return_value=1234), \
                mock.patch.object(geoip, "Updater", return_value=updater), \
                mock.patch.object(geoip.signal, "getsignal") as getsignal, \
                mock.patch.object(geoip.signal, "signal") as signal, \
                mock.patch("sys.stdout", new=io.StringIO()):
            code = geoip.main(["--check"])
        self.assertEqual(code, 0)
        updater.status.assert_called_once_with()
        updater.update.assert_not_called()
        getsignal.assert_not_called()
        signal.assert_not_called()


if __name__ == "__main__":
    unittest.main()
