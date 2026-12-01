"""Removal must work without loading installation or recovery code."""
import unittest
from unittest import mock

import remote_worker
import uninstall


class UninstallDispatchTests(unittest.TestCase):
    def test_removal_does_not_load_installer_even_if_missing(self):
        for role in ("ru", "arm"):
            report = {"ok": True, "role": role, "removed": [], "protected": [], "warnings": []}
            with self.subTest(role=role), \
                    mock.patch.object(uninstall, "uninstall", return_value=report) as remove, \
                    mock.patch.object(remote_worker, "load_runtime", side_effect=AssertionError("installer loaded")):
                result = remote_worker.execute({"role": role, "action": "uninstall", "installer": "/missing.sh"})
                remove.assert_called_once_with(role)
                self.assertEqual(result, {"action": "uninstall", **report})

    def test_invalid_role_is_rejected_before_removal(self):
        with mock.patch.object(uninstall, "uninstall") as remove:
            with self.assertRaises(remote_worker.WorkerError):
                remote_worker.execute({"role": "other", "action": "uninstall"})
            remove.assert_not_called()


if __name__ == "__main__":
    unittest.main()
