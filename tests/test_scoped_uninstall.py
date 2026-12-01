"""Choosing one deletion target must never contact or report removal of its peer."""
import copy
import unittest
from unittest import mock

from vpn_cascade import config, uninstall
from vpn_cascade.errors import SetupError
from test_uninstall_controller import FakeSession, UninstallFixture


class ScopedUninstallTests(UninstallFixture):
    def test_selected_server_is_the_only_upload_action_and_cleanup_target(self):
        for role, location in (("ru", "российского"), ("arm", "зарубежного")):
            self.uploads, self.requests = [], []
            with self.subTest(role=role), self.remote() as (output, errors):
                result = uninstall.uninstall_all(self.cfg, self.path, {}, assume_yes=True, target=role)
            self.assertIs(result["ok"], True)
            self.assertEqual(self.uploads, [role])
            self.assertEqual(self.requests, [(role, "uninstall", {})])
            self.assertEqual(set(result["servers"]), {role})
            self.assert_cleaned([role])
            report = output.getvalue() + errors.getvalue()
            self.assertIn("VPN удалён с " + location + " сервера.", report)
            self.assertNotIn("обоих", report)
            self.assertNotIn(self.cfg["servers"]["arm" if role == "ru" else "ru"]["host"], report)
            self.assert_local_unchanged()

    def test_confirmation_displays_only_the_selected_address_and_cancel_makes_no_connection(self):
        for role in ("arm", "ru"):
            with self.subTest(role=role), self.remote() as (output, errors), \
                    mock.patch.object(uninstall.UI, "prompt", return_value="cancel") as confirm:
                result = uninstall.uninstall_all(self.cfg, self.path, {}, target=role)
            self.assertTrue(result["cancelled"])
            self.assertFalse(FakeSession.instances)
            self.assertFalse(self.uploads)
            self.assertFalse(self.requests)
            report = output.getvalue() + errors.getvalue()
            self.assertIn(self.cfg["servers"][role]["host"], report)
            self.assertNotIn(self.cfg["servers"]["arm" if role == "ru" else "ru"]["host"], report)
            self.assertIn("DELETE", str(confirm.call_args))
            self.assert_local_unchanged()

    def test_selected_server_failure_does_not_attempt_the_other_server(self):
        def fail(session, directory, role, action, **parameters):
            self.requests.append((role, action, parameters))
            raise SetupError("failure-for-" + role)

        for role, location in (("arm", "зарубежного"), ("ru", "российского")):
            self.uploads, self.requests = [], []
            with self.subTest(role=role), self.remote(invoke=fail) as (output, errors), \
                    self.assertRaisesRegex(SetupError, "с " + location + " сервера"):
                uninstall.uninstall_all(self.cfg, self.path, {}, target=role, assume_yes=True)
            self.assertEqual(self.uploads, [role])
            self.assertEqual(self.requests, [(role, "uninstall", {})])
            self.assert_cleaned([role])
            self.assertNotIn("VPN удалён", output.getvalue() + errors.getvalue())
            self.assert_local_unchanged()

    def test_all_removes_only_the_available_server_in_a_partial_config(self):
        for role in ("arm", "ru"):
            self.uploads, self.requests = [], []
            partial = copy.deepcopy(self.cfg)
            partial["servers"] = {role: partial["servers"][role]}
            config.save_config(self.path, partial)
            before = self.path.read_bytes()
            with self.subTest(role=role), self.remote() as (output, errors):
                result = uninstall.uninstall_all(partial, self.path, {}, target="all", assume_yes=True)
            self.assertIs(result["ok"], True)
            self.assertEqual(self.requests, [(role, "uninstall", {})])
            self.assert_cleaned([role])
            self.assertEqual(self.path.read_bytes(), before)
            self.assertNotIn("обоих", output.getvalue() + errors.getvalue())

    def test_missing_selected_server_is_rejected_before_confirmation_or_connection(self):
        for role in ("arm", "ru"):
            partial = copy.deepcopy(self.cfg)
            partial["servers"].pop(role)
            with self.subTest(role=role), \
                    mock.patch.object(uninstall.UI, "prompt") as confirm, \
                    mock.patch.object(uninstall, "SSHSession") as session, \
                    self.assertRaises(SetupError):
                uninstall.uninstall_all(partial, self.path, {}, target=role)
            confirm.assert_not_called()
            session.assert_not_called()

    def test_invalid_selection_never_broadens_to_all_servers(self):
        for target in ("", "RU", "unknown", None, 1, ["ru"]):
            with self.subTest(target=target), \
                    mock.patch.object(uninstall.UI, "prompt") as confirm, \
                    mock.patch.object(uninstall, "SSHSession") as session, \
                    self.assertRaises(SetupError):
                uninstall.uninstall_all(self.cfg, self.path, {}, target=target, assume_yes=True)
            confirm.assert_not_called()
            session.assert_not_called()
            self.assert_local_unchanged()


if __name__ == "__main__":
    unittest.main()
