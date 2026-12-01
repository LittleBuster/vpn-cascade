"""Full cascade diagnostics need credentials for both configured nodes."""
import unittest
from unittest import mock

from vpn_cascade import diagnostics
from vpn_cascade.errors import SetupError


class PartialDiagnosticConfigTests(unittest.TestCase):
    def test_missing_peer_fails_before_ssh_or_report_creation(self):
        for role, host in (("arm", "9.9.9.9"), ("ru", "8.8.8.8")):
            config = {"version": 1, "servers": {role: {"host": host, "password": "fixture-password"}}}
            with self.subTest(role=role), \
                    mock.patch.object(diagnostics, "SSHSession") as session, \
                    mock.patch.object(diagnostics, "write_traffic_report") as report:
                with self.assertRaises(SetupError):
                    diagnostics.diagnose_traffic(config, "/not-created/vpn.cfg", {})
                session.assert_not_called()
                report.assert_not_called()


if __name__ == "__main__":
    unittest.main()
