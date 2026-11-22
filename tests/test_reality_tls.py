"""REALITY regression: a valid TLS-only peer must not need to answer HTTP."""

import contextlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

import traffic_tests as traffic


class LocalBudget(traffic.Budget):
    """Run the local regression fixture with the test runner's interpreter.

    Production probes run on Linux VPS using its python3. On macOS the system
    python3 may differ from the Homebrew interpreter running these tests.
    """
    def run(self, args, timeout=10, binary=False):
        args = list(args)
        if args and args[0] == "python3":
            args[0] = sys.executable
        return super().run(args, timeout=timeout, binary=binary)


class RealityTLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("openssl is required for the local TLS regression fixture")
        cls.temp = tempfile.TemporaryDirectory()
        cls.certificate = Path(cls.temp.name) / "certificate.pem"
        cls.key = Path(cls.temp.name) / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=localhost", "-addext",
                        "subjectAltName=DNS:localhost", "-keyout", str(cls.key),
                        "-out", str(cls.certificate)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    @contextlib.contextmanager
    def tls_only_server(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(str(self.certificate), str(self.key))
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.listen(1)
        listener.settimeout(10)
        observed = {"application_bytes": b""}

        def serve():
            try:
                connection, _ = listener.accept()
                connection.settimeout(3)
                with context.wrap_socket(connection, server_side=True) as secured:
                    observed["protocol"] = secured.version()
                    # The fixture deliberately never sends an HTTP response.
                    observed["application_bytes"] = secured.recv(1)
            except (OSError, ssl.SSLError) as error:
                observed["error"] = str(error)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield port, observed
        finally:
            listener.close()
            thread.join(timeout=4)

    @unittest.skipUnless(ssl.HAS_TLSv1_3, "The local Python SSL library lacks TLS 1.3")
    def test_tls_only_target_succeeds_with_zero_http_bytes(self):
        with self.tls_only_server() as (port, observed):
            with mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(self.certificate)}):
                result = traffic.tls_target_check(LocalBudget(20), "localhost", port)
        self.assertEqual(result["status"], "ok", result)
        self.assertEqual(result["protocol"], "TLSv1.3")
        self.assertEqual(result["stage"], "TLS")
        self.assertEqual(result["ip"], "127.0.0.1")
        self.assertFalse(result["http_tested"])
        self.assertEqual(observed["protocol"], "TLSv1.3")
        self.assertEqual(observed["application_bytes"], b"")
        self.assertIn("localhost", result["detail"])

    @unittest.skipUnless(ssl.HAS_TLSv1_3, "The local Python SSL library lacks TLS 1.3")
    def test_certificate_validation_is_not_disabled(self):
        with self.tls_only_server() as (port, observed):
            env = {key: value for key, value in os.environ.items()
                   if key not in ("SSL_CERT_FILE", "SSL_CERT_DIR")}
            with mock.patch.dict(os.environ, env, clear=True):
                result = traffic.tls_target_check(LocalBudget(20), "localhost", port)
        self.assertEqual(result["status"], "fail", result)
        self.assertEqual(result["stage"], "TLS")
        self.assertEqual(result["error_type"], "certificate_error")
        self.assertFalse(result["http_tested"])

    def run_program(self, prelude):
        result = subprocess.run([sys.executable, "-c", prelude + "\n" + traffic.TLS_PROBE_PROGRAM,
                                 "example.com", "443"], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3, check=True)
        return json.loads(result.stdout)

    def test_dns_timeout_is_distinguished_before_any_tcp(self):
        result = self.run_program("""
import subprocess
def unavailable_dns(*args, **kwargs):
    raise subprocess.TimeoutExpired(args[0], 3)
subprocess.run = unavailable_dns
""")
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["stage"], "DNS")
        self.assertEqual(result["error_type"], "timeout")
        self.assertEqual(result["attempts"], [])

    def test_tcp_timeout_is_distinguished_from_tls(self):
        result = self.run_program("""
import socket, ssl, subprocess, types
subprocess.run = lambda *a, **k: types.SimpleNamespace(returncode=0, stdout='["1.1.1.1", "8.8.8.8"]', stderr='')
ssl.create_default_context = lambda: types.SimpleNamespace(set_alpn_protocols=lambda values: None)
def connect_timeout(*args, **kwargs):
    raise TimeoutError('TCP connect timeout')
socket.create_connection = connect_timeout
""")
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["stage"], "TCP")
        self.assertEqual(result["error_type"], "timeout")
        self.assertEqual(len(result["attempts"]), 2)

    def test_tls_timeout_is_distinguished_after_tcp_connects(self):
        result = self.run_program("""
import socket, ssl, subprocess, types
subprocess.run = lambda *a, **k: types.SimpleNamespace(returncode=0, stdout='["1.1.1.1"]', stderr='')
socket.create_connection = lambda *a, **k: types.SimpleNamespace(settimeout=lambda value: None, close=lambda: None)
class TLSContext:
    def set_alpn_protocols(self, values):
        pass
    def wrap_socket(self, *args, **kwargs):
        raise TimeoutError('TLS handshake timeout')
ssl.create_default_context = TLSContext
""")
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["stage"], "TLS")
        self.assertEqual(result["error_type"], "timeout")
        self.assertEqual(result["attempts"][0]["stage"], "TLS")

    def test_public_helper_decodes_stage_and_uses_bounded_subprocess(self):
        budget = types.SimpleNamespace(run=mock.Mock(return_value=(0, json.dumps({
            "status": "fail", "stage": "TLS", "error_type": "timeout", "error": "handshake timeout",
            "ip": "1.1.1.1", "seconds": 3.001, "attempts": []}), "")))
        result = traffic.tls_target_check(budget, "example.com")
        self.assertIn("TCP установлен", result["detail"])
        self.assertIn("example.com", result["detail"])
        self.assertEqual(budget.run.call_args.kwargs["timeout"], 11)
        self.assertFalse(result["http_tested"])


if __name__ == "__main__":
    unittest.main()
