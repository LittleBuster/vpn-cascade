"""DNS endpoints and independent REALITY names must survive profile export."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from urllib.parse import parse_qs, urlsplit
from unittest import mock

import remote_worker
from vpn_cascade import config, profiles


ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("domain_profile_runtime", ROOT / "server/cascade.py")
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


def russian_state(host="vpn.example.com", sni="ya.ru"):
    return {"role": "ru", "host": host, "port": 443, "sni": sni,
            "public_key": "R" * 43, "short_id": "00112233",
            "users": [{"name": "user1", "uuid": "11111111-1111-4111-8111-111111111111"}],
            "armenia": {"host": "1.1.1.1", "port": 443, "sni": "www.microsoft.com"}}


def context(state):
    return {"endpoint": runtime.endpoint(state), "users": copy.deepcopy(state["users"])}


class DomainProfileTests(unittest.TestCase):
    def test_domain_and_russian_mask_are_exported_without_resolving_or_using_arm_mask(self):
        state = russian_state()
        with mock.patch.object(runtime.socket, "getaddrinfo", side_effect=AssertionError("Export must not resolve DNS")):
            result = remote_worker.profiles(runtime, state)[0]
        link = urlsplit(result["link"])
        self.assertEqual(link.hostname, "vpn.example.com")
        self.assertEqual(parse_qs(link.query)["sni"], ["ya.ru"])
        outbound = result["config"]["outbounds"][0]
        self.assertEqual(outbound["settings"]["address"], "vpn.example.com")
        self.assertEqual(outbound["streamSettings"]["realitySettings"]["serverName"], "ya.ru")

    def test_exported_domain_profile_matches_current_diagnostics(self):
        state = russian_state()
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(profiles, "UI"):
            path = Path(temporary) / "vpn.cfg"
            profiles.save_profiles(path, {"profiles": remote_worker.profiles(runtime, state)})
            self.assertEqual(profiles.inspect_local_profiles(path, context(state))[0]["status"], "ok")
            saved_json = json.loads((path.parent / "vpn-clients/user1.json").read_text())
            self.assertEqual(saved_json["outbounds"][0]["settings"]["address"], state["host"])

    def test_changed_mask_marks_old_profile_stale_and_reexport_keeps_uuid(self):
        state = russian_state()
        changed = russian_state(sni="www.apple.com")
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(profiles, "UI"):
            path = Path(temporary) / "vpn.cfg"
            profiles.save_profiles(path, {"profiles": remote_worker.profiles(runtime, state)})
            self.assertEqual(profiles.inspect_local_profiles(path, context(changed))[0]["status"], "fail")
            profiles.save_profiles(path, {"profiles": remote_worker.profiles(runtime, changed)})
            self.assertEqual(profiles.inspect_local_profiles(path, context(changed))[0]["status"], "ok")
            link = urlsplit((path.parent / "vpn-clients/user1.txt").read_text().strip())
            self.assertEqual(link.username, state["users"][0]["uuid"])
            self.assertEqual(parse_qs(link.query)["sni"], ["www.apple.com"])

    def test_idna_address_normalization_matches_local_and_server_layers(self):
        value = "VPN.ПРИМЕР.РФ."
        local = config.server_address(value, allow_domain=True)
        server = runtime.server_address(value, allow_domain=True)
        self.assertEqual(local, server)
        result = remote_worker.profiles(runtime, russian_state(host=server))[0]
        self.assertEqual(urlsplit(result["link"]).hostname, local)


if __name__ == "__main__":
    unittest.main()
