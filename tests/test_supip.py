"""End-to-end and unit tests for supip."""

from __future__ import annotations

import base64
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from supip import keygen
from supip.client import normalize_server_url, send_heartbeat
from supip.crypto_util import (
    CryptoError,
    encrypt_and_sign,
    generate_keypairs,
    load_key_bundle,
    verify_and_decrypt,
)
from supip.notifier import EmailConfig, EmailNotifier
from supip.server import NodeStore, SupipHTTPServer
from supip.sysinfo import collect_metrics, get_memory_mib


class CryptoTests(unittest.TestCase):
    def test_roundtrip_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rc = keygen.main(["-o", td])
            self.assertEqual(rc, 0)
            srv_bundle = load_key_bundle(os.path.join(td, "server.pem"))
            cli_bundle = load_key_bundle(os.path.join(td, "client.pem"))

        payload = {
            "id": "win-office-01",
            "ts": int(time.time()),
            "st": 1,
            "mu": 4096,
            "mt": 16384,
            "up": 3600,
            "lan": ["192.168.1.25"],
            "os": "win",
            "iv": 60,
        }
        wire = encrypt_and_sign(payload, cli_bundle)
        # Verify minimal traffic budget (< 1200 bytes)
        self.assertLess(len(wire), 1200)

        decoded, nonce = verify_and_decrypt(wire, srv_bundle)
        self.assertEqual(decoded, payload)
        self.assertTrue(len(nonce) > 0)

        # Tamper with ciphertext
        env = json.loads(wire.decode("ascii"))
        env["c"] = "A" + env["c"][1:]
        with self.assertRaises(CryptoError):
            verify_and_decrypt(json.dumps(env).encode("ascii"), srv_bundle)

        # Wrong keypair must be rejected
        _, other_client_pem = generate_keypairs(2048)
        with tempfile.TemporaryDirectory() as td:
            other_path = os.path.join(td, "other.pem")
            with open(other_path, "wb") as f:
                f.write(other_client_pem)
            other_bundle = load_key_bundle(other_path)
        bad_wire = encrypt_and_sign(payload, other_bundle)
        with self.assertRaises(CryptoError):
            verify_and_decrypt(bad_wire, srv_bundle)


class SysinfoAndClientUtilTests(unittest.TestCase):
    def test_collect_metrics(self) -> None:
        used, total = get_memory_mib()
        self.assertGreater(total, 0)
        self.assertGreaterEqual(used, 0)
        self.assertLessEqual(used, total)

        m = collect_metrics(node_id="test-node", interval=300)
        self.assertEqual(m["id"], "test-node")
        self.assertEqual(m["iv"], 300)
        self.assertEqual(m["st"], 1)
        self.assertIsInstance(m["lan"], list)

    def test_normalize_server_url(self) -> None:
        url, host, port = normalize_server_url("1.2.3.4:8787")
        self.assertEqual(url, "http://1.2.3.4:8787/api/report")
        self.assertEqual(host, "1.2.3.4")
        self.assertEqual(port, 8787)

        url2, host2, port2 = normalize_server_url("https://monitor.example.com/supip")
        self.assertEqual(url2, "https://monitor.example.com/supip/api/report")
        self.assertEqual(host2, "monitor.example.com")
        self.assertEqual(port2, 443)


class EndToEndServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.td = self.tmpdir.name
        keygen.main(["-o", self.td])
        self.srv_bundle = load_key_bundle(os.path.join(self.td, "server.pem"))
        self.cli_bundle = load_key_bundle(os.path.join(self.td, "client.pem"))
        self.store = NodeStore(os.path.join(self.td, "test.db"))
        self.httpd = SupipHTTPServer(
            ("127.0.0.1", 0),
            store=self.store,
            bundle=self.srv_bundle,
            auth_user="admin",
            auth_password="secret-password",
            trust_proxy=True,
            max_clock_skew=60,
        )
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.store.close()
        self.tmpdir.cleanup()

    def _auth_header(self, user: str = "admin", pwd: str = "secret-password") -> dict[str, str]:
        tok = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {tok}"}

    def _post_raw(self, body: bytes, extra_headers: dict[str, str] | None = None) -> tuple[int, str]:
        headers = {"Content-Type": "application/json"}
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(f"{self.base_url}/api/report", data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, exc.read().decode("utf-8")
            finally:
                exc.close()

    def test_report_auth_ip_change_replay_and_delete(self) -> None:
        # 1. Health endpoint works without auth
        with urllib.request.urlopen(f"{self.base_url}/health", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(resp.read().decode("utf-8")), {"status": "ok"})

        # 2. Dashboard and /api/nodes require Basic Auth
        for path in ("/", "/api/nodes"):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{self.base_url}{path}", timeout=5)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

        # 3. Valid client heartbeat succeeds with tiny 8-byte response
        payload1 = {
            "id": "home-win",
            "ts": int(time.time()),
            "st": 1,
            "mu": 5120,
            "mt": 16384,
            "up": 7200,
            "lan": ["192.168.10.5"],
            "os": "win",
            "iv": 60,
        }
        wire1 = encrypt_and_sign(payload1, self.cli_bundle)
        code, body = self._post_raw(wire1, {"X-Forwarded-For": "203.0.113.10"})
        self.assertEqual(code, 200)
        self.assertEqual(body, '{"ok":1}')

        # 4. Exact replay of wire1 must be rejected with 409
        code_rep, _ = self._post_raw(wire1, {"X-Forwarded-For": "203.0.113.10"})
        self.assertEqual(code_rep, 409)

        # 5. Stale timestamp must be rejected with 400
        stale_payload = dict(payload1, ts=int(time.time()) - 500)
        code_stale, _ = self._post_raw(encrypt_and_sign(stale_payload, self.cli_bundle))
        self.assertEqual(code_stale, 400)

        # 6. Simulated WAN + LAN IP change is detected and logged in ip_history
        payload2 = dict(payload1, ts=int(time.time()), lan=["192.168.20.8"], mu=6000)
        wire2 = encrypt_and_sign(payload2, self.cli_bundle)
        code2, body2 = self._post_raw(wire2, {"X-Forwarded-For": "198.51.100.42"})
        self.assertEqual(code2, 200)
        self.assertEqual(body2, '{"ok":1}')

        # 7. Verify via authenticated /api/nodes
        req = urllib.request.Request(f"{self.base_url}/api/nodes", headers=self._auth_header())
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))

        self.assertEqual(len(data["nodes"]), 1)
        node = data["nodes"][0]
        self.assertEqual(node["node_id"], "home-win")
        self.assertTrue(node["online"])
        self.assertEqual(node["wan_ip"], "198.51.100.42")
        self.assertEqual(node["lan_ips"], ["192.168.20.8"])
        self.assertEqual(node["mem_used_mib"], 6000)
        self.assertEqual(node["wan_change_count"], 1)

        history = data["history"]
        self.assertEqual(len(history), 2)
        kinds = {h["kind"]: (h["old_ip"], h["new_ip"]) for h in history}
        self.assertEqual(kinds["wan"], ("203.0.113.10", "198.51.100.42"))
        self.assertEqual(kinds["lan"], ("192.168.10.5", "192.168.20.8"))

        # 8. Dashboard HTML loads with Basic Auth
        req_ui = urllib.request.Request(f"{self.base_url}/", headers=self._auth_header())
        with urllib.request.urlopen(req_ui, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            html = resp.read().decode("utf-8")
            self.assertIn("supip", html)

        # 9. Client helper send_heartbeat works end-to-end
        ok, status, resp_text = send_heartbeat(
            f"{self.base_url}/api/report",
            self.cli_bundle,
            collect_metrics(node_id="linux-box", interval=300),
        )
        self.assertTrue(ok)
        self.assertEqual(status, 200)
        self.assertEqual(resp_text, '{"ok":1}')

        # 10. Delete node via authenticated DELETE
        req_del = urllib.request.Request(
            f"{self.base_url}/api/nodes/home-win",
            headers=self._auth_header(),
            method="DELETE",
        )
        with urllib.request.urlopen(req_del, timeout=5) as resp:
            self.assertEqual(resp.status, 200)

        data_after = self.store.list_dashboard_data()
        remaining_ids = [n["node_id"] for n in data_after["nodes"]]
        self.assertEqual(remaining_ids, ["linux-box"])

        # 11. Offline status detection when last_seen is old
        future = int(time.time()) + 1000
        data_future = self.store.list_dashboard_data(now_ts=future)
        self.assertFalse(data_future["nodes"][0]["online"])


class EmailAlertTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.td = self.tmpdir.name
        keygen.main(["-o", self.td])
        self.srv_bundle = load_key_bundle(os.path.join(self.td, "server.pem"))
        self.cli_bundle = load_key_bundle(os.path.join(self.td, "client.pem"))
        self.store = NodeStore(os.path.join(self.td, "alerts.db"))
        self.sent_emails: list[tuple[list[str], str, str]] = []

        def fake_send(recipients: list[str], subject: str, body: str) -> None:
            self.sent_emails.append((list(recipients), subject, body))

        email_cfg = EmailConfig.from_dict(
            {
                "enabled": True,
                "smtp_host": "smtp.example.com",
                "smtp_port": 465,
                "security": "ssl",
                "username": "bot@example.com",
                "password": "secret",
                "from": "supip <bot@example.com>",
                "to": ["all-admin@example.com"],
                "recipients": [
                    {
                        "email": "ip-watcher@example.com",
                        "events": ["ip_change"],
                        "nodes": ["*"],
                    },
                    {
                        "email": "prod-oncall@example.com",
                        "events": ["offline", "online"],
                        "nodes": ["prod-*"],
                    },
                ],
                "events": {
                    "wan_ip_change": True,
                    "lan_ip_change": True,
                    "offline": True,
                    "online_recovery": True,
                },
                "cooldown_seconds": 0,
            }
        )
        self.notifier = EmailNotifier(email_cfg, send_func=fake_send)
        self.httpd = SupipHTTPServer(
            ("127.0.0.1", 0),
            store=self.store,
            bundle=self.srv_bundle,
            auth_user="admin",
            auth_password="pw",
            trust_proxy=True,
            notifier=self.notifier,
            watchdog_interval=60.0,
        )
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.store.close()
        self.tmpdir.cleanup()

    def _auth_header(self) -> dict[str, str]:
        tok = base64.b64encode(b"admin:pw").decode("ascii")
        return {"Authorization": f"Basic {tok}"}

    def _report(self, node_id: str, wan_ip: str, lan_ip: str) -> None:
        payload = {
            "id": node_id,
            "ts": int(time.time()),
            "st": 1,
            "mu": 2048,
            "mt": 8192,
            "up": 1200,
            "lan": [lan_ip],
            "os": "linux",
            "iv": 60,
        }
        wire = encrypt_and_sign(payload, self.cli_bundle)
        req = urllib.request.Request(
            f"{self.base_url}/api/report",
            data=wire,
            headers={"Content-Type": "application/json", "X-Forwarded-For": wan_ip},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)

    def test_ip_change_offline_recovery_and_permissions(self) -> None:
        # 1. Initial report -> no alert emails yet
        self._report("prod-web-1", "203.0.113.1", "10.0.0.5")
        self.notifier.flush()
        self.assertEqual(len(self.sent_emails), 0)

        # 2. WAN IP change -> all-admin + ip-watcher notified (NOT prod-oncall)
        self._report("prod-web-1", "203.0.113.99", "10.0.0.5")
        self.notifier.flush()
        self.assertEqual(len(self.sent_emails), 1)
        recips, subj, body = self.sent_emails[0]
        self.assertEqual(set(recips), {"all-admin@example.com", "ip-watcher@example.com"})
        self.assertIn("公网 IP", subj)
        self.assertIn("203.0.113.99", body)

        # 3. Trigger offline watchdog in the future -> all-admin + prod-oncall notified (NOT ip-watcher)
        future_ts = int(time.time()) + 500
        count = self.httpd.check_offline_nodes(now_ts=future_ts)
        self.assertEqual(count, 1)
        self.notifier.flush()
        self.assertEqual(len(self.sent_emails), 2)
        recips_off, subj_off, _ = self.sent_emails[1]
        self.assertEqual(set(recips_off), {"all-admin@example.com", "prod-oncall@example.com"})
        self.assertIn("断开", subj_off)

        # 4. Calling watchdog again while still offline must NOT duplicate alert
        self.assertEqual(self.httpd.check_offline_nodes(now_ts=future_ts + 60), 0)
        self.notifier.flush()
        self.assertEqual(len(self.sent_emails), 2)

        # 5. Node reports again -> recovery email sent to all-admin + prod-oncall
        self._report("prod-web-1", "203.0.113.99", "10.0.0.5")
        self.notifier.flush()
        self.assertEqual(len(self.sent_emails), 3)
        recips_rec, subj_rec, _ = self.sent_emails[2]
        self.assertEqual(set(recips_rec), {"all-admin@example.com", "prod-oncall@example.com"})
        self.assertIn("恢复", subj_rec)

        # 6. Non-prod node goes offline -> prod-oncall should NOT receive dev-mac's alert
        self._report("dev-mac", "198.51.100.2", "192.168.1.9")
        self.httpd.check_offline_nodes(now_ts=int(time.time()) + 500)
        self.notifier.flush()
        dev_emails = [e for e in self.sent_emails if "dev-mac" in e[1]]
        self.assertEqual(len(dev_emails), 1)
        self.assertEqual(dev_emails[0][0], ["all-admin@example.com"])

        # 7. Test email endpoint requires Basic Auth and sends to all configured recipients
        req_unauth = urllib.request.Request(f"{self.base_url}/api/test-email", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req_unauth, timeout=5)
        self.assertEqual(ctx.exception.code, 401)
        ctx.exception.close()

        before_test = len(self.sent_emails)
        req_ok = urllib.request.Request(
            f"{self.base_url}/api/test-email",
            headers=self._auth_header(),
            method="POST",
        )
        with urllib.request.urlopen(req_ok, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            res = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(res["ok"], 1)
        self.assertEqual(len(self.sent_emails), before_test + 1)
        self.assertEqual(
            set(self.sent_emails[-1][0]),
            {"all-admin@example.com", "ip-watcher@example.com", "prod-oncall@example.com"},
        )


if __name__ == "__main__":
    unittest.main()
