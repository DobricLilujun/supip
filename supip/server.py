"""Lightweight Linux HTTP server for supip: receives RSA-encrypted reports and serves Web UI."""

from __future__ import annotations

import argparse
import base64
import hmac
import ipaddress
import json
import logging
import os
import secrets
import signal
import sqlite3
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .crypto_util import CryptoError, KeyBundle, load_key_bundle, verify_and_decrypt
from .notifier import EmailConfig, EmailNotifier
from .web_ui import DASHBOARD_HTML

LOG = logging.getLogger("supip.server")
MAX_BODY_BYTES = 16 * 1024  # 16 KiB hard limit for DoS protection
MAX_HISTORY_ROWS = 500


class NodeStore:
    """Thread-safe SQLite store for node status and IP change history."""

    def __init__(self, db_path: str) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS nodes (
                    node_id TEXT PRIMARY KEY,
                    os_tag TEXT NOT NULL DEFAULT '',
                    status INTEGER NOT NULL DEFAULT 1,
                    mem_used_mib INTEGER NOT NULL DEFAULT 0,
                    mem_total_mib INTEGER NOT NULL DEFAULT 0,
                    uptime_sec INTEGER NOT NULL DEFAULT 0,
                    lan_ips TEXT NOT NULL DEFAULT '[]',
                    wan_ip TEXT NOT NULL DEFAULT '',
                    interval_sec INTEGER NOT NULL DEFAULT 60,
                    client_ts INTEGER NOT NULL DEFAULT 0,
                    last_seen INTEGER NOT NULL DEFAULT 0,
                    first_seen INTEGER NOT NULL DEFAULT 0,
                    ip_changed_at INTEGER NOT NULL DEFAULT 0,
                    wan_change_count INTEGER NOT NULL DEFAULT 0,
                    alert_offline INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            # Lightweight schema migration for existing SQLite databases
            cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(nodes)").fetchall()
            }
            if "alert_offline" not in cols:
                self._conn.execute(
                    "ALTER TABLE nodes ADD COLUMN alert_offline INTEGER NOT NULL DEFAULT 0"
                )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ip_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    node_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    old_ip TEXT NOT NULL,
                    new_ip TEXT NOT NULL,
                    changed_at INTEGER NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_ip_history_time ON ip_history(changed_at DESC)"
            )

    def upsert_report(self, payload: dict[str, Any], wan_ip: str, now_ts: int) -> dict[str, Any]:
        node_id = str(payload.get("id", "")).strip()[:64]
        if not node_id:
            raise ValueError("Missing node id")

        os_tag = str(payload.get("os", "")).strip()[:16]
        status = int(payload.get("st", 1))
        mem_used = max(0, int(payload.get("mu", 0)))
        mem_total = max(0, int(payload.get("mt", 0)))
        uptime_sec = max(0, int(payload.get("up", 0)))
        interval_sec = max(10, min(86400, int(payload.get("iv", 60))))
        client_ts = int(payload.get("ts", now_ts))

        raw_lan = payload.get("lan", [])
        lan_ips: list[str] = []
        if isinstance(raw_lan, list):
            for item in raw_lan[:10]:
                s = str(item).strip()[:45]
                if s and s not in lan_ips:
                    lan_ips.append(s)
        lan_json = json.dumps(lan_ips, separators=(",", ":"))
        primary_lan = lan_ips[0] if lan_ips else ""

        events: dict[str, Any] = {
            "node_id": node_id,
            "os_tag": os_tag,
            "wan_ip": wan_ip,
            "lan_ips": lan_ips,
            "mem_used_mib": mem_used,
            "mem_total_mib": mem_total,
            "wan_changed": None,
            "lan_changed": None,
            "recovered_from_offline": False,
            "downtime_sec": 0,
        }

        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT wan_ip, lan_ips, first_seen, last_seen, ip_changed_at, "
                "wan_change_count, alert_offline FROM nodes WHERE node_id = ?",
                (node_id,),
            ).fetchone()

            if row is None:
                self._conn.execute(
                    """
                    INSERT INTO nodes (
                        node_id, os_tag, status, mem_used_mib, mem_total_mib,
                        uptime_sec, lan_ips, wan_ip, interval_sec, client_ts,
                        last_seen, first_seen, ip_changed_at, wan_change_count, alert_offline
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0)
                    """,
                    (
                        node_id,
                        os_tag,
                        status,
                        mem_used,
                        mem_total,
                        uptime_sec,
                        lan_json,
                        wan_ip,
                        interval_sec,
                        client_ts,
                        now_ts,
                        now_ts,
                    ),
                )
                LOG.info("New node registered: id=%s wan=%s lan=%s", node_id, wan_ip, primary_lan)
            else:
                prev_wan = row["wan_ip"]
                try:
                    prev_lans = json.loads(row["lan_ips"])
                    prev_primary_lan = prev_lans[0] if prev_lans else ""
                except Exception:
                    prev_primary_lan = ""

                ip_changed_at = row["ip_changed_at"]
                wan_change_count = row["wan_change_count"]

                if int(row["alert_offline"] or 0) == 1:
                    events["recovered_from_offline"] = True
                    events["downtime_sec"] = max(0, now_ts - int(row["last_seen"] or now_ts))
                    LOG.info("Node recovered online: id=%s", node_id)

                if wan_ip and prev_wan and wan_ip != prev_wan:
                    ip_changed_at = now_ts
                    wan_change_count += 1
                    events["wan_changed"] = (prev_wan, wan_ip)
                    self._conn.execute(
                        "INSERT INTO ip_history (node_id, kind, old_ip, new_ip, changed_at) "
                        "VALUES (?, 'wan', ?, ?, ?)",
                        (node_id, prev_wan, wan_ip, now_ts),
                    )
                    LOG.warning("WAN IP changed: id=%s %s -> %s", node_id, prev_wan, wan_ip)

                if primary_lan and prev_primary_lan and primary_lan != prev_primary_lan:
                    ip_changed_at = now_ts
                    events["lan_changed"] = (prev_primary_lan, primary_lan)
                    self._conn.execute(
                        "INSERT INTO ip_history (node_id, kind, old_ip, new_ip, changed_at) "
                        "VALUES (?, 'lan', ?, ?, ?)",
                        (node_id, prev_primary_lan, primary_lan, now_ts),
                    )
                    LOG.info("LAN IP changed: id=%s %s -> %s", node_id, prev_primary_lan, primary_lan)

                effective_wan = wan_ip or prev_wan
                events["wan_ip"] = effective_wan

                self._conn.execute(
                    """
                    UPDATE nodes SET
                        os_tag = ?, status = ?, mem_used_mib = ?, mem_total_mib = ?,
                        uptime_sec = ?, lan_ips = ?, wan_ip = ?, interval_sec = ?,
                        client_ts = ?, last_seen = ?, ip_changed_at = ?,
                        wan_change_count = ?, alert_offline = 0
                    WHERE node_id = ?
                    """,
                    (
                        os_tag,
                        status,
                        mem_used,
                        mem_total,
                        uptime_sec,
                        lan_json,
                        effective_wan,
                        interval_sec,
                        client_ts,
                        now_ts,
                        ip_changed_at,
                        wan_change_count,
                        node_id,
                    ),
                )

                # Keep history bounded
                self._conn.execute(
                    """
                    DELETE FROM ip_history
                    WHERE id NOT IN (
                        SELECT id FROM ip_history ORDER BY id DESC LIMIT ?
                    )
                    """,
                    (MAX_HISTORY_ROWS,),
                )
        return events

    def detect_newly_offline(self, now_ts: int | None = None) -> list[dict[str, Any]]:
        """Find nodes that just crossed their offline threshold and mark alert_offline=1."""
        now = int(time.time()) if now_ts is None else now_ts
        newly_offline: list[dict[str, Any]] = []
        with self._lock, self._conn:
            rows = self._conn.execute(
                "SELECT node_id, os_tag, wan_ip, lan_ips, interval_sec, last_seen "
                "FROM nodes WHERE alert_offline = 0"
            ).fetchall()
            for r in rows:
                iv = int(r["interval_sec"] or 60)
                offline_after = max(int(iv * 2.5), iv + 30)
                if (now - int(r["last_seen"])) > offline_after:
                    self._conn.execute(
                        "UPDATE nodes SET alert_offline = 1 WHERE node_id = ?",
                        (r["node_id"],),
                    )
                    try:
                        lans = json.loads(r["lan_ips"])
                    except Exception:
                        lans = []
                    newly_offline.append(
                        {
                            "node_id": r["node_id"],
                            "os_tag": r["os_tag"],
                            "wan_ip": r["wan_ip"],
                            "lan_ips": lans,
                            "interval_sec": iv,
                            "last_seen": int(r["last_seen"]),
                        }
                    )
                    LOG.warning("Node went offline: id=%s last_seen=%d", r["node_id"], r["last_seen"])
        return newly_offline

    def list_dashboard_data(self, now_ts: int | None = None, history_limit: int = 50) -> dict[str, Any]:
        now = int(time.time()) if now_ts is None else now_ts
        with self._lock:
            node_rows = self._conn.execute(
                "SELECT * FROM nodes ORDER BY last_seen DESC, node_id ASC"
            ).fetchall()
            hist_rows = self._conn.execute(
                "SELECT id, node_id, kind, old_ip, new_ip, changed_at "
                "FROM ip_history ORDER BY id DESC LIMIT ?",
                (history_limit,),
            ).fetchall()

        nodes = []
        for r in node_rows:
            iv = int(r["interval_sec"] or 60)
            offline_after = max(int(iv * 2.5), iv + 30)
            online = (now - int(r["last_seen"])) <= offline_after
            try:
                lans = json.loads(r["lan_ips"])
            except Exception:
                lans = []
            nodes.append(
                {
                    "node_id": r["node_id"],
                    "os_tag": r["os_tag"],
                    "status": r["status"],
                    "online": online,
                    "mem_used_mib": r["mem_used_mib"],
                    "mem_total_mib": r["mem_total_mib"],
                    "uptime_sec": r["uptime_sec"],
                    "lan_ips": lans,
                    "wan_ip": r["wan_ip"],
                    "interval_sec": iv,
                    "last_seen": r["last_seen"],
                    "first_seen": r["first_seen"],
                    "ip_changed_at": r["ip_changed_at"],
                    "wan_change_count": r["wan_change_count"],
                }
            )

        history = [dict(h) for h in hist_rows]
        return {"server_time": now, "nodes": nodes, "history": history}

    def delete_node(self, node_id: str) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM nodes WHERE node_id = ?", (node_id,))
            self._conn.execute("DELETE FROM ip_history WHERE node_id = ?", (node_id,))
            return cur.rowcount > 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class NonceCache:
    """In-memory replay protection cache for recently accepted nonces."""

    def __init__(self, ttl_seconds: int = 300) -> None:
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._seen: dict[str, float] = {}

    def check_and_add(self, nonce: str) -> bool:
        """Return True if nonce is fresh and recorded; False if replayed."""
        now = time.monotonic()
        with self._lock:
            if len(self._seen) > 2048:
                expired = [k for k, exp in self._seen.items() if exp <= now]
                for k in expired:
                    del self._seen[k]
            exp = self._seen.get(nonce)
            if exp is not None and exp > now:
                return False
            self._seen[nonce] = now + self._ttl
            return True


class SupipHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        store: NodeStore,
        bundle: KeyBundle,
        auth_user: str | None,
        auth_password: str | None,
        trust_proxy: bool = False,
        max_clock_skew: int = 120,
        notifier: EmailNotifier | None = None,
        watchdog_interval: float = 15.0,
    ) -> None:
        self.store = store
        self.bundle = bundle
        self.auth_user = auth_user
        self.auth_password = auth_password
        self.trust_proxy = trust_proxy
        self.max_clock_skew = max_clock_skew
        self.notifier = notifier or EmailNotifier(EmailConfig(enabled=False))
        self.nonce_cache = NonceCache(ttl_seconds=max(60, max_clock_skew * 2))
        self._watchdog_interval = max(1.0, float(watchdog_interval))
        self._watchdog_stop = threading.Event()
        self._watchdog_thread: threading.Thread | None = None
        super().__init__(server_address, SupipRequestHandler)
        if self.notifier.config.is_ready:
            self._watchdog_thread = threading.Thread(
                target=self._watchdog_loop, name="supip-offline-watchdog", daemon=True
            )
            self._watchdog_thread.start()

    def check_offline_nodes(self, now_ts: int | None = None) -> int:
        now = int(time.time()) if now_ts is None else now_ts
        newly_offline = self.store.detect_newly_offline(now_ts=now)
        for item in newly_offline:
            self.notifier.notify_offline(
                node_id=item["node_id"],
                os_tag=item["os_tag"],
                wan_ip=item["wan_ip"],
                lan_ips=item["lan_ips"],
                interval_sec=item["interval_sec"],
                last_seen=item["last_seen"],
                detected_at=now,
            )
        return len(newly_offline)

    def _watchdog_loop(self) -> None:
        while not self._watchdog_stop.wait(timeout=self._watchdog_interval):
            try:
                self.check_offline_nodes()
            except Exception as exc:
                LOG.error("Offline watchdog error: %s", exc)

    def server_close(self) -> None:
        self._watchdog_stop.set()
        if self._watchdog_thread and self._watchdog_thread.is_alive():
            self._watchdog_thread.join(timeout=2.0)
        self.notifier.close()
        super().server_close()


def _is_private_or_loopback(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return True


def _extract_client_ip(handler: BaseHTTPRequestHandler, trust_proxy: bool) -> str:
    if trust_proxy:
        xff = handler.headers.get("X-Forwarded-For", "")
        if xff:
            first = xff.split(",")[0].strip()
            if first:
                return first
        xri = handler.headers.get("X-Real-IP", "").strip()
        if xri:
            return xri
    ip = handler.client_address[0] if handler.client_address else ""
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    return ip


class SupipRequestHandler(BaseHTTPRequestHandler):
    server: SupipHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        LOG.debug("%s - %s", self.client_address[0], format % args)

    def _send_bytes(
        self,
        code: int,
        data: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, code: int, obj: Any) -> None:
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self._send_bytes(code, raw, "application/json; charset=utf-8")

    def _require_basic_auth(self) -> bool:
        if not self.server.auth_password:
            return True
        auth_hdr = self.headers.get("Authorization", "")
        if auth_hdr.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8")
                user, _, pwd = decoded.partition(":")
                expected_user = self.server.auth_user or "admin"
                if hmac.compare_digest(user, expected_user) and hmac.compare_digest(
                    pwd, self.server.auth_password
                ):
                    return True
            except Exception:
                pass
        self._send_bytes(
            401,
            b'{"err":"auth_required"}',
            "application/json; charset=utf-8",
            extra_headers={"WWW-Authenticate": 'Basic realm="supip", charset="UTF-8"'},
        )
        return False

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path == "/health":
            self._send_json(200, {"status": "ok"})
            return

        if path in ("/", "/index.html"):
            if not self._require_basic_auth():
                return
            self._send_bytes(200, DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return

        if path == "/api/nodes":
            if not self._require_basic_auth():
                return
            data = self.server.store.list_dashboard_data()
            data["email"] = self.server.notifier.status_summary()
            self._send_json(200, data)
            return

        self._send_json(404, {"err": "not_found"})

    def do_DELETE(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path.startswith("/api/nodes/"):
            if not self._require_basic_auth():
                return
            node_id = urllib.parse.unquote(path[len("/api/nodes/") :]).strip()
            if not node_id:
                self._send_json(400, {"err": "missing_node_id"})
                return
            deleted = self.server.store.delete_node(node_id)
            self._send_json(200 if deleted else 404, {"ok": 1 if deleted else 0})
            return
        self._send_json(404, {"err": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path == "/api/test-email":
            if not self._require_basic_auth():
                return
            ok, msg = self.server.notifier.send_test_email()
            self._send_json(200 if ok else 400, {"ok": 1 if ok else 0, "msg": msg})
            return

        if path != "/api/report":
            self._send_json(404, {"err": "not_found"})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"err": "bad_length"})
            return

        if content_length <= 0 or content_length > MAX_BODY_BYTES:
            self._send_json(413 if content_length > MAX_BODY_BYTES else 400, {"err": "invalid_size"})
            return

        raw_body = self.rfile.read(content_length)
        try:
            payload, nonce_b64 = verify_and_decrypt(raw_body, self.server.bundle)
        except CryptoError as exc:
            LOG.warning("Rejected report from %s: %s", self.client_address[0], exc)
            self._send_json(401, {"err": "unauthorized"})
            return

        now_ts = int(time.time())
        try:
            client_ts = int(payload.get("ts", 0))
        except (TypeError, ValueError):
            self._send_json(400, {"err": "bad_ts"})
            return

        if abs(now_ts - client_ts) > self.server.max_clock_skew:
            LOG.warning(
                "Rejected stale/future report from %s (skew=%ds)",
                self.client_address[0],
                now_ts - client_ts,
            )
            self._send_json(400, {"err": "clock_skew"})
            return

        if not self.server.nonce_cache.check_and_add(nonce_b64):
            LOG.warning("Rejected replayed report from %s", self.client_address[0])
            self._send_json(409, {"err": "replay"})
            return

        observed_ip = _extract_client_ip(self, self.server.trust_proxy)
        reported_wan = str(payload.get("wan", "")).strip()[:45]
        # Prefer server-observed WAN IP; if server sees a LAN/private IP and client explicitly sent wan, use it
        wan_ip = reported_wan if (reported_wan and _is_private_or_loopback(observed_ip)) else observed_ip

        try:
            events = self.server.store.upsert_report(payload, wan_ip=wan_ip, now_ts=now_ts)
        except ValueError as exc:
            self._send_json(400, {"err": str(exc)})
            return

        # Dispatch async email alerts (never blocks HTTP response)
        if events["recovered_from_offline"]:
            self.server.notifier.notify_online_recovery(
                node_id=events["node_id"],
                os_tag=events["os_tag"],
                wan_ip=events["wan_ip"],
                lan_ips=events["lan_ips"],
                downtime_sec=events["downtime_sec"],
                recovered_at=now_ts,
            )
        if events["wan_changed"]:
            old_wan, new_wan = events["wan_changed"]
            self.server.notifier.notify_ip_change(
                node_id=events["node_id"],
                os_tag=events["os_tag"],
                kind="wan",
                old_ip=old_wan,
                new_ip=new_wan,
                wan_ip=events["wan_ip"],
                lan_ips=events["lan_ips"],
                mem_used_mib=events["mem_used_mib"],
                mem_total_mib=events["mem_total_mib"],
                changed_at=now_ts,
            )
        if events["lan_changed"]:
            old_lan, new_lan = events["lan_changed"]
            self.server.notifier.notify_ip_change(
                node_id=events["node_id"],
                os_tag=events["os_tag"],
                kind="lan",
                old_ip=old_lan,
                new_ip=new_lan,
                wan_ip=events["wan_ip"],
                lan_ips=events["lan_ips"],
                mem_used_mib=events["mem_used_mib"],
                mem_total_mib=events["mem_total_mib"],
                changed_at=now_ts,
            )

        # Minimal 8-byte response to keep bandwidth minimal
        self._send_bytes(200, b'{"ok":1}', "application/json")


def _load_config_file(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("Config file must be a JSON object")
    return data


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="supip Linux server: receives RSA-encrypted heartbeats & serves status Web UI."
    )
    parser.add_argument("-c", "--config", help="Path to JSON config file")
    parser.add_argument("--host", help="Bind host (default: 0.0.0.0 for LAN + WAN access)")
    parser.add_argument("-p", "--port", type=int, help="Listen port (default: 8787)")
    parser.add_argument("-k", "--key", help="Path to server.pem RSA key bundle")
    parser.add_argument("--db", help="Path to SQLite database (default: ./data/supip.db)")
    parser.add_argument("--user", help="Web UI Basic Auth username (default: admin)")
    parser.add_argument("--password", help="Web UI Basic Auth password (env: SUPIP_PASSWORD)")
    parser.add_argument(
        "--no-auth",
        action="store_true",
        help="Disable Basic Auth on Web UI (not recommended on public IP)",
    )
    parser.add_argument(
        "--trust-proxy",
        action="store_true",
        help="Trust X-Forwarded-For / X-Real-IP headers (enable only behind Nginx/Caddy)",
    )
    parser.add_argument(
        "--max-skew",
        type=int,
        help="Max allowed timestamp skew in seconds (default: 120)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    cfg = _load_config_file(args.config)
    host = args.host or os.environ.get("SUPIP_HOST") or cfg.get("host", "0.0.0.0")
    port = args.port if args.port is not None else int(os.environ.get("SUPIP_PORT", cfg.get("port", 8787)))
    key_path = args.key or os.environ.get("SUPIP_KEY") or cfg.get("key")
    db_path = args.db or os.environ.get("SUPIP_DB") or cfg.get("db", "./data/supip.db")
    auth_user = args.user or os.environ.get("SUPIP_USER") or cfg.get("user", "admin")
    no_auth = bool(args.no_auth or cfg.get("no_auth", False))
    auth_password = (
        None
        if no_auth
        else (args.password or os.environ.get("SUPIP_PASSWORD") or cfg.get("password"))
    )
    trust_proxy = bool(args.trust_proxy or cfg.get("trust_proxy", False))
    max_skew = (
        args.max_skew
        if args.max_skew is not None
        else int(cfg.get("max_skew", 120))
    )

    if not key_path:
        parser.error("--key (or config/env SUPIP_KEY) pointing to server.pem is required.")

    if not no_auth and not auth_password:
        auth_password = secrets.token_urlsafe(12)
        LOG.warning(
            "No Web UI password configured; generated temporary password for user '%s': %s",
            auth_user,
            auth_password,
        )

    email_raw = dict(cfg.get("email") or {})
    if os.environ.get("SUPIP_SMTP_PASSWORD"):
        email_raw["password"] = os.environ["SUPIP_SMTP_PASSWORD"]
    email_cfg = EmailConfig.from_dict(email_raw)
    notifier = EmailNotifier(email_cfg)

    bundle = load_key_bundle(key_path)
    store = NodeStore(db_path)
    httpd = SupipHTTPServer(
        (host, port),
        store=store,
        bundle=bundle,
        auth_user=auth_user,
        auth_password=auth_password,
        trust_proxy=trust_proxy,
        max_clock_skew=max_skew,
        notifier=notifier,
    )

    def _shutdown(_signum: int, _frame: Any) -> None:
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _shutdown)
            except (ValueError, OSError):
                pass

    LOG.info("supip server listening on http://%s:%d (db=%s, auth=%s)", host, port, db_path, "off" if no_auth else f"basic:{auth_user}")
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
        store.close()
        LOG.info("supip server stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
