"""Lightweight cross-platform (Windows & Linux) status & IP reporter client for supip."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .crypto_util import KeyBundle, encrypt_and_sign, load_key_bundle
from .sysinfo import collect_metrics, get_primary_outbound_ip

LOG = logging.getLogger("supip.client")


def normalize_server_url(server: str) -> tuple[str, str, int]:
    """Normalize server string into (report_url, host, port)."""
    raw = server.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "http://" + raw
    parsed = urllib.parse.urlparse(raw)
    if not parsed.hostname:
        raise ValueError(f"Invalid server address: {server}")

    path = parsed.path.rstrip("/")
    if not path:
        path = "/api/report"
    elif not path.endswith("/api/report"):
        path = path + "/api/report"

    report_url = urllib.parse.urlunparse(
        (parsed.scheme, parsed.netloc, path, "", "", "")
    )
    default_port = 443 if parsed.scheme == "https" else 80
    return report_url, parsed.hostname, parsed.port or default_port


def fetch_optional_public_ip(url: str, timeout: float = 5.0) -> str | None:
    """Optionally fetch public IP from an external plain-text endpoint (disabled by default)."""
    if not url:
        return None
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "supip/1", "Connection": "close"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read(64).decode("utf-8", errors="ignore").strip()
            return text.splitlines()[0].strip() if text else None
    except Exception:
        return None


def send_heartbeat(
    report_url: str,
    bundle: KeyBundle,
    payload: dict[str, Any],
    timeout: float = 10.0,
) -> tuple[bool, int, str]:
    """Encrypt, sign, and POST a minimal heartbeat to the server."""
    body = encrypt_and_sign(payload, bundle)
    req = urllib.request.Request(
        report_url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Connection": "close",
            "User-Agent": "supip/1",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_text = resp.read(256).decode("utf-8", errors="replace").strip()
            return 200 <= resp.status < 300, resp.status, resp_text
    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read(256).decode("utf-8", errors="replace").strip()
        finally:
            exc.close()
        return False, exc.code, detail
    except Exception as exc:
        return False, 0, str(exc)


def _load_config_file(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("Config file must be a JSON object")
    return data


def run_client(
    server: str,
    key_path: str,
    interval: int = 60,
    node_id: str | None = None,
    timeout: float = 10.0,
    public_ip_url: str = "",
    once: bool = False,
    stop_event: threading.Event | None = None,
) -> int:
    """Main reporting loop. Resilient to network drops and IP changes."""
    interval = max(10, int(interval))
    report_url, target_host, target_port = normalize_server_url(server)
    bundle = load_key_bundle(key_path)
    effective_id = (node_id or socket.gethostname()).strip()
    stopper = stop_event or threading.Event()

    LOG.info(
        "supip client started: id=%s server=%s interval=%ds",
        effective_id,
        report_url,
        interval,
    )

    last_lan_ip = get_primary_outbound_ip(target_host, target_port)
    fail_streak = 0

    while not stopper.is_set():
        wan_ip = fetch_optional_public_ip(public_ip_url, timeout=min(5.0, timeout)) if public_ip_url else None
        payload = collect_metrics(
            node_id=effective_id,
            interval=interval,
            target_host=target_host,
            target_port=target_port,
            wan_ip=wan_ip,
        )
        ok, status, resp_text = send_heartbeat(report_url, bundle, payload, timeout=timeout)
        if ok:
            if fail_streak > 0:
                LOG.info("Connection restored after %d failed attempts", fail_streak)
            fail_streak = 0
            LOG.info(
                "Reported ok: id=%s ram=%d/%dMiB lan=%s",
                payload["id"],
                payload["mu"],
                payload["mt"],
                ",".join(payload["lan"]) or "-",
            )
            wait_seconds = interval
        else:
            fail_streak += 1
            # Retry quickly after a network/IP transition, capped at normal interval
            wait_seconds = min(interval, max(10, 15 * min(fail_streak, 4)))
            LOG.warning(
                "Report failed (status=%s, err=%s); retrying in %ds",
                status,
                resp_text,
                wait_seconds,
            )

        if once:
            return 0 if ok else 1

        # Sleep in short chunks; wake up early if local outbound LAN IP changes (0 network cost)
        deadline = time.monotonic() + wait_seconds
        poll_step = min(15.0, float(wait_seconds))
        while not stopper.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if stopper.wait(timeout=min(poll_step, remaining)):
                break
            current_lan_ip = get_primary_outbound_ip(target_host, target_port)
            if current_lan_ip and current_lan_ip != last_lan_ip:
                LOG.info("Local IP changed (%s -> %s), reporting immediately", last_lan_ip, current_lan_ip)
                last_lan_ip = current_lan_ip
                break
            if current_lan_ip:
                last_lan_ip = current_lan_ip

    LOG.info("supip client stopped.")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="supip cross-platform client: periodically reports encrypted status & IPs."
    )
    parser.add_argument("-c", "--config", help="Path to JSON config file")
    parser.add_argument("-s", "--server", help="Server address, e.g. http://1.2.3.4:8787 or 1.2.3.4:8787")
    parser.add_argument("-k", "--key", help="Path to client.pem RSA key bundle")
    parser.add_argument(
        "-i",
        "--interval",
        type=int,
        help="Report interval in seconds (e.g. 60 for 1m, 300 for 5m; default: 60)",
    )
    parser.add_argument("--id", dest="node_id", help="Custom node ID (default: hostname)")
    parser.add_argument("--timeout", type=float, help="HTTP request timeout in seconds (default: 10)")
    parser.add_argument(
        "--public-ip-url",
        help="Optional external IP echo URL (leave empty to save traffic; server auto-detects public IP)",
    )
    parser.add_argument("--once", action="store_true", help="Send a single heartbeat and exit")
    parser.add_argument("-q", "--quiet", action="store_true", help="Only log warnings and errors")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.WARNING if args.quiet else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    cfg = _load_config_file(args.config)
    server = args.server or os.environ.get("SUPIP_SERVER") or cfg.get("server")
    key_path = args.key or os.environ.get("SUPIP_KEY") or cfg.get("key")
    interval = (
        args.interval
        if args.interval is not None
        else int(os.environ.get("SUPIP_INTERVAL", cfg.get("interval", 60)))
    )
    node_id = args.node_id or os.environ.get("SUPIP_ID") or cfg.get("id")
    timeout = (
        args.timeout
        if args.timeout is not None
        else float(cfg.get("timeout", 10.0))
    )
    public_ip_url = (
        args.public_ip_url
        if args.public_ip_url is not None
        else str(cfg.get("public_ip_url", ""))
    )

    if not server or not key_path:
        parser.error("Both --server and --key (or config/env SUPIP_SERVER & SUPIP_KEY) are required.")

    stop_event = threading.Event()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_sig)
            except (ValueError, OSError):
                pass

    return run_client(
        server=server,
        key_path=key_path,
        interval=interval,
        node_id=node_id,
        timeout=timeout,
        public_ip_url=public_ip_url,
        once=args.once,
        stop_event=stop_event,
    )


if __name__ == "__main__":
    raise SystemExit(main())
