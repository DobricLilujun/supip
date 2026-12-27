"""Asynchronous SMTP email alert notifier for supip server (pure Python stdlib)."""

from __future__ import annotations

import datetime
import fnmatch
import logging
import queue
import smtplib
import ssl
import threading
import time
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any, Callable

LOG = logging.getLogger("supip.notifier")

VALID_EVENTS = ("wan_ip_change", "lan_ip_change", "offline", "online_recovery", "test")

# Friendly shorthand aliases accepted in recipient `events` rules
EVENT_ALIASES: dict[str, tuple[str, ...]] = {
    "*": ("wan_ip_change", "lan_ip_change", "offline", "online_recovery", "test"),
    "all": ("wan_ip_change", "lan_ip_change", "offline", "online_recovery", "test"),
    "ip_change": ("wan_ip_change", "lan_ip_change"),
    "wan_ip_change": ("wan_ip_change",),
    "lan_ip_change": ("lan_ip_change",),
    "offline": ("offline",),
    "online": ("online_recovery",),
    "online_recovery": ("online_recovery",),
    "recovery": ("online_recovery",),
    "test": ("test",),
}


@dataclass(frozen=True)
class RecipientRule:
    """Per-recipient alert permission rule."""

    email: str
    events: tuple[str, ...] = ("*",)
    nodes: tuple[str, ...] = ("*",)

    def allows(self, event_type: str, node_id: str) -> bool:
        # Match event permission
        event_ok = False
        for ev in self.events:
            expanded = EVENT_ALIASES.get(ev.strip().lower(), (ev.strip().lower(),))
            if event_type in expanded:
                event_ok = True
                break
        if not event_ok:
            return False

        # Test event does not filter by node
        if event_type == "test":
            return True

        # Match node glob permission
        for pat in self.nodes:
            p = pat.strip()
            if p == "*" or fnmatch.fnmatch(node_id, p):
                return True
        return False


@dataclass
class EmailConfig:
    enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 465
    security: str = "ssl"  # "ssl" (465), "starttls" (587), or "none" (25)
    username: str = ""
    password: str = ""
    sender: str = ""
    recipients: list[RecipientRule] = field(default_factory=list)
    events: dict[str, bool] = field(
        default_factory=lambda: {
            "wan_ip_change": True,
            "lan_ip_change": True,
            "offline": True,
            "online_recovery": True,
        }
    )
    cooldown_seconds: int = 300
    timeout: float = 15.0

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> EmailConfig:
        if not raw or not isinstance(raw, dict):
            return cls(enabled=False)

        enabled = bool(raw.get("enabled", False))
        smtp_host = str(raw.get("smtp_host", "")).strip()
        security = str(raw.get("security", "ssl")).strip().lower()
        default_port = 465 if security == "ssl" else (587 if security == "starttls" else 25)
        smtp_port = int(raw.get("smtp_port", default_port))
        username = str(raw.get("username", "")).strip()
        password = str(raw.get("password", ""))
        sender = str(raw.get("from", "") or username).strip()

        rules: list[RecipientRule] = []
        # Simple list: "to": ["a@example.com", "b@example.com"] or comma-separated string
        raw_to = raw.get("to", [])
        if isinstance(raw_to, str):
            raw_to = [x.strip() for x in raw_to.split(",") if x.strip()]
        if isinstance(raw_to, list):
            for addr in raw_to:
                addr_s = str(addr).strip()
                if addr_s:
                    rules.append(RecipientRule(email=addr_s))

        # Fine-grained permission list: "recipients": [{"email": "...", "events": [...], "nodes": [...]}]
        raw_recips = raw.get("recipients", [])
        if isinstance(raw_recips, list):
            for item in raw_recips:
                if isinstance(item, str) and item.strip():
                    rules.append(RecipientRule(email=item.strip()))
                elif isinstance(item, dict):
                    addr_s = str(item.get("email", "")).strip()
                    if not addr_s:
                        continue
                    evs = item.get("events", ["*"])
                    if isinstance(evs, str):
                        evs = [evs]
                    nds = item.get("nodes", ["*"])
                    if isinstance(nds, str):
                        nds = [nds]
                    rules.append(
                        RecipientRule(
                            email=addr_s,
                            events=tuple(str(e).strip() for e in evs if str(e).strip()) or ("*",),
                            nodes=tuple(str(n).strip() for n in nds if str(n).strip()) or ("*",),
                        )
                    )

        events_cfg = {
            "wan_ip_change": True,
            "lan_ip_change": True,
            "offline": True,
            "online_recovery": True,
        }
        raw_events = raw.get("events")
        if isinstance(raw_events, dict):
            for k in list(events_cfg.keys()):
                if k in raw_events:
                    events_cfg[k] = bool(raw_events[k])

        return cls(
            enabled=enabled,
            smtp_host=smtp_host,
            smtp_port=smtp_port,
            security=security,
            username=username,
            password=password,
            sender=sender,
            recipients=rules,
            events=events_cfg,
            cooldown_seconds=max(0, int(raw.get("cooldown_seconds", 300))),
            timeout=max(3.0, float(raw.get("timeout", 15.0))),
        )

    @property
    def is_ready(self) -> bool:
        return bool(self.enabled and self.smtp_host and self.sender and self.recipients)

    @property
    def unique_emails(self) -> list[str]:
        seen: list[str] = []
        for r in self.recipients:
            if r.email not in seen:
                seen.append(r.email)
        return seen


def _fmt_ts(ts: int | None) -> str:
    if not ts:
        return "-"
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _fmt_duration(sec: int) -> str:
    sec = max(0, int(sec))
    if sec < 60:
        return f"{sec} 秒"
    if sec < 3600:
        return f"{sec // 60} 分 {sec % 60} 秒"
    return f"{sec // 3600} 小时 {(sec % 3600) // 60} 分"


class EmailNotifier:
    """Background-queued SMTP alert sender with recipient permissions & cooldown."""

    def __init__(
        self,
        config: EmailConfig,
        send_func: Callable[[list[str], str, str], None] | None = None,
    ) -> None:
        self.config = config
        self._send_func = send_func or self._send_via_smtp
        self._queue: queue.Queue[tuple[list[str], str, str] | None] = queue.Queue(maxsize=200)
        self._lock = threading.Lock()
        self._last_sent: dict[tuple[str, str], float] = {}
        self._stop_event = threading.Event()
        self._worker: threading.Thread | None = None

        if self.config.is_ready:
            self._worker = threading.Thread(
                target=self._run_worker, name="supip-email-worker", daemon=True
            )
            self._worker.start()
            LOG.info(
                "Email alerts enabled: smtp=%s:%d (%s) recipients=%d",
                self.config.smtp_host,
                self.config.smtp_port,
                self.config.security,
                len(self.config.unique_emails),
            )
        elif self.config.enabled:
            LOG.warning("Email alerts enabled in config, but smtp_host/from/recipients is incomplete.")

    def status_summary(self) -> dict[str, Any]:
        return {
            "enabled": self.config.is_ready,
            "recipient_count": len(self.config.unique_emails) if self.config.is_ready else 0,
        }

    def resolve_recipients(self, event_type: str, node_id: str) -> list[str]:
        if not self.config.is_ready:
            return []
        if event_type != "test" and not self.config.events.get(event_type, False):
            return []
        matched: list[str] = []
        for rule in self.config.recipients:
            if rule.allows(event_type, node_id) and rule.email not in matched:
                matched.append(rule.email)
        return matched

    def _within_cooldown(self, node_id: str, event_type: str) -> bool:
        if event_type in ("wan_ip_change", "lan_ip_change", "test"):
            return False
        cd = self.config.cooldown_seconds
        if cd <= 0:
            return False
        now = time.monotonic()
        with self._lock:
            prev = self._last_sent.get((node_id, event_type))
            if prev is not None and (now - prev) < cd:
                return True
            self._last_sent[(node_id, event_type)] = now
            return False

    def _enqueue(self, recipients: list[str], subject: str, body: str) -> bool:
        if not recipients:
            return False
        try:
            self._queue.put_nowait((recipients, subject, body))
            return True
        except queue.Full:
            LOG.warning("Email queue full; dropping alert: %s", subject)
            return False

    def notify_ip_change(
        self,
        node_id: str,
        os_tag: str,
        kind: str,
        old_ip: str,
        new_ip: str,
        wan_ip: str,
        lan_ips: list[str],
        mem_used_mib: int,
        mem_total_mib: int,
        changed_at: int,
    ) -> bool:
        event_type = "wan_ip_change" if kind == "wan" else "lan_ip_change"
        recipients = self.resolve_recipients(event_type, node_id)
        if not recipients:
            return False
        label = "公网 IP" if kind == "wan" else "内网 IP"
        subject = f"[supip] {node_id} {label}变更: {new_ip}"
        body = (
            f"节点 {node_id} ({os_tag or 'unknown'}) 检测到 {label} 发生变更：\n\n"
            f"- 变更类型：{label}\n"
            f"- 原 IP：{old_ip}\n"
            f"- 新 IP：{new_ip}\n"
            f"- 当前公网 IP：{wan_ip or '-'}\n"
            f"- 当前内网 IP：{', '.join(lan_ips) if lan_ips else '-'}\n"
            f"- 内存使用：{mem_used_mib} / {mem_total_mib} MiB\n"
            f"- 变更时间：{_fmt_ts(changed_at)}\n"
        )
        return self._enqueue(recipients, subject, body)

    def notify_offline(
        self,
        node_id: str,
        os_tag: str,
        wan_ip: str,
        lan_ips: list[str],
        interval_sec: int,
        last_seen: int,
        detected_at: int,
    ) -> bool:
        recipients = self.resolve_recipients("offline", node_id)
        if not recipients or self._within_cooldown(node_id, "offline"):
            return False
        subject = f"[supip] 告警: 节点 {node_id} 沟通已断开 (离线)"
        body = (
            f"节点 {node_id} ({os_tag or 'unknown'}) 已超过上报周期未收到心跳，疑似断网或宕机：\n\n"
            f"- 节点 ID：{node_id}\n"
            f"- 设定周期：{interval_sec} 秒\n"
            f"- 最后上报：{_fmt_ts(last_seen)}（已失联 {_fmt_duration(detected_at - last_seen)}）\n"
            f"- 最后公网 IP：{wan_ip or '-'}\n"
            f"- 最后内网 IP：{', '.join(lan_ips) if lan_ips else '-'}\n"
            f"- 检测时间：{_fmt_ts(detected_at)}\n"
        )
        return self._enqueue(recipients, subject, body)

    def notify_online_recovery(
        self,
        node_id: str,
        os_tag: str,
        wan_ip: str,
        lan_ips: list[str],
        downtime_sec: int,
        recovered_at: int,
    ) -> bool:
        recipients = self.resolve_recipients("online_recovery", node_id)
        if not recipients or self._within_cooldown(node_id, "online_recovery"):
            return False
        subject = f"[supip] 恢复: 节点 {node_id} 已重新上线"
        body = (
            f"此前离线的节点 {node_id} ({os_tag or 'unknown'}) 已恢复心跳上报：\n\n"
            f"- 节点 ID：{node_id}\n"
            f"- 离线时长：约 {_fmt_duration(downtime_sec)}\n"
            f"- 当前公网 IP：{wan_ip or '-'}\n"
            f"- 当前内网 IP：{', '.join(lan_ips) if lan_ips else '-'}\n"
            f"- 恢复时间：{_fmt_ts(recovered_at)}\n"
        )
        return self._enqueue(recipients, subject, body)

    def send_test_email(self) -> tuple[bool, str]:
        """Synchronously send a test email to all configured recipients."""
        if not self.config.is_ready:
            return False, "邮件提醒未启用或配置不完整（请检查 server.json 的 email 配置）"
        recipients = self.config.unique_emails
        if not recipients:
            return False, "未配置任何收件人邮箱"
        subject = "[supip] 邮件提醒测试成功"
        body = (
            "这是一封来自 supip 服务端的测试邮件。\n\n"
            f"- 发送时间：{_fmt_ts(int(time.time()))}\n"
            f"- 收件人数量：{len(recipients)}\n"
            "当受监控节点的公网/内网 IP 变更或沟通断开时，系统将自动发送邮件提醒。\n"
        )
        try:
            self._send_func(recipients, subject, body)
            return True, f"测试邮件已发送至 {len(recipients)} 个邮箱"
        except Exception as exc:
            LOG.error("Test email failed: %s", exc)
            return False, f"发送失败: {exc}"

    def _send_via_smtp(self, recipients: list[str], subject: str, body: str) -> None:
        cfg = self.config
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = cfg.sender
        msg["To"] = ", ".join(recipients)
        msg.set_content(body, subtype="plain", charset="utf-8")

        context = ssl.create_default_context()
        if cfg.security == "ssl":
            with smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, timeout=cfg.timeout, context=context) as smtp:
                if cfg.username:
                    smtp.login(cfg.username, cfg.password)
                smtp.send_message(msg, to_addrs=recipients)
        elif cfg.security == "starttls":
            with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=cfg.timeout) as smtp:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.ehlo()
                if cfg.username:
                    smtp.login(cfg.username, cfg.password)
                smtp.send_message(msg, to_addrs=recipients)
        else:
            with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=cfg.timeout) as smtp:
                if cfg.username:
                    smtp.login(cfg.username, cfg.password)
                smtp.send_message(msg, to_addrs=recipients)

    def _run_worker(self) -> None:
        while not self._stop_event.is_set():
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                self._queue.task_done()
                break
            recipients, subject, body = item
            try:
                self._send_func(recipients, subject, body)
                LOG.info("Sent email alert '%s' to %d recipient(s)", subject, len(recipients))
            except Exception as exc:
                LOG.error("Failed to send email alert '%s': %s", subject, exc)
            finally:
                self._queue.task_done()

    def flush(self, timeout: float = 5.0) -> None:
        """Wait for queued emails to finish (useful in tests and graceful shutdown)."""
        if not self._worker:
            return
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks > 0 and time.monotonic() < deadline:
            time.sleep(0.02)

    def close(self) -> None:
        self._stop_event.set()
        if self._worker and self._worker.is_alive():
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
            self._worker.join(timeout=2.0)
