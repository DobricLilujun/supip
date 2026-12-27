"""Self-contained minimal HTML/CSS/JS dashboard for supip (zero external CDN assets)."""

DASHBOARD_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>supip · 服务器状态与 IP 监控</title>
<style>
  :root {
    --bg: #0f172a;
    --panel: #1e293b;
    --panel-2: #162032;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --green: #22c55e;
    --red: #ef4444;
    --amber: #f59e0b;
    --blue: #38bdf8;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .wrap { max-width: 1200px; margin: 0 auto; padding: 20px 16px 40px; }
  header {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 12px; margin-bottom: 18px;
  }
  h1 { margin: 0; font-size: 20px; font-weight: 700; letter-spacing: 0.3px; }
  .sub { font-size: 12px; color: var(--muted); }
  .controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  button {
    background: var(--panel); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 6px 12px; font-size: 13px; cursor: pointer;
  }
  button:hover { border-color: var(--blue); }
  button.danger { color: #fca5a5; border-color: #7f1d1d; padding: 3px 8px; font-size: 12px; }
  button.danger:hover { background: #7f1d1d; color: #fff; }
  .copy-btn {
    padding: 1px 6px; font-size: 11px; margin-left: 6px; color: var(--muted);
    background: transparent; border: 1px solid var(--border); border-radius: 4px;
  }
  .copy-btn:hover { color: var(--text); border-color: var(--blue); }
  .cards {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px; margin-bottom: 18px;
  }
  .card {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 10px; padding: 14px 16px;
  }
  .card .label { font-size: 12px; color: var(--muted); }
  .card .val { font-size: 26px; font-weight: 700; margin-top: 4px; }
  .val.green { color: var(--green); }
  .val.red { color: var(--red); }
  .val.blue { color: var(--blue); }
  .panel {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 10px; overflow: hidden; margin-bottom: 18px;
  }
  .panel-head {
    padding: 12px 16px; border-bottom: 1px solid var(--border);
    display: flex; justify-content: space-between; align-items: center;
    background: var(--panel-2);
  }
  .panel-head h2 { margin: 0; font-size: 15px; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { padding: 11px 14px; text-align: left; border-bottom: 1px solid #263348; white-space: nowrap; }
  th { color: var(--muted); font-weight: 600; font-size: 12px; background: var(--panel-2); }
  tr:last-child td { border-bottom: none; }
  tr:hover td { background: rgba(56, 189, 248, 0.04); }
  .badge {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 600;
  }
  .badge.on { background: rgba(34, 197, 94, 0.14); color: #86efac; }
  .badge.off { background: rgba(239, 68, 68, 0.14); color: #fca5a5; }
  .dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
  .dot.on { background: var(--green); box-shadow: 0 0 8px var(--green); }
  .dot.off { background: var(--red); }
  .os-tag {
    display: inline-block; font-size: 10px; font-weight: 700; text-transform: uppercase;
    padding: 1px 6px; border-radius: 4px; background: #334155; color: #cbd5e1; margin-left: 6px;
  }
  .mono { font-family: var(--mono); font-size: 12.5px; }
  .muted { color: var(--muted); font-size: 12px; }
  .ram-box { min-width: 150px; }
  .bar { height: 7px; background: #0f172a; border-radius: 4px; overflow: hidden; margin-top: 4px; }
  .bar-fill { height: 100%; background: var(--blue); border-radius: 4px; }
  .bar-fill.warn { background: var(--amber); }
  .bar-fill.high { background: var(--red); }
  .ip-list { display: flex; flex-direction: column; gap: 2px; }
  .chg-pill {
    display: inline-block; font-size: 11px; padding: 1px 6px; border-radius: 4px;
    background: rgba(245, 158, 11, 0.15); color: #fcd34d; margin-left: 6px;
  }
  .empty { padding: 28px; text-align: center; color: var(--muted); font-size: 13px; }
  .kind-wan { color: #38bdf8; font-weight: 600; }
  .kind-lan { color: #a78bfa; font-weight: 600; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>supip 服务器状态与 IP 监控</h1>
      <div class="sub" id="metaLine">正在加载数据...</div>
    </div>
    <div class="controls">
      <span class="muted" id="emailBadge"></span>
      <button id="testEmailBtn" type="button" style="display:none">发送测试邮件</button>
      <button id="toggleAutoBtn" type="button">自动刷新: 开 (15s)</button>
      <button id="refreshBtn" type="button">立即刷新</button>
    </div>
  </header>

  <section class="cards">
    <div class="card"><div class="label">总节点数</div><div class="val" id="statTotal">-</div></div>
    <div class="card"><div class="label">在线</div><div class="val green" id="statOnline">-</div></div>
    <div class="card"><div class="label">离线</div><div class="val red" id="statOffline">-</div></div>
    <div class="card"><div class="label">IP 变更记录</div><div class="val blue" id="statChanges">-</div></div>
  </section>

  <section class="panel">
    <div class="panel-head">
      <h2>节点实时状态</h2>
      <span class="muted">服务端自动识别真实公网 IP，最小流量加密心跳</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>节点 / 系统</th>
            <th>状态</th>
            <th>内存使用</th>
            <th>公网 IP (WAN)</th>
            <th>内网 IP (LAN)</th>
            <th>运行时长 / 周期</th>
            <th>最近上报</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody id="nodesBody">
          <tr><td colspan="8" class="empty">加载中...</td></tr>
        </tbody>
      </table>
    </div>
  </section>

  <section class="panel">
    <div class="panel-head">
      <h2>最近 IP 变更历史</h2>
      <span class="muted">当公网或内网 IP 发生变化时自动记录</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>变更时间</th>
            <th>节点</th>
            <th>类型</th>
            <th>旧 IP</th>
            <th>新 IP</th>
          </tr>
        </thead>
        <tbody id="historyBody">
          <tr><td colspan="5" class="empty">暂无 IP 变更记录</td></tr>
        </tbody>
      </table>
    </div>
  </section>
</div>

<script>
(function () {
  let autoRefresh = true;
  let timer = null;

  function fmtTime(ts) {
    if (!ts) return "-";
    const d = new Date(ts * 1000);
    return d.toLocaleString("zh-CN", { hour12: false });
  }

  function fmtAgo(ts, nowSec) {
    if (!ts) return "-";
    const diff = Math.max(0, Math.floor(nowSec - ts));
    if (diff < 60) return diff + " 秒前";
    if (diff < 3600) return Math.floor(diff / 60) + " 分 " + (diff % 60) + " 秒前";
    if (diff < 86400) return Math.floor(diff / 3600) + " 小时前";
    return Math.floor(diff / 86400) + " 天前";
  }

  function fmtUptime(sec) {
    if (!sec || sec <= 0) return "-";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return d + "天 " + h + "时";
    if (h > 0) return h + "时 " + m + "分";
    return m + "分";
  }

  function fmtRam(usedMib, totalMib) {
    if (!totalMib || totalMib <= 0) return { text: "-", pct: 0 };
    const pct = Math.min(100, Math.round((usedMib / totalMib) * 100));
    const fmt = (m) => (m >= 1024 ? (m / 1024).toFixed(1) + "G" : m + "M");
    return { text: fmt(usedMib) + " / " + fmt(totalMib) + " (" + pct + "%)", pct: pct };
  }

  function makeCopyBtn(val) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "copy-btn";
    btn.textContent = "复制";
    btn.onclick = function () {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(val).then(function () {
          btn.textContent = "已复制";
          setTimeout(function () { btn.textContent = "复制"; }, 1200);
        });
      }
    };
    return btn;
  }

  function renderNodes(nodes, nowSec) {
    const tbody = document.getElementById("nodesBody");
    tbody.innerHTML = "";
    if (!nodes.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 8;
      td.className = "empty";
      td.textContent = "尚无客户端上报数据";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    nodes.forEach(function (n) {
      const tr = document.createElement("tr");

      // Node ID + OS
      const tdId = document.createElement("td");
      const idSpan = document.createElement("strong");
      idSpan.textContent = n.node_id;
      tdId.appendChild(idSpan);
      const osTag = document.createElement("span");
      osTag.className = "os-tag";
      osTag.textContent = n.os_tag || "?";
      tdId.appendChild(osTag);
      tr.appendChild(tdId);

      // Status
      const tdSt = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "badge " + (n.online ? "on" : "off");
      const dot = document.createElement("span");
      dot.className = "dot " + (n.online ? "on" : "off");
      badge.appendChild(dot);
      badge.appendChild(document.createTextNode(n.online ? "在线" : "离线"));
      tdSt.appendChild(badge);
      tr.appendChild(tdSt);

      // RAM
      const tdRam = document.createElement("td");
      tdRam.className = "ram-box";
      const ram = fmtRam(n.mem_used_mib, n.mem_total_mib);
      const ramText = document.createElement("div");
      ramText.className = "mono";
      ramText.textContent = ram.text;
      tdRam.appendChild(ramText);
      const bar = document.createElement("div");
      bar.className = "bar";
      const fill = document.createElement("div");
      fill.className = "bar-fill" + (ram.pct >= 85 ? " high" : (ram.pct >= 70 ? " warn" : ""));
      fill.style.width = ram.pct + "%";
      bar.appendChild(fill);
      tdRam.appendChild(bar);
      tr.appendChild(tdRam);

      // WAN IP
      const tdWan = document.createElement("td");
      const wanRow = document.createElement("div");
      wanRow.className = "mono";
      wanRow.textContent = n.wan_ip || "-";
      if (n.wan_ip) wanRow.appendChild(makeCopyBtn(n.wan_ip));
      if (n.wan_change_count > 0) {
        const chg = document.createElement("span");
        chg.className = "chg-pill";
        chg.textContent = "变更 " + n.wan_change_count + " 次";
        chg.title = "最近变更: " + fmtTime(n.ip_changed_at);
        wanRow.appendChild(chg);
      }
      tdWan.appendChild(wanRow);
      if (n.ip_changed_at) {
        const sub = document.createElement("div");
        sub.className = "muted";
        sub.textContent = "上次变动: " + fmtTime(n.ip_changed_at);
        tdWan.appendChild(sub);
      }
      tr.appendChild(tdWan);

      // LAN IPs
      const tdLan = document.createElement("td");
      const lanWrap = document.createElement("div");
      lanWrap.className = "ip-list mono";
      const lans = Array.isArray(n.lan_ips) ? n.lan_ips : [];
      if (!lans.length) {
        lanWrap.textContent = "-";
      } else {
        lans.forEach(function (ip) {
          const line = document.createElement("div");
          line.textContent = ip;
          line.appendChild(makeCopyBtn(ip));
          lanWrap.appendChild(line);
        });
      }
      tdLan.appendChild(lanWrap);
      tr.appendChild(tdLan);

      // Uptime / Interval
      const tdUp = document.createElement("td");
      const upMain = document.createElement("div");
      upMain.textContent = fmtUptime(n.uptime_sec);
      const upSub = document.createElement("div");
      upSub.className = "muted";
      upSub.textContent = "周期 " + (n.interval_sec || 60) + "s";
      tdUp.appendChild(upMain);
      tdUp.appendChild(upSub);
      tr.appendChild(tdUp);

      // Last seen
      const tdSeen = document.createElement("td");
      const ago = document.createElement("div");
      ago.textContent = fmtAgo(n.last_seen, nowSec);
      const exact = document.createElement("div");
      exact.className = "muted";
      exact.textContent = fmtTime(n.last_seen);
      tdSeen.appendChild(ago);
      tdSeen.appendChild(exact);
      tr.appendChild(tdSeen);

      // Actions
      const tdAct = document.createElement("td");
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "danger";
      delBtn.textContent = "删除";
      delBtn.onclick = function () {
        if (!confirm("确认删除节点 '" + n.node_id + "' 的记录吗？")) return;
        fetch("/api/nodes/" + encodeURIComponent(n.node_id), { method: "DELETE" })
          .then(function () { loadData(); });
      };
      tdAct.appendChild(delBtn);
      tr.appendChild(tdAct);

      tbody.appendChild(tr);
    });
  }

  function renderHistory(history) {
    const tbody = document.getElementById("historyBody");
    tbody.innerHTML = "";
    if (!history.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "empty";
      td.textContent = "暂无 IP 变更记录";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    history.forEach(function (h) {
      const tr = document.createElement("tr");
      const c1 = document.createElement("td");
      c1.textContent = fmtTime(h.changed_at);
      const c2 = document.createElement("td");
      c2.textContent = h.node_id;
      const c3 = document.createElement("td");
      c3.className = h.kind === "wan" ? "kind-wan" : "kind-lan";
      c3.textContent = h.kind === "wan" ? "公网 IP" : "内网 IP";
      const c4 = document.createElement("td");
      c4.className = "mono muted";
      c4.textContent = h.old_ip || "-";
      const c5 = document.createElement("td");
      c5.className = "mono";
      c5.textContent = h.new_ip || "-";
      tr.append(c1, c2, c3, c4, c5);
      tbody.appendChild(tr);
    });
  }

  function loadData() {
    fetch("/api/nodes", { cache: "no-store" })
      .then(function (r) {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(function (data) {
        const nodes = data.nodes || [];
        const history = data.history || [];
        const online = nodes.filter(function (n) { return n.online; }).length;
        document.getElementById("statTotal").textContent = String(nodes.length);
        document.getElementById("statOnline").textContent = String(online);
        document.getElementById("statOffline").textContent = String(nodes.length - online);
        document.getElementById("statChanges").textContent = String(history.length);
        document.getElementById("metaLine").textContent = "最后更新: " + fmtTime(data.server_time);
        const emailInfo = data.email || {};
        const emailBadge = document.getElementById("emailBadge");
        const testBtn = document.getElementById("testEmailBtn");
        if (emailInfo.enabled) {
          emailBadge.textContent = "邮件提醒: 已启用 (" + (emailInfo.recipient_count || 0) + " 个邮箱)";
          testBtn.style.display = "inline-block";
        } else {
          emailBadge.textContent = "邮件提醒: 未启用";
          testBtn.style.display = "none";
        }
        renderNodes(nodes, data.server_time);
        renderHistory(history);
      })
      .catch(function (err) {
        document.getElementById("metaLine").textContent = "加载失败: " + err.message;
      });
  }

  function resetTimer() {
    if (timer) clearInterval(timer);
    if (autoRefresh) timer = setInterval(loadData, 15000);
  }

  document.getElementById("refreshBtn").onclick = loadData;
  document.getElementById("testEmailBtn").onclick = function () {
    const btn = this;
    btn.disabled = true;
    btn.textContent = "发送中...";
    fetch("/api/test-email", { method: "POST" })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        alert(res.msg || (res.ok ? "测试邮件已发送" : "发送失败"));
      })
      .catch(function (err) {
        alert("请求失败: " + err.message);
      })
      .finally(function () {
        btn.disabled = false;
        btn.textContent = "发送测试邮件";
      });
  };
  document.getElementById("toggleAutoBtn").onclick = function () {
    autoRefresh = !autoRefresh;
    this.textContent = autoRefresh ? "自动刷新: 开 (15s)" : "自动刷新: 关";
    resetTimer();
  };

  loadData();
  resetTimer();
})();
</script>
</body>
</html>
"""
