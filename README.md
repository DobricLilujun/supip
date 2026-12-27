# supip — 轻量级跨平台服务器状态与 IP 监控

一个极简、低流量的客户端/服务端监控工具：
- **客户端（Windows / Linux 通用）**：按设定周期（如 1 分钟 / 5 分钟）向云端服务器加密上报节点状态、内存使用量、运行时长及当前内网 IP；断网恢复或 IP 变动时自动重连并立即同步新 IP。
- **服务端（Linux）**：暴露单个 HTTP 端口，接收 RSA 加密签名的 JSON 心跳，自动识别客户端真实公网 IP，记录公网/内网 IP 变更历史，并提供带密码保护的 Web 状态面板（可同时供内网与公网访问）。
- **极简依赖**：仅依赖 `cryptography`，**无需 `psutil`**（Windows 通过 `GlobalMemoryStatusEx`，Linux 通过 `/proc/meminfo` 原生读取）。

---

## 流量与安全设计

- **最小流量**：
  - 精简 JSON 字段（明文仅约 110 字节），加密签名后请求体约 **900 字节**，服务端响应仅 **8 字节** (`{"ok":1}`)。
  - 服务端直接从连接来源读取真实公网 IP，客户端默认**不请求任何第三方 IP 查询网站**（0 额外流量）。
  - 估算月流量（含 TCP/HTTP 头）：每 5 分钟上报约 **10 MB/月**；每 1 分钟上报约 **50 MB/月**。
- **RSA 密钥认证与加密**：
  - 使用 `keygen` 一键生成两个密钥文件：`server.pem`（放服务端）和 `client.pem`（放客户端）。
  - 通信采用 **RSA-OAEP (SHA-256) + AES-256-GCM 加密** + **RSA-PSS (SHA-256) 签名** + **时间戳与 Nonce 防重放**，即使直接通过公网 IP 的 HTTP 传输也不会泄露明文，且无密钥者无法伪造上报。
- **Web 面板保护**：
  - 面板 (`/`) 与查询接口 (`/api/nodes`) 默认开启 HTTP Basic Auth；如果未配置密码，启动时会自动生成随机临时密码并打印在终端。

---

## 快速开始

### 1. 安装依赖（服务端和客户端机器均需执行）

```bash
pip install -r requirements.txt
```

### 2. 生成 RSA 密钥（任选一台机器执行一次）

```bash
python3 -m supip.keygen -o ./keys
```

会生成：
- `keys/server.pem` → 拷贝到 **Linux 服务端**
- `keys/client.pem` → 拷贝到 **Windows / Linux 客户端**（多台客户端可共用同一份 `client.pem`）

---

### 3. 启动 Linux 服务端

#### 方式 A：命令行直接启动

```bash
python3 -m supip.server \
  --host 0.0.0.0 \
  --port 8787 \
  --key ./keys/server.pem \
  --user admin \
  --password "你的强密码"
```

#### 方式 B：配置文件启动（推荐）

```bash
cp config/server.example.json config/server.json
# 编辑 config/server.json 修改 port、key、password
python3 -m supip.server -c config/server.json
```

启动后，在浏览器访问 `http://<服务器公网或内网IP>:8787`，输入用户名密码即可查看所有机器的实时状态、内存占用、公网/内网 IP 和 IP 变更历史。

> 若放在 Nginx/Caddy 反向代理后面，请在配置中设置 `"trust_proxy": true`（或命令行加 `--trust-proxy`），服务端会自动从 `X-Forwarded-For` / `X-Real-IP` 读取真实公网 IP。

---

### 4. 启动客户端（Windows & Linux）

#### Linux 客户端

```bash
# 每 1 分钟上报一次
python3 -m supip.client \
  --server http://<云端服务器IP>:8787 \
  --key ./keys/client.pem \
  --interval 60 \
  --id linux-home-01

# 或每 5 分钟上报一次（300 秒）
python3 -m supip.client -s <云端服务器IP>:8787 -k ./keys/client.pem -i 300 --id linux-home-01
```

#### Windows 客户端

```powershell
# 测试单次上报
python -m supip.client -s http://<云端服务器IP>:8787 -k keys\client.pem --id win-office-01 --once

# 持续运行（每 5 分钟上报一次）
python -m supip.client -s http://<云端服务器IP>:8787 -k keys\client.pem -i 300 --id win-office-01
```

也可以使用配置文件：复制 `config/client.example.json` 为 `config/client.json`，修改 `server`、`key`、`interval`、`id`，然后运行：
- Linux：`python3 -m supip.client -c config/client.json`
- Windows：双击 `deploy\run-client.bat` 或用 `pythonw -m supip.client -c config\client.json` 无黑框后台运行（可加入 Windows 任务计划程序开机自启）。

---

### 5. Linux `systemd` 后台常驻（可选）

以服务端为例（假设项目放在 `/opt/supip`）：

```bash
sudo cp deploy/supip-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now supip-server
sudo journalctl -u supip-server -f
```

Linux 客户端同理，使用 `deploy/supip-client.service`。

---

## 运行测试

```bash
python3 -m unittest discover -s tests -v
```
