# supip — 轻量级跨平台服务器状态与 IP 监控

一个极简、低流量的客户端/服务端监控工具，支持 **Windows / macOS / Linux** 客户端与 **Linux** 服务端：

- **客户端（Windows / macOS / Linux 通用）**：按设定周期（如 1 分钟或 5 分钟）向云端服务器加密上报节点状态、内存使用量、运行时长及当前内网 IP；当网络切换、公网/内网 IP 变动或断网恢复时，自动重连并同步最新 IP。
- **服务端（Linux）**：暴露单个 HTTP 端口，接收 RSA 加密签名的 JSON 心跳，自动从连接来源识别客户端真实公网 IP，持久化记录公网/内网 IP 变更历史，并提供带密码保护的 Web 状态面板（可同时供内网与公网访问）。
- **极简依赖**：仅需 Python 3.10+ 与 `cryptography`（**无需 `psutil`**，各平台均使用原生系统接口读取内存与运行时长）。

---

## 目录

1. [流量与安全设计](#流量与安全设计)
2. [第一步：生成 RSA 密钥](#第一步生成-rsa-密钥)
3. [第二步：部署 Linux 服务端](#第二步部署-linux-服务端)
4. [服务端邮件提醒配置（多邮箱与权限）](#服务端邮件提醒配置多邮箱与权限)
5. [第三步：Windows 客户端完整使用指南](#第三步windows-客户端完整使用指南)
6. [第四步：macOS 客户端完整使用指南](#第四步macos-客户端完整使用指南)
7. [第五步：Linux 客户端使用指南](#第五步linux-客户端使用指南)
8. [配置参数与常见问题排查](#配置参数与常见问题排查)

---

## 流量与安全设计

- **最小流量**：
  - 上报 JSON 明文仅约 110 字节，加密签名后请求体约 **900 字节**，服务端响应仅 **8 字节** (`{"ok":1}`)。
  - 服务端直接从 TCP 连接来源识别客户端真实公网 IP，客户端默认**不访问任何第三方查 IP 网站**（0 额外流量）。
  - 估算月流量（含 TCP/HTTP 头）：每 5 分钟上报约 **10 MB/月**；每 1 分钟约 **50 MB/月**。
- **RSA 双向安全通信**：
  - 使用 `keygen` 一键生成两个文件：`server.pem`（仅放服务端）和 `client.pem`（放到各客户端）。
  - 每次上报使用 **RSA-OAEP (SHA-256) + AES-256-GCM 加密** + **RSA-PSS (SHA-256) 签名** + **时间戳与 Nonce 防重放**。即使直接通过公网 IP 的 HTTP 传输，也不会泄露明文，无密钥者无法伪造上报。
- **Web 面板保护**：
  - 面板 (`/`) 与数据接口 (`/api/nodes`) 默认开启 HTTP Basic Auth 密码保护。

---

## 第一步：生成 RSA 密钥

在**任意一台已安装依赖的机器**（比如 Linux 服务端）上执行一次即可：

```bash
git clone https://github.com/DobricLilujun/supip.git
cd supip
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python3 -m supip.keygen -o ./keys
```

执行后会生成两个密钥文件：
- `keys/server.pem` → 留在 **Linux 服务端**（妥善保管，权限已设为 `600`）
- `keys/client.pem` → 拷贝到需要监控的 **Windows / macOS / Linux 客户端**（多台客户端可共用同一份 `client.pem`）

> 注意：`.gitignore` 已忽略 `keys/` 和 `*.pem`，请勿将密钥提交到 Git 仓库。

---

## 第二步：部署 Linux 服务端

### 1. 修改配置文件

```bash
cp config/server.example.json config/server.json
nano config/server.json
```

示例 `config/server.json`：

```json
{
  "host": "0.0.0.0",
  "port": 8787,
  "key": "./keys/server.pem",
  "db": "./data/supip.db",
  "user": "admin",
  "password": "请改成强密码",
  "trust_proxy": false,
  "max_skew": 120
}
```

> 若服务端放在 Nginx / Caddy 反向代理后面，请将 `"trust_proxy"` 改为 `true`，服务端会自动读取 `X-Forwarded-For` / `X-Real-IP`。

### 2. 放行端口并启动

确保云服务器安全组与系统防火墙已放行 `8787/tcp`（例如 `sudo ufw allow 8787/tcp`）。

前台测试运行：

```bash
source .venv/bin/activate
python3 -m supip.server -c config/server.json
```

打开浏览器访问 `http://<服务器公网或内网IP>:8787`，输入配置文件中的 `user` 和 `password` 即可进入监控面板。

### 3. 配置 `systemd` 开机自启（推荐）

假设项目放在 `/opt/supip`（若使用了 `.venv`，请将 `deploy/supip-server.service` 里的 `ExecStart` 改为 `/opt/supip/.venv/bin/python -m supip.server -c /opt/supip/config/server.json`）：

```bash
sudo cp deploy/supip-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now supip-server
sudo journalctl -u supip-server -f
```

---

## 服务端邮件提醒配置（多邮箱与权限）

服务端内置纯标准库 SMTP 异步告警模块，支持在 **公网/内网 IP 变更**、**节点沟通断开（离线）** 及 **重新上线恢复** 时自动发送邮件，且支持指定多个收件人邮箱并按**事件类型 / 节点名称**分配不同邮箱的接收权限。

### 1. 在 `config/server.json` 中配置 `email`

```json
"email": {
  "enabled": true,
  "smtp_host": "smtp.qq.com",
  "smtp_port": 465,
  "security": "ssl",
  "username": "你的发件邮箱@qq.com",
  "password": "SMTP授权码（非登录密码）",
  "from": "supip 监控 <你的发件邮箱@qq.com>",
  "to": [
    "admin1@example.com",
    "admin2@example.com"
  ],
  "recipients": [
    {
      "email": "ip-watcher@example.com",
      "events": ["ip_change"],
      "nodes": ["*"]
    },
    {
      "email": "oncall@example.com",
      "events": ["offline", "online"],
      "nodes": ["prod-*", "office-win"]
    }
  ],
  "events": {
    "wan_ip_change": true,
    "lan_ip_change": true,
    "offline": true,
    "online_recovery": true
  },
  "cooldown_seconds": 300,
  "timeout": 15
}
```

### 2. 多邮箱与权限说明

- **`to`（简单多邮箱列表）**：写入的所有邮箱都会接收所有已开启的告警事件（适合大多数场景）。
- **`recipients`（精细权限规则，可选）**：可为每个邮箱单独限定：
  - `events`：允许接收的事件类型，可选 `"*"`、`"ip_change"`（含公网与内网）、`"wan_ip_change"`、`"lan_ip_change"`、`"offline"`（沟通断开）、`"online"`（恢复上线）。
  - `nodes`：允许接收哪些节点的告警，支持通配符（如 `["*"]`、`["prod-*"]`、`["win-office-01"]`）。
- 也可通过环境变量 `SUPIP_SMTP_PASSWORD` 传入 SMTP 授权码，避免明文写在配置文件里。

### 3. 常见邮箱 SMTP 参数速查

| 邮箱服务商 | `smtp_host` | `smtp_port` | `security` | 密码说明 |
| --- | --- | --- | --- | --- |
| QQ 邮箱 | `smtp.qq.com` | `465` | `ssl` | 需在 QQ 邮箱设置 → POP3/SMTP 中生成 **授权码** |
| 163 邮箱 | `smtp.163.com` | `465` | `ssl` | 需在邮箱设置中开启 SMTP 并生成 **授权密码** |
| Gmail | `smtp.gmail.com` | `465` | `ssl` | 需开启两步验证并创建 **App Password（应用专用密码）** |
| Outlook / 365 | `smtp.office365.com` | `587` | `starttls` | 账号密码或应用密码 |

### 4. 一键测试邮件

重启服务端后，打开 Web 监控面板右上角即可看到 **`邮件提醒: 已启用 (N 个邮箱)`**，点击 **`发送测试邮件`** 按钮即可立即验证 SMTP 配置与所有收件人是否能正常收到邮件。

---

## 第三步：Windows 客户端完整使用指南

支持 **Windows 10 / Windows 11 / Windows Server**。

### 1. 安装 Python（如未安装）

前往 [python.org](https://www.python.org/downloads/windows/) 下载 Python 3.11 或 3.12 安装包。  
**重要**：安装界面最下方务必勾选 **`Add python.exe to PATH`**。

### 2. 下载代码并安装依赖

打开 **PowerShell**（可在开始菜单搜索 `PowerShell`），执行：

```powershell
# 进入你想存放的目录（示例：C:\supip）
git clone https://github.com/DobricLilujun/supip.git C:\supip
cd C:\supip

# 创建虚拟环境并安装唯一依赖 cryptography
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

> 如果 PowerShell 提示禁止运行脚本，可直接不激活环境，用完整路径安装依赖：
> ```powershell
> .\.venv\Scripts\python.exe -m pip install -r requirements.txt
> ```

### 3. 放入密钥并修改配置

1. 在 `C:\supip` 下新建 `keys` 文件夹，将服务端生成的 **`client.pem`** 拷贝进去（路径为 `C:\supip\keys\client.pem`）。
2. 复制配置文件：
   ```powershell
   copy config\client.example.json config\client.json
   notepad config\client.json
   ```
3. 修改 `config\client.json`：
   ```json
   {
     "server": "http://你的云端服务器IP:8787",
     "key": "./keys/client.pem",
     "interval": 300,
     "id": "win-office-01",
     "timeout": 10,
     "public_ip_url": ""
   }
   ```
   - `interval`：上报周期（秒），`60` = 每 1 分钟，`300` = 每 5 分钟。
   - `id`：在监控面板显示的机器名称（留空则自动使用 Windows 计算机名）。

### 4. 单次测试上报

```powershell
.\.venv\Scripts\python.exe -m supip.client -c config\client.json --once
```

看到 `Reported ok: id=win-office-01 ram=... lan=...` 即表示加密认证与上报成功，此时刷新服务端 Web 面板即可看到该 Windows 机器。

### 5. 运行方式（前台 / 无黑框后台）

- **方式 A（有日志窗口，适合调试）**：双击 `deploy\run-client.bat`。
- **方式 B（完全后台无黑框，推荐日常使用）**：双击 `deploy\run-client-hidden.vbs`。

### 6. 设置 Windows 开机自启（二选一）

#### 方法 A：放入「启动」文件夹（最简单）
1. 按 `Win + R`，输入 `shell:startup` 回车，打开启动文件夹。
2. 右键 `C:\supip\deploy\run-client-hidden.vbs` → **创建快捷方式**。
3. 把创建的快捷方式拖进刚才打开的「启动」文件夹即可，下次登录 Windows 自动静默运行。

#### 方法 B：使用 Windows 任务计划程序（支持开机即启动、无需登录）
以**管理员身份**打开 PowerShell，运行下面一条命令（路径按实际修改）：

```powershell
schtasks /Create /TN "SupipClient" /TR "wscript.exe C:\supip\deploy\run-client-hidden.vbs" /SC ONSTART /RU SYSTEM /RL HIGHEST /F
```

常用管理命令：
```powershell
# 立即启动任务
schtasks /Run /TN "SupipClient"
# 查看任务状态
schtasks /Query /TN "SupipClient"
# 删除自启任务
schtasks /Delete /TN "SupipClient" /F
```

### 7. 如何停止 Windows 后台客户端

打开 PowerShell 查看并结束对应的 `pythonw.exe` 进程：

```powershell
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object { $_.CommandLine -like "*supip.client*" } | ForEach-Object { Stop-Process -Id $_.ProcessId }
```

---

## 第四步：macOS 客户端完整使用指南

支持 **Apple Silicon (M1 / M2 / M3 / M4)** 与 **Intel Mac**（自动适配 16KB / 4KB 内存页大小）。

### 1. 准备 Python 3

打开 **终端（Terminal）** 检查 Python 版本：

```bash
python3 --version
```

若系统未安装或版本低于 3.10，推荐通过 Homebrew 安装：

```bash
brew install python
```

### 2. 下载代码并安装依赖（推荐使用虚拟环境）

> macOS 上直接使用 `pip3 install` 可能会触发 PEP 668 `externally-managed-environment` 报错，使用 `.venv` 虚拟环境可以完美避免。

```bash
git clone https://github.com/DobricLilujun/supip.git ~/supip
cd ~/supip

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. 放入密钥并修改配置

1. 新建 `keys` 目录，将服务端生成的 **`client.pem`** 放到 `~/supip/keys/client.pem`，并收紧权限：
   ```bash
   mkdir -p ~/supip/keys
   # 把 client.pem 拷进来后执行：
   chmod 600 ~/supip/keys/client.pem
   ```
2. 复制并编辑配置文件：
   ```bash
   cp config/client.example.json config/client.json
   nano config/client.json
   ```
   示例 `config/client.json`：
   ```json
   {
     "server": "http://你的云端服务器IP:8787",
     "key": "/Users/你的用户名/supip/keys/client.pem",
     "interval": 300,
     "id": "macbook-pro",
     "timeout": 10,
     "public_ip_url": ""
   }
   ```
   > 建议使用绝对路径填写 `key`，方便后续后台常驻服务读取。

### 4. 单次测试与前台运行

```bash
# 测试单次上报
~/supip/.venv/bin/python -m supip.client -c ~/supip/config/client.json --once

# 前台持续运行（按 Ctrl+C 停止）
~/supip/.venv/bin/python -m supip.client -c ~/supip/config/client.json
```

看到 `Reported ok: id=macbook-pro ram=... lan=...` 即表示成功，服务端 Web 面板会立即显示系统标签 `MAC` 及当前内存、公网/内网 IP。

### 5. 设置 macOS 后台常驻与开机自启（`launchd` 推荐）

项目已内置 LaunchAgent 模板 `deploy/com.supip.client.plist`。

1. 生成并安装 plist（下面命令会自动替换成你当前的用户名 `$USER`）：
   ```bash
   mkdir -p ~/Library/LaunchAgents
   sed "s|YOUR_USERNAME|$USER|g" ~/supip/deploy/com.supip.client.plist > ~/Library/LaunchAgents/com.supip.client.plist
   ```
2. 启动服务（此后每次登录自动启动，进程异常退出会自动重启）：
   ```bash
   launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.supip.client.plist
   ```
   *(较老版本 macOS 可使用 `launchctl load -w ~/Library/LaunchAgents/com.supip.client.plist`)*

3. 查看运行状态与日志：
   ```bash
   # 查看日志
   tail -f /tmp/supip-client.log

   # 检查是否正在运行
   launchctl list | grep com.supip.client
   ```

4. 停止或卸载服务：
   ```bash
   launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/com.supip.client.plist
   # 如需彻底移除开机自启：
   rm -f ~/Library/LaunchAgents/com.supip.client.plist
   ```

---

## 第五步：Linux 客户端使用指南

```bash
git clone https://github.com/DobricLilujun/supip.git /opt/supip
cd /opt/supip
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

mkdir -p keys
# 将 client.pem 放入 /opt/supip/keys/client.pem 后：
chmod 600 keys/client.pem

cp config/client.example.json config/client.json
nano config/client.json

# 单次测试
.venv/bin/python -m supip.client -c config/client.json --once
```

后台常驻（编辑 `deploy/supip-client.service` 中的 Python 路径后执行）：

```bash
sudo cp deploy/supip-client.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now supip-client
sudo journalctl -u supip-client -f
```

---

## 配置参数与常见问题排查

### 客户端命令行参数（可覆盖配置文件）

| 参数 | 环境变量 | 说明 |
| --- | --- | --- |
| `-c, --config` | - | JSON 配置文件路径 |
| `-s, --server` | `SUPIP_SERVER` | 服务端地址，如 `http://1.2.3.4:8787` 或 `1.2.3.4:8787` |
| `-k, --key` | `SUPIP_KEY` | `client.pem` 路径 |
| `-i, --interval` | `SUPIP_INTERVAL` | 上报周期（秒），默认 `60`，常用 `60` / `300` |
| `--id` | `SUPIP_ID` | 节点名称（默认取主机名） |
| `--once` | - | 仅上报一次并退出（适合测试） |
| `-q, --quiet` | - | 静默模式，仅输出警告与错误 |

### 常见问题排查

1. **上报返回 `401 unauthorized`**
   - 客户端 `client.pem` 与服务端 `server.pem` 不匹配，请确认两者由同一次 `python3 -m supip.keygen` 生成。
2. **上报返回 `400 clock_skew`**
   - 客户端与服务端系统时间差超过了 `max_skew`（默认 120 秒）。请在客户端或服务端开启 NTP 自动同步时间，或适当调大服务端 `server.json` 中的 `max_skew`。
3. **上报返回 `409 replay`**
   - 重复提交了同一个加密数据包，属于正常防重放拦截。
4. **连不上服务端（超时 / Connection refused）**
   - 检查云服务器安全组与 Linux 防火墙是否放行了服务端端口（默认 `8787`）。
   - 可在客户端用 `curl http://<服务器IP>:8787/health` 测试端口连通性，正常应返回 `{"status":"ok"}`。
5. **公网 IP 变动后多久更新？**
   - 正常情况下会在下一个周期（1 分钟或 5 分钟）自动上报并更新公网 IP；如果同时发生本地网卡/内网 IP 变更，客户端会在 15 秒内主动触发一次即时上报。

---

## 运行测试

```bash
python3 -W default -m unittest discover -s tests -v
```
