# 安装与部署指南

本文档说明如何部署 `server-hub` 的全部服务端与客户端组件。所有服务端、前端与客户端配置已统一为 **YAML（`snake_case`）**，不再混用 `.env` / `.json`。

> **版本提示**：`server-hub --config` 与 `web-terminal /config.yaml` 统一配置自 `v0.2.1` 起生效（`v0.2.0` 旧包仍为 `hub.env` + `config.json`）。请替换下文 `VER` 为目标 Release 版本。

## 1. 架构与配置文件总览

推荐双机隔离部署（同机部署时请同样保留独立域名、独立系统用户与目录权限隔离）：

| 节点 | 组件 | 域名 | 统一配置文件路径 | 权限 | 示例模板 |
| --- | --- | --- | --- | --- | --- |
| 云服务器 A | `server-hub`（监控面板 + API + 盲中继） | `https://monitor.example.com` | `/etc/server-hub-hub/config.yaml` | `root:serverhub 0640` | [hub.yaml.example](../deploy/config/hub.yaml.example) |
| 云服务器 B | `server-hub-notifyd`（通知网关 + 看门狗） | `https://notify.example.com` | `/etc/server-hub-notify/config.yaml` | `notifyd:notifyd 0600` | [notifyd.yaml.example](../deploy/config/notifyd.yaml.example) |
| 云服务器 B | `web-terminal`（只读静态 WebSSH 站） | `https://ssh.example.com` | `/srv/web-terminal/config.yaml` | `root:root 0644` | [web-terminal.yaml.example](../deploy/config/web-terminal.yaml.example) |
| 受管节点 | `server-hub-agent`（监控采集 + 可选隧道） | — | `/etc/server-hub/agent.yaml`（或 `~/.config/server-hub/agent.yaml`） | `root:sysmon 0640` | [agent.yaml.example](../deploy/config/agent.yaml.example) |
| 受管节点 | `server-hub-smart-collector`（可选离线 SMART） | — | `/etc/server-hub/smart-collector.yaml` | `root:root 0644` | [smart-collector.yaml.example](../deploy/config/smart-collector.yaml.example) |

**通用环境变量（在每台目标 Ubuntu 服务器上先执行）：**

```bash
export VER="v0.2.1" # 替换为实际 Release 标签
export ARCH="$(dpkg --print-architecture)" # amd64 或 arm64
export BASE_URL="https://github.com/isolitude/server-hub/releases/download/${VER}"
```

**生成 Hub ↔ Notifyd 共享令牌（保存备用）：**

```bash
openssl rand -hex 32
```

---

## 2. 部署服务端 A：监控面板（`server-hub`）

### 2.1 下载并校验二进制与 systemd 单元

```bash
TMP=$(mktemp -d)
curl -fsSL -o "$TMP/manifest.json" "${BASE_URL}/manifest.json"
curl -fsSL -o "$TMP/manifest.json.sig" "${BASE_URL}/manifest.json.sig"
curl -fsSL -o "$TMP/release.pub" "${BASE_URL}/release.pub"
curl -fsSL -o "$TMP/server-hub" "${BASE_URL}/server-hub_linux_${ARCH}"
curl -fsSL -o "$TMP/systemd-units.tar.gz" "${BASE_URL}/systemd-units.tar.gz"

# 可选：如已安装 minisign，先验签清单
# minisign -V -p "$TMP/release.pub" -m "$TMP/manifest.json" -x "$TMP/manifest.json.sig"

# 校验 SHA-256
python3 -c "import json; m=json.load(open('$TMP/manifest.json')); print(next(a['sha256'] for a in m['artifacts'] if a['name']=='server-hub' and a['arch']=='${ARCH}'), '$TMP/server-hub')" | sed 's/ /  /' | sha256sum -c -

sudo install -m 0755 "$TMP/server-hub" /usr/local/bin/server-hub
tar -xzf "$TMP/systemd-units.tar.gz" -C "$TMP"
sudo cp "$TMP/server-hub.service" /etc/systemd/system/server-hub.service
rm -rf "$TMP"
```

### 2.2 创建用户、数据目录与 `config.yaml`

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin --user-group serverhub
sudo mkdir -p /var/lib/server-hub-hub /etc/server-hub-hub
sudo chown serverhub:serverhub /var/lib/server-hub-hub
sudo chmod 0750 /var/lib/server-hub-hub
sudo chown root:serverhub /etc/server-hub-hub
sudo chmod 0750 /etc/server-hub-hub

# 参考 deploy/config/hub.yaml.example 创建配置
sudo tee /etc/server-hub-hub/config.yaml >/dev/null <<'EOF'
listen_addr: "127.0.0.1:8080"
data_dir: "/var/lib/server-hub-hub"
terminal_url: "https://ssh.example.com"
notifyd_url: "https://notify.example.com/api/v1/notify"
notifyd_token: "替换为生成的随机令牌"
allowed_origins: []
allowed_terminal_origins: []
offline_threshold_sec: 30
allow_loopback_notify: false
allow_direct_tcp_loopback: false
allow_direct_tcp_private: false
dev_insecure_cookies: false
EOF

sudo chown root:serverhub /etc/server-hub-hub/config.yaml
sudo chmod 0640 /etc/server-hub-hub/config.yaml
```

> `server-hub` 启动时会拒绝 world-readable/writable（如 `0644`）的配置文件；请保持 `0640` 或 `0600`。

### 2.3 启动服务与配置 Nginx + HTTPS

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now server-hub
sudo systemctl status server-hub --no-pager
```

将 [monitor.conf](../deploy/nginx/monitor.conf) 复制到 `/etc/nginx/sites-available/monitor.conf`，替换域名与证书路径后启用：

```bash
sudo ln -s /etc/nginx/sites-available/monitor.conf /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

### 2.4 初始化管理员账号与 Passkey

读取首次启动生成的本地引导密钥：

```bash
sudo cat /var/lib/server-hub-hub/bootstrap.secret
```

浏览器访问 `https://monitor.example.com`，输入引导密钥、管理员账号密码并绑定 Passkey（WebAuthn）。

---

## 3. 部署服务端 B-1：通知网关（`server-hub-notifyd`）

### 3.1 下载并安装二进制与 systemd 单元

```bash
TMP=$(mktemp -d)
curl -fsSL -o "$TMP/manifest.json" "${BASE_URL}/manifest.json"
curl -fsSL -o "$TMP/server-hub-notifyd" "${BASE_URL}/server-hub-notifyd_linux_${ARCH}"
curl -fsSL -o "$TMP/systemd-units.tar.gz" "${BASE_URL}/systemd-units.tar.gz"

python3 -c "import json; m=json.load(open('$TMP/manifest.json')); print(next(a['sha256'] for a in m['artifacts'] if a['name']=='server-hub-notifyd' and a['arch']=='${ARCH}'), '$TMP/server-hub-notifyd')" | sed 's/ /  /' | sha256sum -c -

sudo install -m 0755 "$TMP/server-hub-notifyd" /usr/local/bin/server-hub-notifyd
tar -xzf "$TMP/systemd-units.tar.gz" -C "$TMP"
sudo cp "$TMP/server-hub-notifyd.service" /etc/systemd/system/server-hub-notifyd.service
rm -rf "$TMP"
```

### 3.2 创建用户与 `config.yaml`

`server-hub-notifyd` 强制要求配置文件权限为 **`0600` 或 `0400`**，否则拒绝启动。

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin --user-group notifyd
sudo mkdir -p /etc/server-hub-notify
sudo chown root:notifyd /etc/server-hub-notify
sudo chmod 0750 /etc/server-hub-notify

# 参考 deploy/config/notifyd.yaml.example 创建配置
sudo tee /etc/server-hub-notify/config.yaml >/dev/null <<'EOF'
listen_addr: "127.0.0.1:8090"
rate_limit_per_min: 20
dedup_window_sec: 300
max_body_bytes: 16384
retry_attempts: 3

tokens:
  hub: "替换为与 Server A config.yaml 相同的 notifyd_token"

watchdog:
  enabled: true
  hub_health_url: "https://monitor.example.com/healthz"
  interval_sec: 30
  failure_threshold: 3
  recovery_threshold: 2
  timeout_sec: 10

silence_windows: []

channels:
  - type: feishu
    url: "https://open.feishu.cn/open-apis/bot/v2/hook/replace-me"
  # 亦支持 dingtalk / wecom / telegram / webhook，详见 notifyd.yaml.example
EOF

sudo chown notifyd:notifyd /etc/server-hub-notify/config.yaml
sudo chmod 0600 /etc/server-hub-notify/config.yaml
```

### 3.3 启动服务、配置 Nginx 与测试

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now server-hub-notifyd
sudo systemctl status server-hub-notifyd --no-pager
```

将 [notify.conf](../deploy/nginx/notify.conf) 复制到 `/etc/nginx/sites-available/notify.conf`，替换域名与证书路径后启用：

```bash
sudo ln -s /etc/nginx/sites-available/notify.conf /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

发送测试通知确认链路正常：

```bash
curl -fsS -X POST https://notify.example.com/api/v1/notify \
  -H "Authorization: Bearer 你的_NOTIFYD_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"source":"manual-test","severity":"info","title":"Notifyd test","message":"hello from server-hub"}'
```

---

## 4. 部署服务端 B-2：WebSSH 前端（`web-terminal`）

`web-terminal` 与 `notifyd` 使用独立域名，且 [server-hub-notifyd.service](../deploy/systemd/server-hub-notifyd.service) 已配置 `InaccessiblePaths=/srv/web-terminal /etc/nginx` 实现隔离。

### 4.1 使用内置公钥的安装器部署

```bash
curl -fsSL -o server-hub-installer "${BASE_URL}/server-hub-installer_linux_${ARCH}"
chmod +x server-hub-installer

sudo ./server-hub-installer \
  --source "${BASE_URL}" \
  --mode web-terminal \
  --web-root /srv/web-terminal
```

### 4.2 配置 `/srv/web-terminal/config.yaml`

```bash
# 参考 deploy/config/web-terminal.yaml.example 创建配置
sudo tee /srv/web-terminal/config.yaml >/dev/null <<'EOF'
hub_origin: "https://monitor.example.com"
EOF

sudo chown root:root /srv/web-terminal/config.yaml
sudo chmod 0644 /srv/web-terminal/config.yaml
```

后续通过 `server-hub-installer --mode web-terminal` 升级时会自动保留已有的 `config.yaml`。

### 4.3 配置 Nginx + HTTPS

将 [ssh.conf](../deploy/nginx/ssh.conf) 复制到 `/etc/nginx/sites-available/ssh.conf`：
- 修改 `server_name` 和证书路径为 `ssh.example.com`。
- 将两处 CSP `connect-src` 中的 `https://monitor.example.com wss://monitor.example.com` 替换为你的实际 Hub 域名。
- 保留 `application/wasm wasm;` MIME 类型及仅允许 `GET`/`HEAD` 的只读限制。

```bash
sudo ln -s /etc/nginx/sites-available/ssh.conf /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

---

## 5. 部署客户端：受管节点（统一交互式安装器）

> **安全边界**：安装引导脚本与安装器二进制均仅托管在独立 GitHub Releases 上，绝不从 Hub 下载。安装器内置签名公钥，安装过程强制执行 `minisign` 验签、SHA-256 校验与防降级检查。

### 5.1 推荐：统一交互式 Shell 向导

系统服务模式（推荐，支持离线 SMART 采集；使用 `sudo -E` 保留当前 shell 中的代理环境变量）：

```bash
curl -fsSL https://github.com/isolitude/server-hub/releases/latest/download/install-client.sh | sudo -E bash
```

免 `sudo` 用户态模式（无 SMART 权限）：

```bash
curl -fsSL https://github.com/isolitude/server-hub/releases/latest/download/install-client.sh | bash
```

> **代理说明**：`install-client.sh` 与 `server-hub-installer` 会按优先级自动检测 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`（含小写）、`/etc/environment`、GNOME（`gsettings`）及 KDE（`kioslaverc`）系统代理（即使通过 `sudo` 运行也会探测 `SUDO_USER` 的桌面代理）。默认下载超时为 `10m`。如需手动指定代理或禁用代理，可使用 `--proxy` 与 `--timeout` 参数：
>
> ```bash
> curl -fsSL https://github.com/isolitude/server-hub/releases/latest/download/install-client.sh | sudo -E bash -s -- --proxy http://127.0.0.1:7890 --timeout 15m
> # 强制直连：--proxy direct
> ```

如需固定版本，可在执行前设置 `SERVER_HUB_VERSION="v0.2.2"`；向导会自动探测 `nvidia-smi`、`smartctl`、`docker` 并在同一趟流程中完成：
1. 选择 `system` / `user` 模式与升级配置保留策略（默认保留既有 `agent.yaml`）；
2. 勾选 `gpu`、`nas_disk`（自动拉取并验签 `server-hub-smart-collector`、写入 `smart-collector.yaml`、启用 `server-hub-smart.timer`）、`docker`（生成仅监听 `127.0.0.1:2375` 的只读 `docker-socket-proxy.compose.yml`）以及本地 `enable_ssh_tunnel` 门禁；
3. 静默读入一次性 `reg_token`（仅经 `stdin` 传给 `register --token-stdin`）并启动对应 systemd 服务。

也可直接下载 `server-hub-installer_linux_${ARCH}` 后执行 `sudo ./server-hub-installer --interactive`。

### 5.2 高级：非交互式单组件命令行部署

先下载安装器（Release 二进制已内置签名公钥，无需手动传 `--pubkey`）：

```bash
export VER="v0.2.1" # 替换为实际 Release 标签
export ARCH="$(dpkg --print-architecture)"
export BASE_URL="https://github.com/isolitude/server-hub/releases/download/${VER}"

curl -fsSL -o server-hub-installer "${BASE_URL}/server-hub-installer_linux_${ARCH}"
chmod +x server-hub-installer
```

> 提权执行前建议对照 `manifest.json` 校验 `server-hub-installer` 的 SHA-256。

#### 方式 A：系统服务模式（推荐，需 `sudo`）

```bash
sudo ./server-hub-installer \
  --source "${BASE_URL}" \
  --mode system \
  --artifact server-hub-agent
```

若宿主机需经代理下载 Release，请使用 `sudo -E ./server-hub-installer ...` 或显式传入 `--proxy http://127.0.0.1:7890`（`--proxy direct` 强制直连）、`--timeout 10m`。

随后在 Hub 面板点击「**+ 注册新节点**」获取 15 分钟有效的一次性 `reg_token`，在受管节点通过 `stdin` 传参注册并启动（禁止命令行 `--token` 明文传参）：

```bash
echo '粘贴你的_reg_token' | sudo -u sysmon server-hub-agent register \
  --hub https://monitor.example.com \
  --config /etc/server-hub/agent.yaml \
  --plugins sys \
  --token-stdin

sudo systemctl daemon-reload
sudo systemctl enable --now server-hub-agent
sudo systemctl status server-hub-agent --no-pager
```

如需 GPU、NAS 或 Docker 监控，将 `--plugins` 设为 `sys,gpu`、`sys,nas_disk` 或 `sys,gpu,nas_disk,docker`（完整配置见 [agent.yaml.example](../deploy/config/agent.yaml.example)）。

#### 方式 B：免 `sudo` 用户态模式（无 SMART 权限）

```bash
./server-hub-installer \
  --source "${BASE_URL}" \
  --mode user \
  --artifact server-hub-agent

echo '粘贴你的_reg_token' | ~/.local/bin/server-hub-agent register \
  --hub https://monitor.example.com \
  --config ~/.config/server-hub/agent.yaml \
  --plugins sys \
  --token-stdin

systemctl --user daemon-reload
systemctl --user enable --now server-hub-agent
# 如需退出 SSH 后仍常驻（需管理员执行一次）：
# sudo loginctl enable-linger "$USER"
```

#### 可选增强能力

- **启用按需 WebSSH 隧道**（默认关闭，仅受管节点本地可开启）：
  在 `/etc/server-hub/agent.yaml` 中设置 `enable_ssh_tunnel: true` 后执行 `sudo systemctl restart server-hub-agent`。

- **启用离线 SMART 磁盘监控**（仅限 `system` 模式）：
  ```bash
  sudo apt-get install -y smartmontools
  sudo ./server-hub-installer \
    --source "${BASE_URL}" \
    --mode system \
    --artifact server-hub-smart-collector

  # 参考 deploy/config/smart-collector.yaml.example 创建配置
  sudo tee /etc/server-hub/smart-collector.yaml >/dev/null <<'EOF'
  output_path: "/run/server-hub/smart.json"
  allow_usb_bridges: false
  EOF

  sudo systemctl daemon-reload
  sudo systemctl enable --now server-hub-smart.timer
  sudo systemctl start server-hub-smart.service
  ```
  并确认 `/etc/server-hub/agent.yaml` 中 `smart_available: true`。

- **启用只读 Docker 监控**（严禁直接挂载 `/var/run/docker.sock` 给 agent）：
  ```bash
  docker compose -f deploy/docker/docker-socket-proxy.compose.yml up -d
  ```
  然后在 `/etc/server-hub/agent.yaml` 中加入 `docker` 插件与 `docker_proxy_url: "http://127.0.0.1:2375"` 并重启 agent。

---

## 6. 升级与回滚

- **升级 Agent / `web-terminal`**：替换 `--source` 为新版本 URL 重跑 `server-hub-installer`（自动验签、校验 SHA-256、防降级，且保留已有 `agent.yaml` 与 `config.yaml`）。
- **回滚 `web-terminal`**：
  ```bash
  sudo ./server-hub-installer \
    --mode web-terminal \
    --web-root /srv/web-terminal \
    --rollback
  ```
- **升级 `server-hub` / `server-hub-notifyd`**：下载新版本二进制并校验 SHA-256，覆盖 `/usr/local/bin/` 下对应文件后 `sudo systemctl restart`。
