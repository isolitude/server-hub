# 多服务器统一监控与零信任 WebSSH 平台技术方案（v3 · 路线 B）

> [!IMPORTANT]
> **核心信任模型（路线 B：不信任 Hub 的代码分发与中继）**：
> - **可信边界**：用户本人设备（独立书签/签名终端、本地 SSH 私钥、本地设备授权私钥、本地 `Host Key` 记录）、独立发布渠道（GitHub Releases + 离线发布签名公钥）、**第二台独立云服务器**（与 Hub 物理隔离、凭证隔离：承载只读 `web-terminal` 静态站，以及权限隔离的独立通知网关与 Hub 看门狗 `notifyd`）、各目标 Ubuntu 节点及其本地配置/`sshd`。
> - **不可信组件**：公网 Hub 服务器（假设攻击者可能完全控制其进程、数据库、监控静态资源与中继流量）。Hub 仅负责监控大盘展示、节点注册票据签发与加密字节流盲中继，**无权决定浏览器执行哪段终端代码、无权决定节点安装/升级什么程序、也无权远程开启节点本地特权或隧道**。

---

## 1. 目标与环境约定

面向个人管理的全 **Ubuntu** 异构服务器集群，监控大盘通过**公网 HTTPS + 2FA** 随时查看，终端通过**独立可信站点**发起端到端加密 SSH：
- **家用 NAS（Ubuntu）**：内网环境，关注物理盘 S.M.A.R.T 健康与温度（兼容休眠盘、离线特权采集）、`mdadm` / ZFS / 挂载点、只读 Docker 容器状态。
- **云服务器（Ubuntu）**：公网节点，关注 CPU/内存/磁盘/网络带宽与基础健康状态。
- **GPU 服务器（Ubuntu）**：内网/FRP/公网节点，关注每张显卡（按 **GPU UUID** 标识）利用率、显存、温度、功耗及脱敏后的占用进程摘要。

---

## 2. 整体系统架构与信任边界

采用 **“监控常驻连接 + SSH 按需独立连接”** 作为通道基线（避免单连接多路复用下的队头阻塞与慢消费者内存膨胀），并将 **发布渠道** 与 **WebSSH 终端前端** 彻底从 Hub 剥离。

```mermaid
flowchart LR
    subgraph TrustRelease["独立发布源 (GitHub Releases)"]
        GH["Agent / Notifyd / 静态终端签名发布包"]
    end

    subgraph CloudB["云服务器 B: 独立伴生节点 (与 Hub 物理与凭证隔离)"]
        TermHost["只读静态站 web-terminal (root:root 0644, Nginx 托管)"]
        NotifyD["notifyd (独立低权限用户: 通知 HTTP API + Hub 看门狗)"]
    end

    subgraph UserDev["用户可信设备 (浏览器 / PWA)"]
        DashUI["监控大盘页 (来自 Hub, 仅看状态)"]
        TermUI["可信终端页 (来自云服务器 B 书签)"]
        LocalKeys["本地信任库 (SSH私钥内存态 + 设备授权钥 + HostKey表)"]
        LocalKeys -. 仅本地可见 .-> TermUI
    end

    subgraph Hub["云服务器 A: 公网 Hub (不可信中继 & 监控后端)"]
        Auth["公网鉴权 (2FA + 本地初始化 + 限流)"]
        API["监控 API / Dashboard WSS / 节点注册"]
        Relay["盲转发中继 (仅透传 SSHv2 密文)"]
        DB["SQLite (WAL 历史聚合 & 节点元数据)"]
        Alert["告警规则引擎"]
        Auth --> API
        API <--> DB
        API --> Alert
    end

    subgraph Nodes["受管 Ubuntu 节点"]
        subgraph NodeIntranet["内网节点 (可选 agent_tunnel)"]
            AgentA["Agent (sysmon, NoNewPrivileges=true)"]
            TimerA["离线 root systemd timer (定时写只读 SMART JSON)"]
            SSHDA["原生 sshd (127.0.0.1:22)"]
            TimerA -. "只读文件" .-> AgentA
            AgentA -. "本地开启+设备验签后拨号" .-> SSHDA
        end
        subgraph NodeDirect["公网云 / 已配 FRP 节点 (direct_tcp 或 disabled)"]
            AgentB["Agent (纯只读监控, 无隧道能力)"]
            SSHDB["原生 sshd (公网IP或FRP端口)"]
        end
    end

    GH -. "本地验签部署" .-> Nodes
    GH -. "独立签名发布" .-> TermHost
    TermHost ==> TermUI
    DashUI <== "HTTPS / WSS (监控)" ==> API
    DashUI -. "仅传 node_id 提示" .-> TermUI
    TermUI <== "WSS 承载 SSHv2 密文" ==> Relay
    API <== "常驻监控 WSS" ==> AgentA
    API <== "常驻监控 WSS" ==> AgentB
    Relay <== "按需独立出站隧道 WSS" ==> AgentA
    Relay -. "模式B: 校验后 TCP 盲转" .-> SSHDB
    Alert -. "Bearer Token 推送 POST /api/v1/notify" .-> NotifyD
    NotifyD -. "定时探测 Hub /healthz (宕机直报)" .-> API
```

### 通道解耦设计
1. **常驻监控通道**：Agent 启动后主动与 Hub 建立 1 条持久 WSS 连接，仅用于心跳、只读指标上报和接收“隧道发起通知”。
2. **按需独立 SSH 通道**：仅当用户发起 SSH 时按需建立独立连接——`direct_tcp` 由 Hub 发起 TCP 拨号；`agent_tunnel` 由 Hub 通过监控通道下发 `tunnel_offer {session_id}`，Agent 校验本地开关后**新开一条独立出站 WSS** 专用于该次终端会话，会话结束立即销毁。

---

## 3. 零信任 WebSSH 与独立可信终端设计

### 3.1 终端客户端与 Hub 彻底隔离（解决 P0-1）
- **独立源部署（云服务器 B）**：监控大盘部署在云服务器 A 的 `https://monitor.example.com`（由 Hub 提供）；WebSSH 终端静态站部署在**独立的云服务器 B** 的 `https://ssh.example.com`（由 Nginx 直接托管 `/srv/web-terminal` 只读静态目录，目录属主 `root:root` `0644`，仅通过独立签名发布更新，云服务器 A 上没有任何云服务器 B 的部署凭证或静态文件）。
- **同机隔离要求（云服务器 B）**：云服务器 B 同时运行独立通知网关 `notifyd`（见 §5.3），二者必须在操作系统与域名层面严格隔离：`notifyd` 运行在独立域名（如 `https://notify.example.com`）与独立低权限 systemd 用户（`notifyd`，开启 `NoNewPrivileges=true`、`ProtectSystem=strict`），对 `/srv/web-terminal` 和 Nginx 配置**零写权限**，防止通知接口被攻击后污染终端静态代码。
- **无共享父域 Cookie**：Hub 的登录 Cookie 严格绑定在 `monitor.example.com`（不设 `Domain=.example.com`）。独立终端页通过以下安全流程获取中继权限：
  1. 用户从浏览器可信书签或已安装的独立站 PWA 打开终端（大盘页上的“在独立终端打开”按钮会在 URL Query 中仅传递不可信的 `node_id` 提示；非敏感显示提示 `user`/`mode`/`host`/`port` 与 60 秒单次单节点 `relay_ticket` 严格经 URL Fragment `#...` 传递并由终端页读入内存后立即 `history.replaceState` 抹除，绝不进入 Query、Nginx 日志、Referer 或 Cookie；生产环境下 `Hub Origin` 由云服务器 B 独立终端站的只读静态 `/config.json` 或构建变量 `VITE_HUB_ORIGIN` 固定，仅回环本地开发允许 `#hub=` 指向 loopback）。
  2. 终端页与 Hub 的中继票据接口通信（严格限定 `CORS Origin == https://ssh.example.com`，并由终端页持有独立的中继认证态或短期一次性单节点 `relay_ticket`）建立 WSS 盲中继。
- **主机身份强绑定（防 Hub 调包/MITM）**：
  - 首次连接节点前，用户须通过服务器控制台等独立渠道获取 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` 指纹并在可信终端页核对确认。
  - 指纹绑定到**稳定的不可变 `node_id`**（不随显示名称变化），存储在独立终端域的 `IndexedDB`；缓存清空、更换设备或服务器重装换钥均强制要求重新人工核验，绝不静默接受新指纹。
- **Passkey 加密 SSH 身份（已落地，见 [`docs/ssh_identity.md`](./ssh_identity.md)）**：默认在独立终端本地生成 Ed25519 SSH 身份并用 WebAuthn PRF + HKDF-SHA-256 + AES-256-GCM 双层加密存入 Hub，明文与 PRF 永不离开可信终端内存；同时保留折叠的应急本地私钥模式（支持 RSA / Ed25519 / ECDSA，仅限 `direct_tcp`）。

### 3.2 每节点可选 3 种 SSH 模式

| SSH 模式 | 适用场景 | 触发条件与流量路径 | 安全边界 |
| :--- | :--- | :--- | :--- |
| **`disabled`（默认）** | 仅监控节点 | 无网页终端 | Agent 无隧道功能，无终端入口 |
| **`direct_tcp`** | 云服务器公网 SSH / 已有 FRP 转发 | 可信终端 WASM ↔ Hub 校验后 TCP 盲中继 ↔ 预登记 `host:port` | Agent 保持 100% 纯只读；公网/FRP 端口访问控制仍由节点自身网络边界负责 |
| **`agent_tunnel`** | 无公网 IP 且无 FRP 的内网 NAS / GPU | **须节点本地开启** + 设备签发一次性挑战授权 → Agent 拨号 `127.0.0.1:22` | 阻止 Hub 擅自探测内网 `sshd`；最终登录仍由 `sshd` 验证用户 SSH 私钥 |

### 3.3 `agent_tunnel` 门禁：区分“触发拨号”与“登录服务器”（解决 P0-3）

```mermaid
sequenceDiagram
    participant T as "可信终端 (独立静态站 + WASM)"
    participant H as "公网 Hub (盲中继)"
    participant A as "内网节点 Agent (本地已启用隧道)"
    participant S as "本机原生 sshd (127.0.0.1:22)"

    T->>H: "1. 携带短期单节点 relay_ticket 发起 WSS"
    H->>A: "2. 通知新开独立隧道 WSS (session_id)"
    A->>A: "3. 检查本地配置 enable_ssh_tunnel == true 及并发上限"
    A-->>T: "4. 经 Hub 透传返回 32B 随机 challenge + 15s 过期时间"
    T->>T: "5. 本地用【设备授权私钥】签名 (node_id, purpose, session_id, challenge, exp)"
    T->>A: "6. 返回签名授权载荷"
    A->>A: "7. 对照本地 authorized_devices.pub 验签、核对单次 challenge 防重放"
    A->>S: "8. 验签通过后 net.Dial(tcp, 127.0.0.1:22)"

    Note over T,S: "此后进入标准 SSHv2 端到端加密握手与会话"
    T<<->>S: "9. Curve25519 密钥交换 -> 校验绑定到 node_id 的 Host Key"
    T->>S: "10. 本地【SSH 登录私钥】完成 sshd PublicKey 认证"
    T<<->>S: "11. 交互式终端流 & Resize"
```

- **密钥算法与职责模式**：`agent_tunnel` 门禁挑战签名与验签支持现代标准 SSH 算法（RSA via `rsa-sha2-256`、Ed25519、ECDSA，拒绝弱算法 `ssh-dss` 与旧版 SHA-1 `ssh-rsa`）。前端 `agent_tunnel` **强制使用 Passkey 解锁出的 SSH 身份私钥**作为门禁密钥（阻止被攻破的 Hub 擅自拨号本机 22 端口）；默认 SSH 登录复用同一私钥，若不将该公钥加入 `~/.ssh/authorized_keys` 而勾选「自定义 SSH 登录私钥」，即可实现严格双钥分离。应急本地私钥模式被严格限制在 `direct_tcp`（WASM 层默认 `allowLoginKeyAsGate: false`）。若绑定云同步 Passkey，同步凭据亦可通过门禁；撤销时移除对应 Passkey 凭据即可。
- **连接保活**：WASM SSHv2 客户端默认启用加密通道内保活（`keepalive@openssh.com`，`ServerAliveInterval 60`、`ServerAliveCountMax 3`），防止长连接被 NAT/FRP/Nginx 空闲超时断开，连续无响应自动关闭会话。
- **残余风险透明声明**：一次性的挑战签名可以阻止被攻破的 Hub **主动触发**本机 `127.0.0.1:22` 拨号，但**在隧道已授权建立后，Hub 仍位于 TCP 字节流路径上**（虽无法解密 SSH 会话或通过 `sshd` 认证，但可中断连接或向已打开的流注入垃圾数据导致断流/向 `sshd` 发包）。若后续要求连“接管已授权字节流”也彻底防御，需在 Phase 4 进阶阶段在可信终端与 Agent 之间叠加一层端到端认证外层隧道（如 Noise IK / mTLS）。在此之前，文档与 UI 均不宣称“只有本人设备能触达 22 端口”。

### 3.4 `direct_tcp` 与 Webhook 的 SSRF 防护（解决 P1）
- `direct_tcp` 目标地址和端口仅能由管理员在节点配置中预登记，绝不从 WebSocket 请求参数动态读取。
- Hub 拨号与发送告警 Webhook 前，执行严格的**解析-校验-直连**流程：
  1. 解析域名的**全部 A/AAAA 记录**；
  2. 规范化 IPv4 映射的 IPv6 地址（如 `::ffff:127.0.0.1`）；
  3. 拒绝回环（`127.0.0.0/8`, `::1`）、链路本地与云元数据（`169.254.0.0/16`, `fe80::/10`）以及未显式放行的私网地址；
  4. **直接使用已校验通过的 IP 拨号**（防止 DNS Rebinding 攻击）；Webhook 禁止自动跟随 HTTP 重定向（或逐跳重复校验）。
- 边界说明：上述逻辑用于约束正常运行的 Hub；若防御已获 Hub root 的攻击者扫描云内网，必须由 Hub 之外的云安全组 / VPC 防火墙实施出站策略。

---

## 4. 异构采集、特权隔离与可信安装注册

### 4.1 隐私脱敏与特权隔离采集（解决 P0-4、P0-5）

| 采集模块 | 采集字段 | 权限与隔离实现 | 隐私与异常语义 |
| :--- | :--- | :--- | :--- |
| **`sys`（通用）** | CPU%、Load、内存/Swap、挂载点空间、网卡累计字节与速率、Uptime | 联网 Agent（`sysmon` 用户，`NoNewPrivileges=true`）读取 `/proc`、`/sys` | 网络计数器处理重启归零与溢出回绕 |
| **`gpu`（GPU 节点）** | **GPU UUID**（唯一标识，不用易漂移的 index）、型号、利用率、显存、温度、功耗；进程仅报 **`PID`、`进程名(comm)`、`显存`、`运行时间`** | 普通用户调用 `nvidia-smi` 摘要查询；读不到其他用户进程元信息时直接标 `hidden`，**绝不为补全字段提权** | **默认不采集 `cmdline` 与环境变量**（防泄露 API Token/数据库连接串）。如需命令行，须节点本地显式开启且优先白名单过滤，**绝不落库、不记日志、不进告警** |
| **`nas_disk`（Ubuntu NAS）** | 物理盘型号、温度、通电时长、SMART 健康、休眠状态、最后成功采集时间、`mdadm`/ZFS 状态 | **彻底弃用 `sudo smartctl`**！改由**不联网**的 root `systemd timer`（每 15~30 分钟）运行固定无参采集脚本，原子写入（临时文件 + `rename`）只读文件 `/run/server-hub/smart.json`（`0644 root:root`）。Agent 只读该文件，无法修改脚本、配置或指定设备路径 | 识别设备/桥接类型并在真实硬件验证休眠行为（不盲信 `-n standby`）；文件超时未更新标记为 **`stale`（过期）**，免 sudo 用户模式无采集器时标记 **`unavailable`** |
| **`docker`（容器机）** | 容器名、镜像、状态、重启次数、基础 CPU/内存 | 仅对接只读代理（如 `docker-socket-proxy` 仅开放 `CONTAINERS=1` 的 `GET` 只读接口） | 严禁将读写 `docker.sock` 直接挂载给 Agent |

### 4.2 初始采集频率与历史存储预算（采纳建议基线）

| 数据类别 | 初始采集间隔 | 内存与 SQLite 存储策略 |
| :--- | :--- | :--- |
| CPU、内存、网络、GPU 利用率与温度 | **2～3 秒** | 原始样本内存环形缓存 15 分钟；按分钟聚合落库（保留 `min`、`max`、`avg`、`last`、`sample_count`，**缺失样本绝不补零**） |
| GPU 进程摘要 | **5～10 秒** | 仅内存保留最新快照（不写历史表） |
| Docker 状态、挂载点、RAID/ZFS | **30～60 秒** | 保留最新状态与关键状态变更事件 |
| 机械硬盘 SMART（离线 Timer） | **15～30 分钟** | 休眠盘跳过并保留带 `collected_at` 时间戳的上次成功结果 |

历史曲线保留周期按阶段评估：**1 分钟精度保留 7 天 → 5 分钟精度保留 30 天 → 1 小时精度保留 1 年**（首版仅实现 1 分钟 7 天与 5 分钟 30 天两档，验证 SQLite 体积、WAL 清理与备份恢复后再扩充）。

### 4.3 安装与注册彻底解耦（解决 P0-2）

不再由 Hub 下发 `curl Hub/install.sh | sudo bash`，改为清晰的两步流：

#### 第一步：从独立可信源安装并验签（Hub 不参与）
1. 开发者使用离线/独立的 **发布签名私钥**（Ed25519 / `minisign`）对每个版本的 `manifest.json`（含版本号、架构 `amd64/arm64`、二进制与 systemd unit 的 SHA-256）签名，发布至 GitHub Releases。
2. 在目标 Ubuntu 服务器上，从独立发布源下载安装器与预置的**发布签名公钥**，在提权前核验安装器完整性；安装器下载目标二进制后：
   - 使用预置公钥验证 `manifest.json.sig`；
   - 校验二进制 SHA-256；
   - 核对本地已安装版本，**拒绝未经显式确认的降级安装**。
3. 明确区分两种安装路径与能力清单：
   - **Systemd 系统服务模式（需 sudo）**：二进制在 `/usr/local/bin/server-hub-agent`，配置在 `/etc/server-hub/`，状态在 `/var/lib/server-hub/`，以无登录 Shell 的 `sysmon` 用户 + `NoNewPrivileges=true` 运行；可选独立安装离线 root `server-hub-smart.timer`。
   - **免 sudo 用户态模式**：安装在 `~/.local/bin/` 与 `~/.config/server-hub/`，由 `systemd --user` 托管；**不安装** SMART 特权采集器，前端明确显示磁盘 SMART 不可用。

#### 第二步：通过浏览器签发的短期凭证完成节点注册（仅元数据绑定）
1. 管理员在 Hub 大盘点击「+ 注册新节点」，填写名称与分组，Hub 生成一个 **15 分钟有效的一次性注册凭证（`reg_token`）**，页面提供复制按钮。
2. 管理员在目标机器本地执行注册命令，**通过标准输入（stdin）或 `0600` 临时文件传入 `reg_token`**（绝不放在 URL Query、命令行参数或日志中）：
   ```bash
   # 示例：交互式或 stdin 传入注册凭证，本地参数决定是否启用特权/插件/隧道
   sudo -u sysmon server-hub-agent register \
     --hub https://monitor.example.com \
     --plugins sys,gpu \
     --token-stdin
   ```
3. 原子注册协议（防并发抢注与断网重试）：
   - Agent 本地首次生成专属 **Ed25519 节点身份密钥对**（私钥 `0600` 存本地）；
   - 通过 **`POST /api/agent/register`** 提交 `reg_token` 与 `node_pubkey`（普通 `GET` 绝不消耗凭证）；
   - Hub 在 SQLite 事务中原子地将 `reg_token` 与 `node_pubkey` 绑定并标记已认领：若响应在网络中丢失，**同一 `node_pubkey` 在有效期内可幂等重试**；任何**其他公钥**尝试认领同一 `reg_token` 均被拒绝。
4. **本地安全策略高于 Hub**：是否开启 `agent_tunnel`、是否开启 GPU `cmdline` 采集、信任哪些设备授权公钥，**全部仅由节点本地配置文件决定**，Hub 无法远程下发覆盖。

### 4.4 节点生命周期管理（解决 P1）
- **状态机精细区分**：前端明确区分 `online`（正常）、`offline`（心跳断开）、`plugin_error`（某采集插件异常）、`stale`（数据超时未更新）、`unavailable`（免 sudo 或无硬件不支持）。
- **凭证轮换与吊销**：支持节点在线生成新密钥对平滑轮换；支持在 Hub 一键吊销节点身份（立即踢断存量连接）；节点重装换钥需重新注册确认；同一 `node_id` 重复上线按规则拒绝或显式顶替并记审计日志；断线重连采用带随机抖动的指数退避（Exponential Backoff + Jitter），握手携带协议版本号。

---

## 5. 技术栈、公网鉴权与告警设计

### 5.1 前后端技术栈
- **监控大盘前端（Hub 内嵌）**：**React 19 + TypeScript + Vite + Tailwind CSS + shadcn/ui + Lucide + ECharts**（暗黑/浅色现代卡片风，等宽数字 `tabular-nums`，高信息密度节点卡片）。
- **独立可信终端前端（云服务器 B 只读静态托管）**：独立精简构建的 **React + TypeScript + Tailwind + xterm.js + Go WASM (`golang.org/x/crypto/ssh`)**，由云服务器 B 的 Nginx 直接托管只读静态目录（与 `notifyd` 进程及文件权限严格隔离），支持 PWA 独立窗口消除浏览器快捷键冲突。
- **后端与探针**：全 **Go**（`chi` + `SQLite WAL` + `coder/websocket` + `gopsutil`），Nginx 反向代理管理 HTTPS/WSS（配合 certbot / acme.sh 或已有证书，配置 WebSocket 升级与 `proxy_buffering off`，应用层仅信任本机回环反代透传的客户端 IP，静态终端站确保 `application/wasm` MIME 类型）。

### 5.2 公网鉴权加固（解决 P1）
1. **防抢先初始化**：Hub 首次启动时在服务器本地终端/文件生成一个**一次性本地初始化引导码（Bootstrap Secret）**，访问公网初始化页必须输入该引导码才能创建管理员并绑定 TOTP 2FA。
2. **认证与会话**：Argon2id 密码哈希 + 强制 **Passkey WebAuthn 2FA**（`rpId` 严格锁定为独立终端域名，登录断言不请求 PRF，经单次 `exchange_code` 回跳换取会话）+ **8 个离线一次性恢复码**（支持恢复后重置 Passkey 与 SSH 身份）；会话采用 `HttpOnly + Secure + SameSite=Strict` Host-Only Cookie；按 IP 限流与失败锁定。
3. **连接级鉴权**：所有 WebSocket 强制校验 `Origin`、会话有效性与节点权限；管理员点击“注销/踢下线”或修改密码时，**立即强制关闭该会话对应的所有存量 WebSocket 连接**。
4. **未登录零信息泄露**：未认证请求除登录页所需静态资源外，不返回任何节点数量、版本号或业务 API 细节。

### 5.3 独立通知 HTTP API 与 Hub 看门狗（`notifyd`，部署于云服务器 B）

将通知发送与 Hub 存活探测合并为轻量单二进制服务 `notifyd`，部署在**云服务器 B**，一举解决“Hub 挂了无人报警”和“避免在 Hub 上存放飞书/TG 等真实告警通道密钥”两个问题：

1. **统一通知 HTTP API（`POST /api/v1/notify`）**：
   - **鉴权与限流**：按调用方签发独立 Bearer Token（如 `hub-alert` 专用 Token），严格限制请求体大小（如 ≤ 16KB）、速率限制（如每分钟 ≤ 20 条）与短时内容去重，防止被攻破的 Hub 刷爆告警通道。
   - **密钥隔离**：飞书 / 钉钉 / Telegram / 企微 / 邮件等真实通道 Webhook 与 Token 仅保存在云服务器 B 的 `/etc/server-hub-notify/config.yaml`（`0600 notifyd:notifyd`），**Hub 永远不接触上游通道密钥**。
   - **标准告警载荷**：包含 `source`、`severity`（`info/warn/critical`）、`dedup_key`、`title`、`message`、`status`（`firing/resolved`）、`timestamp`，支持维护静默窗口与退避重试。
2. **内置 Hub 存活看门狗（Watchdog / Dead-man's Switch）**：
   - `notifyd` 内置定时协程，每 30 秒探测云服务器 A 的 `GET https://monitor.example.com/healthz`（返回最小健康 JSON，含 SQLite 连通性状态，不泄露敏感业务信息）；
   - 连续失败 N 次（默认 3 次 = 90 秒）后，直接调用本机上游通知通道发出「Hub 失联」高优告警；恢复后自动推送「Hub 已恢复」通知（带滞回防抖，不重复刷屏）。
3. **Hub 侧告警规则引擎**：
   - Hub 侧负责节点离线、温度/显存持续超阈值（如 > 85°C 持续 60 秒）及恢复滞回判定，触发后仅调用 `POST https://notify.example.com/api/v1/notify`（且同样遵守 §3.4 的 SSRF 与禁用重定向校验）。

---

## 6. 安全边界声明（假设攻击者获得 Hub Root 权限）

> [!CAUTION]
> 以下为本方案按路线 B 完整落地后的**真实安全边界**。Hub 上的 2FA、限流、SSRF 过滤和注册策略仅用于保护**正常运行时的 Hub**，不用于证明取得 Hub root 的攻击者也受其约束。

| 场景 | 假设 Hub 完全失陷（获得 root）后的真实影响与边界 |
| :--- | :--- |
| **监控数据与告警** | 已上报数据可被读取、篡改或丢弃；Hub 可伪造节点在线状态或压制告警。外部独立存活检查仅能发现 Hub 宕机或部分故障，不能证明上报指标真实。 |
| **已核验目标的 SSH 会话** | 在独立可信终端正确校验绑定到 `node_id` 的 Host Key 前提下，Hub 无法读取或篡改终端明文，但可观察连接时间、流量大小并主动中断连接。 |
| **首次连接 / 换设备 / 节点重装** | 若未通过服务器控制台等独立渠道核验 Host Key 指纹（或预置主机 CA），无法排除目标被 Hub 调包。Hub 展示的节点名称与指纹不能互相证明。 |
| **`agent_tunnel` 隧道** | 节点本地独立决定是否启用转发；未启用或无合法设备挑战签名时 Hub 无法触发本机拨号。*残余边界*：流建立后若未启用外层端到端认证隧道，Hub 可向已开放的流发送数据但仍无法通过 `sshd` 登录认证。 |
| **`direct_tcp` / `disabled`** | 关闭 Agent 转发不等于关闭节点公网或 FRP 已暴露的 SSH 端口；公网服务暴露面仍由节点自身防火墙与网络边界负责。 |
| **软件安装与版本升级** | Hub 可阻断注册，但**无权决定节点执行什么代码、启用什么特权或信任哪把设备公钥**（安装与升级完全受独立发布签名公钥约束）。 |

---

## 7. 推荐项目目录结构（Monorepo + 独立发布边界）

```text
server-hub/
├── proto/                          # 共享协议与数据结构 (Telemetry / Register / TunnelOffer)
├── cmd/
│   ├── hub/                        # 云服务器 A: Hub 主程序 (仅 embed 监控大盘)
│   ├── notifyd/                    # 云服务器 B: 独立通知 HTTP API + Hub 看门狗
│   ├── agent/                      # Ubuntu Agent (支持 register / run 子命令)
│   ├── smart-collector/            # 独立离线 root SMART 采集二进制 (不联网, 写只读 JSON)
│   ├── installer/                  # 独立验证安装器 (内置发布签名公钥, 防降级)
│   └── wasm-ssh/                   # 浏览器 SSHv2 引擎 (编译至 web-terminal/)
├── internal/
│   ├── hub/
│   │   ├── auth.go                 # 本地引导初始化 + Argon2id + TOTP 2FA + 恢复码 + 会话强踢
│   │   ├── register.go             # 一次性 POST 原子节点注册、轮换与吊销
│   │   ├── registry.go             # 监控常驻 WSS 连接池 + 协议版本/在线状态管理
│   │   ├── relay.go                # 按需独立 WSS 中继 (direct_tcp 防 SSRF + agent_tunnel 撮合)
│   │   ├── store.go                # SQLite WAL 节点表、审计日志、分级降采样与清理
│   │   └── alert.go                # 持续阈值/滞回/静默引擎 -> 调用 notifyd HTTP API
│   ├── notifyd/
│   │   ├── server.go               # POST /api/v1/notify (Bearer 鉴权 + 限流 + 去重)
│   │   ├── watchdog.go             # Hub /healthz 定时探活与宕机/恢复告警
│   │   └── channels/               # 飞书 / 钉钉 / Telegram / 企微 / 通用 Webhook 适配
│   ├── agent/
│   │   ├── register.go             # 生成本地 Ed25519 身份钥 + stdin token 注册
│   │   ├── monitor.go              # 常驻监控 WSS + 指数退避重连
│   │   ├── tunnel.go               # 本地开关门禁 + 设备挑战验签 + 限 127.0.0.1:22 独立隧道
│   │   └── collectors/             # sys.go / gpu.go (UUID+脱敏) / nas_reader.go / docker_ro.go
│   └── wasmssh/
│       ├── ws_conn.go              # Browser WebSocket <-> Go net.Conn
│       ├── hostkey.go              # 绑定 node_id 的 Host Key 强校验回调
│       └── client.go               # 导出 connect / signChallenge / write / resize / close
├── web-dashboard/                  # 云服务器 A 托管的监控大盘 (React + Tailwind + shadcn/ui + ECharts)
├── web-terminal/                   # 云服务器 B 托管的只读可信 WebSSH 站点 (xterm.js + ssh.wasm)
└── deploy/
    ├── nginx/                      # 云服务器 A (monitor) & 云服务器 B (ssh + notify) Nginx 配置模板
    ├── systemd/                    # hub / notifyd / agent / smart-collector.timer 服务单元
    └── release/                    # 离线签名 manifest.json 生成与验签脚本
```

---

## 8. 分阶段实施路线与验收标准

严格按照“先信任验证与只读监控 → 再补运维能力 → 最后受控开放 WebSSH”的顺序推进：

### Stage 1：小型原型验证（Design & PoC）
- 跑通独立静态站（`web-terminal`）加载 Go WASM SSH 客户端连接测试 `sshd`。
- 实测验证：**Host Key 指纹核验与篡改拦截**、中文输入法（IME）、窗口 Resize、断线处理及移动端基础可用性。

### Stage 2：只读监控 MVP + 独立通知网关 `notifyd`（默认关闭 SSH）
- 完成独立发布签名清单（`manifest.json.sig`）与安装器本地验签、防降级及 `systemd` / 免 sudo 双路径安装。
- 完成 `stdin` 传参 + `POST` 原子节点注册、节点吊销与本地引导码管理员初始化（密码 + 2FA + 恢复码）。
- 完成 `sys` 基础指标、**GPU 脱敏摘要**（按 UUID、默认无 `cmdline`）、React + `shadcn/ui` 大盘。
- 完成云服务器 B 的 **`notifyd` 独立通知 HTTP API（Bearer 鉴权 + 限流 + 去重）与 Hub `/healthz` 看门狗**，打通节点离线告警与 Hub 宕机自报。
- **阶段验收**：测试 GPU 进程参数放入敏感模拟令牌，确认上报载荷、日志、数据库与告警中完全不出现；模拟 Hub 替换安装包或重复认领注册码均被拒绝；手动停掉 Hub 服务后，`notifyd` 看门狗在阈值时间内发出失联告警，重启后发出恢复通知。

### Stage 3：运维深度能力（Ubuntu NAS 与可观测性）
- 落地离线不联网的 root `systemd timer` SMART 采集器，在真实 Ubuntu NAS 硬盘上实测休眠行为，并验证停掉 timer 后状态正确转为 `stale`。
- 接入只读 Docker 代理查询、SQLite 分钟级多维聚合（`min/max/avg/last/count`，缺失不补零）、告警防抖/滞回恢复通知与静默窗口。

### Stage 4：受控开放零信任 WebSSH
1. **先开放 `direct_tcp`**：将 `web-terminal` 以只读静态方式部署到云服务器 B（与 `notifyd` 权限与域名隔离），验收 DNS 重绑定 SSRF 防护、Host Key 调包拦截与独立中继票据。
2. **再开放 `agent_tunnel`**：验收本地默认关闭、无设备授权签名拒绝拨号、跨节点/重放/过期/撤销设备拒绝拨号。
3. **后续增强**：外层认证隧道加固（可选 Noise IK 消除流接管残余风险）、网页 SFTP、多标签与 PWA 桌面化。

> [!NOTE]
> **最终上线验收底线**：若把 Hub 全部管理权限交给不可信方，他仍无法决定浏览器加载哪段终端代码、无法决定下一台 Ubuntu 服务器以 root 执行什么程序、也无法让本地关闭转发的 NAS 打开 SSH 隧道。
