# server-hub

面向 Ubuntu 异构服务器（NAS / 云服务器 / GPU 服务器）的统一监控与零信任端到端加密 WebSSH 平台。

## 架构概览

- **云服务器 A（`hub` + `web-dashboard`）**：监控聚合后端、SQLite 历史存储、公网 2FA 鉴权与加密 SSH 盲中继。
- **云服务器 B（`notifyd` + 只读 `web-terminal`）**：
  - `notifyd`：独立通知 HTTP API（保管上游告警渠道密钥）与 Hub `/healthz` 看门狗；
  - `web-terminal`：只读静态部署的浏览器 WASM SSH 客户端（与 `notifyd` 进程及文件权限严格隔离）。
- **受管 Ubuntu 节点（`agent` + 离线 `smart-collector`）**：低权限只读采集（系统、脱敏 GPU 摘要、离线 Timer SMART、只读 Docker）与本地门禁控制的按需 SSH 隧道。

详细设计与安全边界见 [docs/technical_design.md](docs/technical_design.md)，安装与部署教程见 [docs/install_guide.md](docs/install_guide.md)，各服务统一 YAML 配置示例见 [deploy/config/](deploy/config/)。
