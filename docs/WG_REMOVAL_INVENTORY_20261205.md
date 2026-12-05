# WireGuard 移除盘点与安全清单（2026-12-05）

## 1. 结论与范围

本分支只移除 **Node Manager 对客户 WireGuard peer 的管理能力**，保留普通
VLESS / VMess / SOCKS 三协议的用户、归属、续费和清理流程。

以下内容不在本分支直接删除：

- 线上 `wg0` / `wg1` 网卡、内核 peer、路由、防火墙、conntrack 和 systemd 依赖。
- 深圳到香港的 `wg1` / `ens19` 内网专线。它是基础设施，不是客户协议。
- `runtime/sing-box` 中 vendored sing-box 对 WireGuard endpoint/outbound 的通用实现。
  删除上游协议代码会扩大 fork 面积并影响后续升级；产品面已不再暴露 WG。
- `niusuip-project` 现有脏工作区。网站侧已有客户 WG 退役迁移和归档工具，本次不改。

“完全移除”在本分支的含义是：Node Manager 不再读取、写入、探测、广播或接受
客户 WG peer 请求；三协议路径不再依赖 WG 状态。

## 2. 隔离分支

- 仓库：`E:\Learn\Vibe Coding\NiuSu\Node Manager`
- 基线：`main` @ `2212309`
- 分支：`codex/remove-wireguard-3protocols-20261205`
- 工作树：`E:\Learn\Vibe Coding\NiuSu\outputs\node-manager-wg-removal-20261205`

未部署、未改动线上服务器、未提交或推送。

## 3. 只读盘点

### 3.1 必须删除的客户 WG 运行时代码

| 文件 | 作用 | 处理 |
| --- | --- | --- |
| `node-manager/wireguard.py` | peer 注册表、`wg` 命令、reconciler、交付状态 | 删除 |
| `node-manager/wireguard_hotload.py` | 专用网关配置热加载 | 删除 |
| `node-manager/wireguard_routes.py` | 住宅出口路由协调 | 删除 |
| `node-manager/wireguard_drain.py` | 旧 UDP/TProxy 排空 | 删除 |
| `node-manager/wireguard_migration_recovery.py` | 历史 WG 身份恢复端点 | 删除 |

### 3.2 不能整文件删除的兼容路径

| 文件/接口 | 原因 | 处理 |
| --- | --- | --- |
| `/api/wireguard/owner-adoption/check` | 网站仍调用；校验普通三协议的精确归属 | 保留旧 URL 兼容别名，移除 WG peer/网关状态依赖 |
| `/api/wireguard/renewal-reopen/check` | 网站仍调用；校验普通三协议续费重开 | 保留旧 URL 兼容别名，移除 WG peer/网关状态依赖 |
| `wireguard_owner_adoption.py` | 含普通 inbound/outbound/route 归属证明 | 改为中性命名模块，保留旧路由 |
| `wireguard_renewal_reopen.py` | 含普通三协议精确认证/路由证明 | 改为中性命名模块，保留旧路由 |

网站当前仍检查 `runtimeReady` 和 `wireguardStateCompatible` 这两个历史 JSON
字段。为了不破坏现有续费/归属流程，本分支保留字段作为兼容别名；其值改为
由 sing-box 配置与核心状态推导，不再读取 WG。

### 3.3 需要改写的入口

- `node-manager/main.py`
  - WG 模型导入、5 个 peer/status/snapshot 端点。
  - `/api/wireguard` 专用 422 错误处理。
  - `start_reconciler()` / `stop_reconciler()`。
  - Agent capability `wireguard.peer.batch-apply`。
- `node-manager/config.py` / `config.yaml`
  - `wireguard.enabled/interface/command/allow_legacy_peer_adoption`。
- `node-manager/models/request.py`
  - peer apply/batch/revoke 请求与回执模型。
- `node-manager/user_cleanup.py`
  - WG peer 快照、锁、过期复核、detach 时撤销 peer。
- `node-manager/singbox/manager.py`
  - `recover_wireguard_user_metadata()`（仅由 WG reconciler 调用）。
- `node-manager/inventory_handoff.py`
  - `WireguardOnlyCandidate` / `preview_wireguard_only()`。
- `shared_manager/deploy.py`
  - `NODE_MANAGER_WIREGUARD_REGISTRY` / `_LOCK` 环境变量和空的 WG 配置。

### 3.4 测试与文档

- 删除 `tests/test_wireguard*.py`、`tests/wireguard_hotload_linux.py`。
- 删除 `node-manager/tests/test_wireguard_*` 中纯 WG 用例。
- 保留并改写 owner-adoption / renewal-reopen / user-cleanup / inventory 测试。
- 删除 `doc/wireguard-*.md`；更新 API、运行时、性能文档中的产品 WG 描述。
- vendored sing-box 的 WG 文档和实现保留。

## 4. 三协议 reviewer 清单

### 4.1 用户创建

- [ ] VLESS / VMess / SOCKS 共用现有 inbound，不再创建每用户 inbound。
- [ ] 三种 auth 使用同一用户身份生成，UUID 与 SOCKS 凭据冲突检查仍生效。
- [ ] `create_user()` 的 idempotency、readiness、registry 写入不变。

### 4.2 出口绑定

- [ ] 每用户只有一个 `node-manager-out:<userId>` outbound。
- [ ] SOCKS 上游与 direct 绑定互斥，不生成共享/selector 出口。
- [ ] 绑定失败时不留下半成品 auth/outbound/route。

### 4.3 路由

- [ ] 每用户路由只含本用户的 `auth_user`，不修改全局 final。
- [ ] 配额、过期、访问控制、源 IP 限制规则仍按原顺序生成。
- [ ] 删除用户只删本用户 auth/outbound/route，不误删其他用户。

### 4.4 归属与续费

- [ ] owner-adoption 仍校验 target、previous owner、canonical owner、scope、
      proxy 唯一性、UUID 唯一性、route 所有权、到期时间和可访问性。
- [ ] renewal-reopen 仍支持 `ABSENT` / `EXISTING_EXACT` 两阶段。
- [ ] 旧网站 URL 和新中性 URL 返回同一证明。
- [ ] 响应不含明文 UUID、SOCKS 凭据、peer key 或索引哈希。

### 4.5 清理

- [ ] 过期用户仍要求数据库归档 ID 和 SOCKS 探测 proof。
- [ ] detach 仍只保留 node tombstone，保留历史流量和数据库记录。
- [ ] 不再读取或撤销 WG peer。

## 5. 上线前只读检查（服务器）

以下命令全部只读。先设置 `TOKEN`，不要把 token 写入 shell 历史。

```bash
set -eu
umask 077

hostname
date -Is
uname -a
ip -br addr
ip -br link
wg show all dump 2>/dev/null || true
ss -lntup
systemctl status node-manager sing-box --no-pager || true
systemd-analyze cat-config systemd/system 2>/dev/null | grep -Ei 'wg|wireguard' || true

TOKEN="${NODE_MANAGER_TOKEN:?set NODE_MANAGER_TOKEN first}"
curl -fsS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8089/api/node/status
curl -fsS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8089/api/singbox/runtime/status
curl -fsS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8089/api/users?page=1&pageSize=5

stat /var/lib/node-manager/wireguard-peers.json 2>/dev/null || true
stat /run/lock/node-manager-wireguard.lock 2>/dev/null || true
stat /etc/niusu-wireguard/singbox.json 2>/dev/null || true
find /var/lib/niusu-wireguard -maxdepth 2 -type f -printf '%p %s bytes\n' 2>/dev/null || true
```

重点确认：

- `wg0` 是否仍有客户 peer；`wg1` 是否是内网专线。
- `wg0` 的 peer 是否与 `/var/lib/node-manager/wireguard-peers.json` 一致。
- `sing-box` 是否仍有 WG endpoint/outbound 被客户流量引用。
- 三协议端口、路由和上游 SOCKS 是否正常。

## 6. 备份与回滚点

在任何删除动作前备份到受控目录（不要提交到仓库）：

```bash
BACKUP="/root/niusu-wg-removal-$(date +%Y%m%dT%H%M%S)"
install -d -m 0700 "$BACKUP"
cp -a /etc/niusu-wireguard "$BACKUP/" 2>/dev/null || true
cp -a /var/lib/niusu-wireguard "$BACKUP/" 2>/dev/null || true
cp -a /var/lib/node-manager/wireguard-peers.json "$BACKUP/" 2>/dev/null || true
cp -a /run/lock/node-manager-wireguard.lock "$BACKUP/" 2>/dev/null || true
cp -a /etc/systemd/system "$BACKUP/systemd-system" 2>/dev/null || true
wg show all dump > "$BACKUP/wg.dump" 2>/dev/null || true
ip route show table all > "$BACKUP/routes.txt"
iptables-save > "$BACKUP/iptables.rules" 2>/dev/null || true
ip6tables-save > "$BACKUP/ip6tables.rules" 2>/dev/null || true
```

回滚点：

- 代码：切回 `main` 或保留当前生产版本目录。
- 服务：恢复旧 Node Manager unit/env 后重启。
- 数据：恢复 peer registry 和 lock；WG 网卡从未删除，不需要重建。
- 网站：已归档的客户 WG 表不要 purge，直到三协议验收和备份保留期结束。

## 7. 分阶段移除

### Phase 0：冻结与证据

- 停止创建新客户 WG peer。
- 保存 peer registry、`wg show`、路由、防火墙和数据库归档计划。
- 确认三协议用户列表、归属和续费样本。

### Phase 1：代码分支

- 删除 WG 端点、reconciler、模块、模型、配置和专用测试。
- 保留旧 ownership/renewal URL，改为三协议状态证明。
- 三协议回归测试全绿。

### Phase 2：节点切换

- 部署本分支，关闭 Node Manager 的 WG 管理；不执行 `wg` 变更。
- 观察 `/api/wireguard/peer/*` 返回 404/410 是否符合预期。
- 确认旧网站只调用两个 ownership/renewal URL，不调用 peer API。

### Phase 3：数据归档

- 使用网站仓库已有 `archive_customer_wireguard.py` 的 `plan` / `archive`。
- 只重命名表为 `retired_wg_*`，不直接 drop。
- `purge-archive` 必须等保留期和备份验证完成，且单独审批。

### Phase 4：基础设施清理（单独变更）

- 确认所有客户已迁移到三协议，`wg0` 无客户流量。
- 由网络变更单处理防火墙、路由、systemd 和 `wg0`。
- `wg1/ens19` 内网专线按独立迁移单处理，不在本代码分支删除。

## 8. 验收标准

- `rg -i wireguard node-manager shared_manager tests --glob '*.py'` 只剩兼容 URL、
  兼容 JSON 字段、历史文档或明确的 retirement 说明。
- Node Manager 启动、停止、健康检查无 WG import。
- 三协议 create/bind/route/delete、owner-adoption、renewal-reopen、
  user-cleanup、replication 测试通过。
- 单用户操作不会触发 `wg`、`ip route` 或网关配置写入。
- 旧网站调用两个兼容 URL 成功；peer API 不再存在。
- 高并发压测下连接采样、traffic store 和配置写入没有显著回归。

## 9. 本分支验证记录

- `python -m compileall -q node-manager shared_manager tests`：通过。
- 三协议、归属、续费、清理、状态接口定向测试：92 项通过，15 个子测试通过。
- 全量回归（排除隔离 worktree 无法提供的跨仓库测试和 Windows WSL 测试）：
  **1229 项通过，1 项跳过，74 个子测试通过**。
- 未运行 Go 测试：当前执行环境没有安装 `go`。
- 未部署、未重启线上服务、未修改数据库、未删除 `wg0/wg1`。

全量中未纳入的测试：

- 15 项共享配额测试要求当前 checkout 的同级目录存在
  `niusuip-project/ops/shared-quota/shared_quota_sync.py`；隔离 worktree 不满足。
- 1 项安装脚本测试要求在 Windows 上可用的 Bash/WSL；当前主机没有安装 Linux 发行版。

这些是测试环境限制，不是本分支的运行时代码失败。
