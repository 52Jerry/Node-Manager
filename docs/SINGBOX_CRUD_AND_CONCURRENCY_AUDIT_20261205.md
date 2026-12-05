# sing-box CRUD 能力与高并发瓶颈审计（2026-12-05）

## 1. 结论

当前三协议的日常 CRUD **不需要重启 sing-box**：

| 对象 | 新增 | 修改 | 删除 | 核心内完成条件 |
| --- | --- | --- | --- | --- |
| VLESS / VMess / SOCKS 用户认证 | 支持 | 支持 | 支持 | 共享 inbound 的 `users` 变更，监听参数不变 |
| 单用户 direct 出口 | 支持 | 支持 | 支持 | 独立 `direct` outbound，未被全局配置引用 |
| 单用户 SOCKS 上游出口 | 支持 | 支持 | 支持 | 独立 `socks` outbound，未被全局配置引用 |
| 单用户 route/reject 规则 | 支持 | 支持 | 支持 | 扁平、带 `auth_user` 的简单规则 |
| 监听端口 / TLS / Reality / DNS | 不支持热改 | 不支持热改 | 不支持热改 | 需要拓扑发布或维护窗口 |
| 全局 final / 默认出口 | 不支持热改 | 不支持热改 | 不支持热改 | 需要拓扑发布或维护窗口 |
| selector / urltest / 依赖型出口 | 不支持热改 | 不支持热改 | 不支持热改 | 需要拓扑发布或维护窗口 |
| rule-set / 逻辑 / 进程规则 | 不支持热改 | 不支持热改 | 不支持热改 | 需要拓扑发布或维护窗口 |
| 新增/删除 inbound | 不支持热改 | 不支持热改 | 不支持热改 | 需要拓扑发布或维护窗口 |

因此，当前产品模型是正确的：**共享监听 + 每用户认证 + 每用户独立出口 + 每用户扁平路由**。
在这种模型下，三协议的开通、换绑、停用和删除都可由定制核心原生完成。

新用户开通、住宅链接生成和全新安装仅提供 VLESS、VMess、SOCKS。创建接口和运行时任务拒绝 Trojan，HA 发布也不会向三协议节点添加 Trojan 入站。已有 Trojan 入站的节点仍可读取历史回执，并执行存量账号管理和恢复。

## 2. 核心与 Agent 的实际调用链

### 2.1 写入

`Node Manager -> mutate_config() -> runtime_publication -> PUT /management/v1/configuration`

- Python 先在一个配置锁内读取配置和注册表，修改候选副本。
- runtime 模式通过 Unix socket 提交完整候选配置，并带 `expectedInstanceId` /
  `expectedRevision` 做 CAS。
- 核心解析、规划、准备，然后在提交点一次替换用户认证、用户出口和用户路由。
- 旧 revision 返回 409，不覆盖新状态。

### 2.2 入站

- `create_user()` 向 VLESS/VMess/SOCKS 共享 inbound 的 `users` 数组追加认证。
- `delete_user()` 按认证名删除这些用户。
- 核心只允许修改 `vless` / `vmess` / `socks` 的用户表；其他 inbound 保持原样。
- 核心比较除 `users` 外的 inbound 字段，任何监听、TLS、传输变化都会拒绝。
- SOCKS 要求认证开启且用户名/密码非空。
- VMess 动态用户要求 AEAD，`alterId` 只能为 0 或省略。

### 2.3 出站

- SOCKS 绑定创建 `node-manager-out:<userId>`，类型为 `socks`。
- direct 绑定创建同名 `direct` 出口。
- 核心只允许独立 `direct` / `socks` 出站变化，`detour` 必须为空。
- 如果出口被全局配置、其他出口或非用户规则引用，核心拒绝变更。

### 2.4 路由

- 每用户路由是 `auth_user + action + outbound` 的扁平规则。
- 支持这些简单字段：`network`、`source_ip_cidr`、`ip_cidr`、端口、域名、method、
  `no_drop` 等。
- 规则顺序和静态规则位置参与比较；删除共享规则中的某个用户不会误伤其他用户。
- `route.final`、非规则 route 字段、rule-set 和逻辑规则不能动态改。

### 2.5 `/routes` 接口不是 Agent 主路径

`PUT /management/v1/routes` 已能替换用户 `rules` 和 `outbounds`，但它不会同步
磁盘配置与注册表。Node Manager 选择 `configuration` 整包提交，避免“核心已变、
磁盘未变”的漂移。外部工具若直接调用 `/routes`，必须自行承担同样的文件事务和
恢复责任。

## 3. 需要修正或明确的点

### 3.1 无阻断级 CRUD 缺陷

管理 API 对空数组使用 `json.RawMessage`，`[]` 的字节长度不为 0，因此空
`rules` / `outbounds` 可以进入核心规划；最终是否允许由 `final` 和引用检查决定。
这不是“空数组一律拒绝”的 bug。已有 admission 测试覆盖空 rules 和完整
outbounds 快照。

### 3.2 VMess `alterId` 兼容性应做显式回归

核心校验读取 `alterId`，当前 Node Manager 创建 VMess 用户只写 `name` 和 `uuid`。
sing-box 的默认值通常等价于 AEAD，但建议在回归测试中固定验证：

- 新建 VMess 用户后核心接受；
- 省略 `alterId` 与显式 `alterId: 0` 均被接受；
- `alterId > 0` 被明确拒绝；
- 启动配置和 runtime 模式解析结果一致。

这不是当前必须改代码的缺陷，而是升级 sing-box 后最容易静默变化的兼容点。

### 3.3 三协议之外仍有历史遗留

`node-manager/singbox/inbound.py`、`outbound.py`、`route.py` 的旧 CRUD helper
不是当前运行路径；当前权威实现是 `singbox/manager.py` 和核心 runtime API。
建议后续单独清理这些 helper，避免维护者误以为它们仍能代表生产模型。

## 4. 高并发下会拖慢什么

先分清两条路径：

- **数据面**：客户端 -> sing-box inbound -> route -> direct/SOCKS outbound -> 上游。
  Node Manager Python 不在数据面。
- **控制面**：采集、计费、配额、路由发布、连接关闭、API。控制面变慢不会直接
  降低单条已建立连接的吞吐，但会延迟封禁、配额执行和故障恢复；CPU/磁盘/
  内存被吃满时会反过来影响数据面。

### 4.1 控制面首要瓶颈：每 2 秒全量连接快照

`monitor/traffic.py` 每个采样周期执行一次 Clash `/connections`，解析全部活跃
会话，并构建用户分组。连接数从几百升到几千后，成本近似线性上升。

影响：

- Python CPU、临时 JSON 内存、解析停顿增加；
- 采样线程占用 GIL，API 和发布线程被挤压；
- 连接详情同时进入 `store["connections"]` 和进程内 `connection_details`；
- 连接数量大时，单次采样可能超过采样间隔，导致新鲜度下降。

建议：

1. 以核心累计计数作为计费主源；仅在需要在线明细或源 IP/设备策略时拉取连接。
2. 将连接采样与计费采样拆频：计费 2 秒，在线明细 5 到 15 秒。
3. 如果核心能提供紧凑的“用户 -> 在线数/源 IP 摘要”接口，不再向 Python
   传输完整连接数组。
4. 对没有 `maxSourceIps` / `maxConnections` 策略的用户跳过连接级检查。

本次已实现 runtime 模式的连接采样拆频，默认配置为 5 秒。非 runtime 模式
仍每个采样周期抓取连接，因为旧模式必须依赖连接增量计费。拆频只在开启
`monitoring.split_connection_store` 时生效。

### 4.2 控制面强瓶颈：整个 traffic.json 重写 + fsync

`_write_store()` 在账本需要持久化时：

- `json.dump` 整个用户计数和全部连接；
- `flush + fsync`；
- 原子 rename；
- 同步目录。

连接数或用户数上升后，磁盘同步会主导采样耗时。它不是网卡吞吐的直接限制，
但会拖慢采集、封禁、配额判断和 API，严重时还会造成采样积压。

建议优先级最高：

1. 改成 SQLite WAL：用户累计计数和短暂连接状态分表，单事务批量提交。
2. 或使用 append-only 计数日志 + 周期性 compact，避免每次重写全量。
3. 将 `connections` 保持为内存短生命周期状态，不进入持久账本。
4. `synchronous=NORMAL` + 批量事务，不要每个采样都全量 fsync。

启用拆分的 runtime 模式将在线连接表留在内存。`traffic.json` 继续原子持久化
用户累计用量、原生计数基线、采样时间和配额状态。有连接数上限的用户还会保存
已准入的连接 ID。非 runtime 模式继续记录连接增量计费基线。
只采集原生计数的轮次，若计数和账本内容均无变化，会在内存更新该账本版本的计费观测时间。
新计数、计数退役和连接策略变更仍按各自采集路径持久化。

仓库示例配置已启用拆分和 5 秒连接采样；未显式配置这两个键的旧部署仍回退到
单文件、每轮采样，升级不会自动改变其计费路径。

以下是旧版连接文件落盘方案的本地 Windows 合成基准（5,000 用户、20,000 连接）。
内存方案去掉了连接文件的写入和读取，生产收益仍需灰度验证。

| 路径 | 合成结果 |
| --- | --- |
| 完整账本大小 | 约 3.30 MB |
| 用户账本大小 | 约 0.20 MB |
| 连接快照大小 | 约 3.09 MB |
| 完整账本写入 | 中位数约 208 ms |
| 用户账本写入 | 中位数约 96 ms |
| 到期连接快照写入 | 中位数约 315 ms |
| 完整账本读取 | 中位数约 110 ms |
| 用户账本读取 | 中位数约 8 ms |
| 合并读取用户 + 连接 | 中位数约 74 ms |
| 缓存分页投影 | 中位数约 1 ms |

生产收益必须在灰度 Linux 节点用 `runtime_metrics` 的
`traffic_persistence`、`collector_connections`、`collector_native` 和
`collector_projection` 重新测量。

### 4.3 全量配置 deepcopy 与整包发布

`mutate_config()` 每次写入都 `deepcopy` 配置和注册表，再由核心完整解析、规划、
比较。用户数和路由数增长后，单次开通的 CPU 和内存峰值近似线性增长。

影响：

- 批量开通时，多个小任务串行争用统一配置锁；
- 每次小改动都复制整份配置和整份注册表；
- 核心会重新标准化完整配置并计算指纹；
- 队列合并能减少写入次数，但不能消除每次合并后的全量成本。

建议：

1. 批量场景继续用任务队列合并，不要为每个用户单独 HTTP 提交。
2. 按用户变更集合并，控制单批用户数和请求字节数，避免单批过大造成长尾。
3. 长期考虑版本化快照或只读基线 + copy-on-write，减少 Python 侧 deepcopy。
4. 不要通过增加 Uvicorn worker 提升写入吞吐；核心 admission 和配置锁仍是单写者。

### 4.4 源 IP / 最大连接数策略

每个采样周期都可能：

- 按用户扫描连接；
- 选出超限连接；
- 发布用户 enforcement 路由；
- 调用 Clash API 关闭连接。

若策略频繁翻转，会产生配置写入和连接重建抖动。用户从 NAT/移动网络切换 IP
时，这种抖动更明显。

建议：

- 只在策略意图或源 IP 集合真正变化时发布路由；
- 区分“短暂新 IP”与“持续超限”，增加稳定窗口；
- 对不需要源 IP 限制的用户完全跳过逐连接扫描；
- 监控 enforcement 任务的年龄和积压，而不是只看成功数。

### 4.5 热点扫描

热点诊断默认每 300 秒扫描所有核心的全部连接，并保留前后两次快照做速率差分。
单个核心、数千连接时通常不是主瓶颈，但它会与 2 秒采集叠加。

建议：

- 生产默认关闭或延长到 5 分钟；
- 只在排障时开启；
- 保持它和计费完全隔离，不能因为热点失败影响配额。

本次已实施的控制面优化：

- `monitor/traffic.py` 的只读摘要缓存增加用户计数投影。`/api/users` 不再
  为每次请求在 `traffic_lock` 下解析完整 `traffic.json`，也不再携带连接表；
  无关键字分页时只复制当前页用户的计数。
- `get_user_traffic(include_online=False)` 明确跳过连接表扫描，避免列表接口
  随连接数增长产生无意义的逐用户遍历。
- `monitor/status.py` 的独立连接计数改读 `get_proxy_connection_count_snapshot()`，
  心跳复用版本化摘要，不再直接解析完整流量账本。
- 热点诊断默认周期从 60 秒调整为 300 秒，并支持
  `monitoring.hotspot_sample_interval_seconds`（30–3600 秒）。它仍与计费和
  配额路径完全隔离。
- runtime 模式支持 `monitoring.split_connection_store: true` 和
  `monitoring.connection_sample_interval_seconds`。连接采样成功后发布内存快照，
  其余轮次按是否有持久数据变化更新用户计费账本或内存观测时间。
- 连接采样失败或尚未到期时，不会清空已有策略状态；下一次到期采样会重新
  计算源 IP、连接数限制和流量封禁。

这些改动只降低控制面 CPU、GIL 与锁竞争，不改变 sing-box 数据面配置。
`traffic.json` 全量重写与 `fsync` 仍是下一阶段需要优先处理的瓶颈。

### 4.6 数据面：TLS / Reality / VMess 握手 CPU

长连接的吞吐主要受内核 TCP、sing-box 转发和上游线路影响；新连接建立率则受
TLS/Reality/VMess 握手、密钥运算和调度影响。并发新建连接高时，CPU 可能先于
带宽饱和。

需要测量：

- `sing-box` 进程 CPU、RSS、GC；
- 每秒新建连接数；
- TLS 握手延迟分布；
- `softirq` 与单核占用；
- 网卡队列和中断分布。

### 4.7 数据面：上游住宅 SOCKS

每个客户端 TCP 连接通常都要与上游 SOCKS 建立一次 TCP + 认证 + CONNECT。
住宅代理常见的并发限制、单 IP 限速、RTT 和出口质量会比 Node Manager 更早
成为瓶颈。sing-box 的 SOCKS 出站不等于 HTTP 连接池，不能假设上游会自动复用
所有会话。

建议：

- 对比直连、单上游、多上游的建连延迟；
- 检查上游是否限制并发连接数；
- 避免同一住宅 IP 被多个用户共享；
- 评估 DNS 解析策略，避免每次连接多一次远端 DNS 往返；
- 如有条件，测试 `domain_strategy`、健康检查和 outbound 超时，但先在灰度节点验证。

### 4.8 数据面：内核与主机

重点观察：

```bash
ss -s
nstat -az
cat /proc/net/softnet_stat
mpstat -P ALL 1
sar -n DEV 1
conntrack -C
sysctl net.core.somaxconn net.ipv4.tcp_max_syn_backlog
sysctl net.ipv4.tcp_rmem net.ipv4.tcp_wmem
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc
ulimit -n
systemctl show sing-box -p LimitNOFILE
```

不要在没有基线时直接改缓冲区、conntrack 或 worker 数。先用相同协议构成和连接
规模对比：吞吐、建连 P95、重传、CPU、RSS、softirq、队列丢弃和上游 RTT。

## 5. 建议实施顺序

| 优先级 | 动作 | 原因 | 风险 |
| --- | --- | --- | --- |
| P0 | 线上基线：连接数、采样耗时、traffic 写入耗时、核心 CPU/RSS、上游 RTT | 没有基线无法判断优化是否有效 | 低 |
| P0 | 把连接采样与计费采样拆频 | 直接降低 CPU/GIL 和采样积压 | 中 |
| 已完成 | 用户列表只读摘要、按页投影；心跳复用连接摘要；热点扫描默认 5 分钟 | 去掉高频全量解析和整包锁竞争 | 低 |
| 已完成 | runtime 用户账本/连接快照分离，连接采样默认 5 秒 | 把每轮写入从全量连接降为用户账本 | 中 |
| P1 | traffic store 改 SQLite WAL 或追加日志 | 去掉每 2 秒全量 fsync | 中高 |
| P1 | 源 IP/连接数策略只对相关用户扫描 | 减少无效逐连接工作 | 中 |
| P1 | 批量开通严格限批并观察队列最老年龄 | 控制 deepcopy/核心解析长尾 | 低 |
| P2 | 热点扫描默认关闭或 5 分钟 | 降低诊断开销 | 低 |
| P2 | 增加 VMess `alterId` 兼容回归 | 防止核心升级后静默拒绝 | 低 |
| P2 | 清理旧 `singbox/inbound.py` 等 helper | 降低误用风险 | 低 |
| P3 | 自定义核心紧凑在线摘要接口 | 去掉全量连接 JSON 传输 | 高 |
| P3 | Python 配置 copy-on-write / 版本化 | 降低大规模开通内存峰值 | 高 |

## 6. 验收指标

- 采样耗时 P95 小于采样间隔的 50%。
- 队列任务年龄 P95 小于 1 秒，P99 小于 5 秒。
- 开通 1,000 用户期间 `traffic.json` 写入不造成 API 停顿。
- 封禁意图到全部连接关闭的 P95 小于 5 秒。
- 单用户换绑不关闭其他用户连接。
- 10k 用户配置下内存峰值和发布耗时有明确上限。
- 相同线路和协议下，优化前后吞吐、建连 P95、重传率和 CPU 可对比。

## 7. 拆分存储的上线与回滚

- `traffic.json` 是计费账本，备份和恢复必须优先保证。
- 在线快照重启后由下一次成功连接采样重建。预热期间在线连接数显示为不可用，
  原生计费继续以持久化基线计算增量。
- 升级时首次成功采样可从旧 `traffic.connections.json` 恢复已有准入优先级。
  旧文件会保留原样，新的采样轮次只写计费账本。
- 回滚到旧版本时，旧代码会忽略连接快照文件，并从 `traffic.json` 恢复用户
  累计计数和原生计数基线；在线明细会在下一次连接采样后重新出现。
- 若关闭拆分，下一次成功连接采样会把连接表重新放回 `traffic.json`。
- 上线前先在灰度节点比较 `traffic_persistence`、`collector_connections`、
  `collector_native`、`collector_projection` 和配额封禁时延。

本报告是代码审计，不是线上压测结论。所有数字必须在隔离节点或灰度节点采集。
