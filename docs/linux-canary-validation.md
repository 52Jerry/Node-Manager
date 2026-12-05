# Node Manager Linux 灰度验证手册

适用于包含 `1ab3dd5` 的三协议分支。先在隔离 Linux 环境跑回归，再在灰度节点用专用测试账号验证。主备切换、生产故障注入、sing-box 核心升级或既有 WireGuard 链路调整另行安排。记录候选 Git SHA、上一稳定版本、灰度节点、时间段和每项验收证据。

## 1. 构建和回归

在候选 checkout 中使用项目所需的 Python、Go、C 工具链（Go 版本以 `runtime/sing-box/go.mod` 为准）和 Bash。Python 依赖使用 `node-manager/requirements.lock`，测试环境另需 pytest。

```bash
git status --short --branch
git merge-base --is-ancestor 1ab3dd5 HEAD
git rev-parse HEAD
bash -n install.sh
python3 -m pytest -q
(
  set -e
  cd runtime/sing-box
  go test -race -timeout 180s . ./common/userstate ./protocol/vless \
    ./protocol/vmess ./protocol/socks ./route ./cmd/sing-box
  make build
)
```

**通过标准：** 候选工作区干净，Bash 语法、Python 回归、Go race 回归和构建均通过。共享配额跨仓库测试要求 checkout 同级存在对应版本的 `niusuip-project`。环境缺失时可用 `python3 -m pytest -q -k 'not CoordinatorPlanTests'` 验证其余测试，并记录未验证项。采用已有配套核心的节点，核对实际运行二进制的版本和 SHA-256，不因本地构建成功而更换在线核心。

## 2. 节点基线和可恢复备份

以下示例在同一个 Linux Bash 会话中执行。先用 `hostname` 核实目标，按服务实际配置调整路径、账号、端口及环境变量覆盖。示例路径适用于默认的单实例布局。`EVIDENCE` 放在 Node Manager 状态目录之外，限制访问。回执、配置和连接 URI 可能含凭据。

```bash
set -o pipefail
umask 077
hostname
AGENT_UNIT=node-manager.service
CORE_UNIT=sing-box.service
AGENT_HTTP=http://127.0.0.1:8088
AGENT_CONFIG=/etc/node-manager/config.yaml
CORE_CONFIG=/etc/sing-box/config.json
STATE_DIR=/var/lib/node-manager
RUNTIME_DIR="$STATE_DIR/runtime"
LEDGER="$STATE_DIR/traffic.json"
SNAPSHOT="$STATE_DIR/traffic.connections.json"
SOCKET=/run/sing-box/users.sock
EVIDENCE=$(mktemp -d /var/tmp/node-manager-canary.XXXXXXXX)
read -rsp 'Canary Node Manager token: ' agent_token
printf '\n'
printf 'Authorization: Bearer %s\n' "$agent_token" > "$EVIDENCE/agent.header"
unset agent_token
nm() {
  curl --noproxy '*' -fsS --max-time 20 --header "@$EVIDENCE/agent.header" "$@"
}
status_code() {
  curl --noproxy '*' -sS --max-time 20 --header "@$EVIDENCE/agent.header" \
    --output /dev/null --write-out '%{http_code}\n' "$@"
}
systemctl show -p ActiveState -p MainPID -p User -p WorkingDirectory \
  -p FragmentPath -p DropInPaths -p LimitNOFILE "$AGENT_UNIT" "$CORE_UNIT"
systemctl is-active --quiet "$AGENT_UNIT"
systemctl is-active --quiet "$CORE_UNIT"
CORE_PID=$(systemctl show -p MainPID --value "$CORE_UNIT")
AGENT_OS_USER=$(systemctl show -p User --value "$AGENT_UNIT")
CORE_BIN=$(sudo readlink -f -- "/proc/$CORE_PID/exe")
sudo "$CORE_BIN" version
sudo sha256sum -- "$CORE_BIN"
sudo "$CORE_BIN" check -c "$CORE_CONFIG"
sudo stat -c '%a %U:%G %n' -- "$SOCKET" "$(dirname -- "$SOCKET")"
curl --noproxy '*' -fsS --max-time 5 "$AGENT_HTTP/health" | jq -e '.status == "ok"'
nm "$AGENT_HTTP/api/singbox/runtime/status" > "$EVIDENCE/runtime-before.json"
jq -e '.enabled and (.recoveryRequired == false) and (.runtime.instanceId | length > 0)' \
  "$EVIDENCE/runtime-before.json"
sudo jq -c '{config: .}' "$CORE_CONFIG" |
  sudo -u "${AGENT_OS_USER:-root}" curl -fsS --max-time 15 --unix-socket "$SOCKET" \
    -H 'Content-Type: application/json' --data-binary @- \
    http://localhost/management/v1/preview |
  jq -e '.supported and (.contentHash == .runtime.contentHash)'
nm "$AGENT_HTTP/api/agent/heartbeat" |
  jq '{status, connections, connectionsCollectedAt, connectionsAvailable, enforcementAvailable, traffic}'
nm "$AGENT_HTTP/api/singbox/tasks" |
  jq '{queuedTasks, outstandingOperations, paused, performance}'
sudo ss -lntup
```

**通过标准：** 健康接口成功，Agent 的 Unix socket 权限可用（socket 文件通常为 `0600`），运行指纹与磁盘预览一致，无未决事务，Clash API 仅本机访问且启用鉴权。受管 SOCKS 入站设置 `require_auth: true`，runtime 模式与旧 VLESS 代际发布模式未同时启用。记录基线 PID、`instanceId`、revision 和 content hash。启动后允许采集预热，预热完成后连接观测和策略执行应可用。`systemctl is-active` 必须对两个 unit 分别执行。[systemctl 手册](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)

启用分账需显式配置 `monitoring.split_connection_store: true`。记录生效的 `traffic_sample_interval_seconds` 与 `connection_sample_interval_seconds`，示例分别为 2 秒与 5 秒。实际连接更新时间受轮询和处理耗时影响，以实测为准。需要验证旧采样模式时使用独立账本的另一节点。已有原生计数基线的节点保持 runtime 启用。

备份前暂停来自控制面的写入并等待队列排空。若 `recoveryRequired` 为真，按第 6 节核对后再开始。保留上一 Agent 发布物、版本入口及 systemd unit/drop-in。以下是配置和状态全部在默认目录时的一致性备份示例。路径为符号链接时额外备份真实目标。若注册表、流量账本、连接快照、幂等文件、revision、runtime 目录或其他写入者位于目录之外，纳入同一次离线备份。备份中保留 SQLite 主文件和同目录 WAL/SHM（如果存在）。

```bash
(
  set -euo pipefail
  nm "$AGENT_HTTP/api/singbox/runtime/status" | jq -e '.enabled and (.recoveryRequired == false)'
  nm "$AGENT_HTTP/api/singbox/tasks" | jq -e '.queuedTasks == 0 and .outstandingOperations == 0'
  sudo systemctl stop "$AGENT_UNIT"
  test "$(systemctl show -p ActiveState --value "$AGENT_UNIT")" = inactive
  sudo tar -C / -cpf - -- "${AGENT_CONFIG#/}" "${CORE_CONFIG#/}" "${STATE_DIR#/}" \
    > "$EVIDENCE/baseline.tar"
  tar -tf "$EVIDENCE/baseline.tar" > "$EVIDENCE/baseline-files.txt"
  sha256sum "$EVIDENCE/baseline.tar" > "$EVIDENCE/baseline.sha256"
  sudo systemctl start "$AGENT_UNIT"
  test "$(systemctl show -p MainPID --value "$CORE_UNIT")" = "$CORE_PID"
)
```

备份中途失败时，保留错误输出并确认 Agent 状态。修复备份问题后恢复原版本 Agent，再重试。备份校验未通过前不进入灰度变更。

## 3. 三协议实连、路由和兼容

设置由本次检查独占的两个临时 ID。A 用于操作，B 保持长连接。控制台通过安全方式导入受限目录内的 URI。命令内的测试 URL 必须是己方 HTTPS 验证端点。直连和上游 SOCKS 出口应能被验证端点区分。上游参数文件只使用专用测试凭据。

```bash
run_id=$(date -u +%Y%m%dT%H%M%S)-$$
test_a="canary-$run_id-a"
test_b="canary-$run_id-b"
for user_id in "$test_a" "$test_b"; do
  jq -nc --arg user "$user_id" \
    '{userId:$user, protocols:["vless","vmess","socks"], requireReadiness:true}' |
    nm -H 'Content-Type: application/json' -H "Idempotency-Key: $user-create" \
      --data-binary @- "$AGENT_HTTP/api/user/create" > "$EVIDENCE/$user_id.json"
  jq -e '.success and ((.protocols | sort) == ["socks","vless","vmess"])' \
    "$EVIDENCE/$user_id.json"
done

# 设置 OWNED_TEST_URL，VLESS_PORT 和 VMESS_PORT 是测试客户端的本地 SOCKS 端口。
for client_port in "$VLESS_PORT" "$VMESS_PORT"; do
  curl --noproxy '' -fsS --max-time 20 --proxy "socks5h://127.0.0.1:$client_port" "$OWNED_TEST_URL"
done

# SOCKS_HOSTPORT 使用灰度节点入站的实际地址和端口，例如 127.0.0.1:5001。
jq -er '.socks | "proxy-user = " + ((.username + ":" + .password) | @json)' \
  "$EVIDENCE/$test_a.json" |
  curl --noproxy '' -fsS --max-time 20 --config - --proxy "socks5h://$SOCKS_HOSTPORT" "$OWNED_TEST_URL"

# upstream.json 是受限目录内只包含测试上游的 {server,port,username,password} 文件。
jq -nc --arg user "$test_a" --slurpfile upstream "$EVIDENCE/upstream.json" \
  '{userId:$user,proxy:$upstream[0],syncSocksCredentials:false}' |
  nm -H 'Content-Type: application/json' -H "Idempotency-Key: $test_a-bind" \
    --data-binary @- "$AGENT_HTTP/api/user/bind-proxy" | jq -e '.success'

nm -X PATCH -H 'Content-Type: application/json' -H "Idempotency-Key: $test_a-disable" \
  --data-binary '{"enabled":false}' "$AGENT_HTTP/api/user/$test_a/access" | jq -e '.success'

# 先检查 A 被拒绝、B 长连接仍传输，再解封 A。
nm -X PATCH -H 'Content-Type: application/json' -H "Idempotency-Key: $test_a-enable" \
  --data-binary '{"enabled":true}' "$AGENT_HTTP/api/user/$test_a/access" | jq -e '.success'
```

- **热更新通过标准：** A、B 的协议认证均通过，错误凭据和匿名 SOCKS 被拒绝。A 直连、绑定上游及更换第二个测试上游后，重跑三个协议的实际代理请求，验证端点看到预期出口。A 停用后旧连接终止、新连接拒绝，解封后重新可用。B 保持持续传输，sing-box PID 与 `instanceId` 不变，变更后 revision 前进、文件预览与运行指纹一致。监听端口、TLS 或 DNS 不纳入用户热更新验收。
- **重试与定制核心：** 用原请求和原 `Idempotency-Key` 重试创建、换绑和停用，确认回执重放、无重复用户。另用 `POST /api/singbox/tasks` 提交一个专用测试用户或路由变更，轮询 `GET /api/singbox/tasks/<taskId>` 到 `SUCCEEDED`，并用 `GET /api/singbox/tasks/<taskId>/result` 核对结果。超时先查任务或历史回执，按原键处理同一次请求。
- **兼容通过标准：** 用有效、脱敏的隔离业务请求分别调用 `/api/users/owner-adoption/check`、`/api/users/renewal-reopen/check` 及其对应的 `/api/wireguard/` 旧别名，比较 HTTP 状态与业务结果。校验前后 WireGuard 链路和路由一致。在配置这些链路的节点，可用 `sudo wg show interfaces`、`ip link show dev wg1` 和 `ip route show dev wg1` 留基线及验收证据。未配置的节点记为不适用。

```bash
test "$(status_code -H 'Content-Type: application/json' --data-binary \
  "{\"userId\":\"$test_a-retired\",\"protocols\":[\"trojan\"]}" "$AGENT_HTTP/api/user/create")" = 422
test "$(status_code "$AGENT_HTTP/api/wireguard/status")" = 404
test "$(status_code -H 'Content-Type: application/json' --data-binary '{}' \
  "$AGENT_HTTP/api/wireguard/peer/apply")" = 404
test "$(systemctl show -p MainPID --value "$CORE_UNIT")" = "$CORE_PID"
```

用中控为本次准备的两个合法检查请求比较新旧路径。这里的 JSON 文件使用测试归属材料，所以成功 HTTP 响应和业务判定都应一致。

```bash
for check in owner-adoption renewal-reopen; do
  for prefix in users wireguard; do
    nm -H 'Content-Type: application/json' --data-binary "@$EVIDENCE/$check.json" \
      "$AGENT_HTTP/api/$prefix/$check/check" | jq -S . > "$EVIDENCE/$check-$prefix.result.json"
  done
  diff -u "$EVIDENCE/$check-users.result.json" "$EVIDENCE/$check-wireguard.result.json"
done

task_id=$(jq -nc --arg user "$test_a" '{commands:[{action:"direct",userId:$user}]}' |
  nm -H 'Content-Type: application/json' -H "Idempotency-Key: $test_a-direct" \
    --data-binary @- "$AGENT_HTTP/api/singbox/tasks" | jq -er '.taskId')
for attempt in $(seq 1 20); do
  task_state=$(nm "$AGENT_HTTP/api/singbox/tasks/$task_id" | jq -er '.state')
  case "$task_state" in
    SUCCEEDED|FAILED|UNKNOWN) break ;;
  esac
  sleep 1
done
test "$task_state" = SUCCEEDED
nm "$AGENT_HTTP/api/singbox/tasks/$task_id/result" |
  jq -e --arg user "$test_a" '.verificationScope == "files-and-runtime" and
    any(.items[]; .userId == $user and .success and .route == "direct")'
```

异步任务示例把 A 切回直连。再通过三个协议实连确认出口回到直连基线。使用 `curl` 的文件头参数和受限配置文件输入凭据，避免凭据出现在进程参数中。[curl 手册](https://curl.se/docs/manpage.html)

## 4. 分账、计费和配额

用 A 持续经过可控测试流量源。先观察无流量的几轮采样，再分别测试上传、下载、连接关闭、续费清零与配额执行。`GET /api/user/<id>/traffic` 会触发采集，测后台采样节奏时用心跳或账本元数据。

```bash
sudo jq '{format:.connectionStorage, collectedAt, connectionsCollectedAt, connectionCount,
          storedSessions:(.connections|length), native:(.runtimeCounters != null)}' "$LEDGER"
sudo jq '{collectedAt, online:([.connections[] | select(.online != false)]|length)}' "$SNAPSHOT"
nm "$AGENT_HTTP/api/agent/heartbeat" |
  jq '{connections, connectionsCollectedAt, connectionsAvailable, enforcementAvailable,
       traffic:{source:.traffic.source, total:.traffic.total, collectedAt:.traffic.collectedAt}}'

# 按阶段单独触发配额、来源 IP 和连接数限制，避免几条策略互相遮蔽。
nm -X PATCH -H 'Content-Type: application/json' --data-binary '{"trafficLimitBytes":1048576}' \
  "$AGENT_HTTP/api/user/$test_a/policy"
nm "$AGENT_HTTP/api/user/$test_a/traffic" |
  jq '{upload, download, total, status, connectionAvailable, connectionsCollectedAt}'
```

- **通过标准：** 分账时账本标记为 `separate`、账本连接表为空，原生累计用量时间与连接时间独立推进。取相同 `connectionsCollectedAt` 的成功样本比较磁盘与心跳，计数一致。重复采集不重复入账，关连接后仍记录尾量。用 `POST /api/user/<id>/traffic/reset`（必带幂等键，请求体可为 `{}`）或已接入的续费流程清零，再采集不会加回旧用量。超额账户连接按规则关闭，持续观察到新连接被拒绝，B 不受影响。使用不同的可信来源 IP 及多个会话分别验证 `maxSourceIps` 与 `maxConnections`。
- **故障演练：** 仅在隔离节点替换可重建的快照，保留真实账本。文件名根据实际配置核对，尤其是 `NODE_MANAGER_CONNECTION_STORE` 覆盖。建议刚完成一轮连接采样就执行并记录时间，避免后台重建掩盖故障。如果没有观察到故障窗口，重做一次并以仓库回归补充佐证。

```bash
(
  set -euo pipefail
  ledger_path=$(sudo realpath -- "$LEDGER")
  snapshot_path=$(sudo realpath -- "$SNAPSHOT")
  test "$ledger_path" != "$snapshot_path"
  sudo test -f "$SNAPSHOT"
  sudo cp -a -- "$SNAPSHOT" "$EVIDENCE/last-valid-connections.json"
  temporary=$(sudo mktemp -- "${SNAPSHOT}.canary.XXXXXXXX")
  printf '{broken\n' | sudo tee "$temporary" >/dev/null
  sudo chown --reference="$SNAPSHOT" -- "$temporary"
  sudo chmod --reference="$SNAPSHOT" -- "$temporary"
  sudo mv -T -- "$temporary" "$SNAPSHOT"
)
nm "$AGENT_HTTP/api/agent/heartbeat" |
  jq '{connections, connectionsAvailable, enforcementAvailable, collectedAt:.traffic.collectedAt}'
```

**故障通过标准：** 损坏窗口内连接观测显示不可用（心跳可保留最后已知值），计费账本仍可读。让 A 处于有流量或跨过配额阈值的状态，确认下次成功采集重建快照、原生累计用量推进、配额继续执行。把 `SNAPSHOT` 移出原路径可重复验证缺失场景。Clash API 暂不可用的演练另做一轮，预期累计流量仍更新、连接观测和策略执行健康降级，既有策略保留。两个测试都用新采样重建快照。

## 5. 并发、验收记录和放量门槛

以相同协议构成、上游、负载台阶和测试时长比较稳定版本与候选版本。先低并发，再按计划提高长连接数和建连速率，同时执行测试账号批量写入。只对自有测试节点和端点施压。

```bash
for sample in $(seq 1 60); do
  nm -o /dev/null -w '%{http_code},%{time_total}\n' "$AGENT_HTTP/api/agent/heartbeat"
  sleep 1
done | tee "$EVIDENCE/heartbeat-seconds.csv"

nm "$AGENT_HTTP/api/singbox/tasks" |
  jq '{queuedTasks, outstandingOperations, queuedByClass, phases:.performance.phases}'
sudo ss -s
sudo nstat -az
ps -p "$CORE_PID" -o pid,%cpu,rss,etime
sudo journalctl -u "$AGENT_UNIT" -u "$CORE_UNIT" --since '15 minutes ago' --no-pager \
  > "$EVIDENCE/canary.journal"
```

记录吞吐、建连 P95、TCP 重传增量、CPU/RSS、心跳 P95 和错误率。采集阶段重点观察 `collector_sample`、`collector_native`、`collector_connections`、`traffic_persistence`、`collector_enforcement`。队列用任务 `createdAt` 与开始/完成时刻测量等待或端到端耗时，保持前后口径一致。现有阶段聚合值包含平均、最大、末次和调用数，P95/P99 需要原始样本。封禁耗时从越过配额阈值到最后一条目标连接断开实测。

**通过标准：** 功能和故障演练全部通过，计费无重计或漏记、无不相关会话断开、无未决任务和持续积压。使用 [审计验收指标](SINGBOX_CRUD_AND_CONCURRENCY_AUDIT_20261205.md#6-验收指标) 作为目标：采样耗时 P95 小于采样间隔的 50%，队列年龄 P95 小于 1 秒且 P99 小于 5 秒，封禁到连接关闭 P95 小于 5 秒。吞吐、建连延迟、重传和资源占用与基线对比，超出事先记录的容量与时延预算时暂停放量。尤其要验证示例 5 秒连接轮询能否满足封禁目标，按实测调整，不用配置值替代验收。

完成或中止测试且恢复可写后，清理 A、B。删除后复核列表、出站和认证路由没有测试账号残留。只清理本次创建的代理账号。

```bash
for user_id in "$test_a" "$test_b"; do
  nm -X DELETE -H "Idempotency-Key: $user_id-delete" \
    "$AGENT_HTTP/api/user/delete/$user_id" | jq -e '.success'
done
```

## 6. 回滚步骤

1. **暂停扩量和写入。** 停止测试负载和新开通，记录时间、故障表现、当前 PID、`instanceId`、任务 ID 和 runtime 状态。检查 `GET /api/singbox/runtime/status` 以及 `RUNTIME_DIR/transaction.json` 是否存在。保存故障侧证据。存在未决事务或 `UNKNOWN` 回执时，保留日志和状态文件，先按 [runtime 恢复流程](singbox-runtime-integration.md#发布与恢复) 核对。使用同一运行时和已核实的基线调用 reconcile，复核成功和任务结果后才继续。

```bash
# 仅在存在未决状态且已核实运行时后执行。
nm -X POST "$AGENT_HTTP/api/singbox/runtime/reconcile" | jq -e '.success'
nm "$AGENT_HTTP/api/singbox/runtime/status" | jq -e '.enabled and (.recoveryRequired == false)'
```

2. **优先关闭分账。** 如果问题限于分账或采样频率，用 `sudoedit "$AGENT_CONFIG"` 设置 `monitoring.split_connection_store: false`，保留 runtime socket 和原生基线。重启 Agent，等一轮成功连接采样后检查如下结果。若仍失败，进入下一步。

```bash
sudo systemctl restart "$AGENT_UNIT"
systemctl is-active --quiet "$AGENT_UNIT"
test "$(systemctl show -p MainPID --value "$CORE_UNIT")" = "$CORE_PID"
sudo jq -e '(has("connectionStorage")|not) and (.connections|type == "object")' "$LEDGER"
nm "$AGENT_HTTP/api/node/status" |
  jq -e '.connectionsAvailable and .enforcementAvailable and .userRuntime.available'
```

3. **回退 Agent 发布物。** 若问题仍在，等队列结算并确认没有未决事务，先把分账切回单文件并核对旧版兼容性。用该节点既有发布方式切回预先记录的稳定 Agent。状态目录保留当前计费账本、注册表、回执和历史库。仅回退 Agent 时 sing-box 继续运行。下例仅适用于已使用版本软链的灰度节点，`AGENT_RELEASE_LINK` 和 `PREVIOUS_RELEASE` 由基线记录填写。若通过独立 drop-in 固定发布目录，只恢复该发布 drop-in 并执行 `sudo systemctl daemon-reload`。

```bash
(
  set -euo pipefail
  test -L "$AGENT_RELEASE_LINK"
  test -d "$PREVIOUS_RELEASE"
  sudo systemctl stop "$AGENT_UNIT"
  sudo ln -sfnT -- "$PREVIOUS_RELEASE" "$AGENT_RELEASE_LINK"
  sudo systemctl start "$AGENT_UNIT"
  systemctl is-active --quiet "$AGENT_UNIT"
)
```

4. **仅在状态无法恢复时使用备份。** 先校验备份，解包到单独目录核对完整性。若需要恢复旧配置与原生账本，安排隔离恢复窗口，保存故障侧文件及最后计数，协调 Agent 和核心的停止顺序。配置、注册表、计费账本、runtime 日志及 SQLite 文件按同一时点恢复。启动前核对计费周期和原生核心计数基线，处理备份时点之后的字节和操作回执。连接快照由新采样重建。

```bash
sha256sum -c "$EVIDENCE/baseline.sha256"
restore_dir=$(mktemp -d "$EVIDENCE/restore.XXXXXXXX")
sudo tar -xpf "$EVIDENCE/baseline.tar" -C "$restore_dir"
sudo "$CORE_BIN" check -c "$restore_dir/${CORE_CONFIG#/}"
```

**回滚通过标准：** health、心跳和三协议实连恢复，当前配置指纹一致、无未知任务或未决事务。Agent 单独回退时核心 PID、`instanceId` 和非测试长连接仍在。计费没有倒退或重复累计，配额继续生效。保留灰度记录和校验过的备份，完成后删除临时鉴权头文件 `rm -f -- "$EVIDENCE/agent.header"`。

参照 [三协议并发审计](SINGBOX_CRUD_AND_CONCURRENCY_AUDIT_20261205.md)、[WireGuard 移除清单](WG_REMOVAL_INVENTORY_20261205.md) 和 [写队列说明](runtime-write-queue.md)。
