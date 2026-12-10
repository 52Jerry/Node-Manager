# 流量账本实验原型

本分支包含两种用于评估流量账本写放大的本地原型。

- `node-manager/monitor/traffic_ledger.py` 提供 SQLite WAL 实现。
- `node-manager/monitor/traffic_journal.py` 提供带校验和的追加日志实现。
- `scripts/benchmark_traffic_ledger.py` 在相同采样负载下比较 JSON、SQLite WAL 和追加日志。
- `tests/test_traffic_ledger.py` 与 `tests/test_traffic_journal.py` 覆盖重启、截断、校验和、事务回滚和压缩恢复。

Node Manager 默认仍使用 `traffic.json`。原型只有测试和基准脚本通过依赖注入启用，配置文件不会选择它，也没有把既有 `traffic.json` 自动迁移到新格式。原型只支持原生计数配合内存连接快照的分账模式，主备复制仍要求 JSON 账本，因此实验账本启用时复制接口会返回 `REPLICATION_REQUIRES_JSON_LEDGER`。

## 运行测试

```powershell
python -m pytest -q tests/test_traffic_ledger.py tests/test_traffic_journal.py tests/test_runtime_publication.py tests/test_shared_quota_api.py
```

## 运行基准

先用较小轮数确认环境，再提高规模。基准会在临时目录创建数据，不读取生产状态目录。

```powershell
python scripts/benchmark_traffic_ledger.py --backend wal --blocks 1 --temp-dir .
python scripts/benchmark_traffic_ledger.py --backend append --blocks 1 --temp-dir .
```

输出中的延迟、写入字节数和检查点耗时只用于同一台机器上的相对比较。它们不能替代 Linux 灰度节点的吞吐、重传和容量验收。
