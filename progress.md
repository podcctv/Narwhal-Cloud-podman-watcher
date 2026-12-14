# 当前进展与待办

更新时间：2026-12-14（Asia/Shanghai）

## Phase 47：Rust Agent、Server 与 Frontend 全链路性能优化与 Review 修复（v2.2.10）

- **Rust `narwhal-agent` 热路径与边界修复（`rust/crates/`）**：
  - `geoip-probe` `DB_CACHE` 改为 `Arc<MmdbDb>` 避免每次查询整库拷贝；`admission-guard` 合并 L4 解析并仅在缺失/畸形 SNI 且启用 CN 阻断时惰性查询 GeoIP，策略未变更时跳过重复落盘；
  - `socket-sec` 使用 `BufReader` 与栈数组流式解析 `/proc/net/*` 和 conntrack；`agent-core` 按轮复用 `preparse_containers` 与规范化 cgroup 边界（`cpu_guard_exec`、`resource_guard_exec`），`host_audit` 改用有界 `SeekFrom::Start` 扫描 SSH 日志，单轮 `O(N)` 批量计算容器 `unique_ips`（修复 `state_hex` 匹配缺失）并以 `VecDeque` 替代 `Vec::remove(0)`。
- **Server SQLite 锁、批量查询与异步卸载优化（`server/`、`tests/test_server_perf_v3.py`）**：
  - 修复 `reach_monitor` 双栈 `ON CONFLICT` 覆盖 IPv4 字段的缺陷并改用窗口函数 `ROW_NUMBER()` 与快速索引检查；为 `app.py`、`buyer_notifications.py`、`ip_reputation.py`、`reach_monitor.py` 补充 `BEGIN IMMEDIATE` 事务规范与连接 `try/finally` 清理；
  - 在 `security_routes.py`、`operations.py`、`operations_api.py`、`alert_service.py` 中消除 N+1 查询并补充保留索引（`idx_ops_rollups_bucket`、`idx_reach_hist_checked_at`、`idx_security_actions_status_updated`）；将多处同步 SQLite/HTTP 调用卸载至 `asyncio.to_thread`。
- **Frontend 渲染性能、ECharts 生命周期与竞态修复（`frontend/src/`、`server/static/`）**：
  - 修复 `NetworkChart`/`ResourceChart` `<0.01` Mbps 转 `NaN` 问题并分离 ECharts 挂载/销毁与 `ResizeObserver` 生命周期；`api/client.ts` 与 `StatsAnalyticsView` 保留原始 `runtime` 标识；
  - 为 `ContainerDrawer` 及子面板补齐容器切换重置、单调请求序号与卸载防护；通过 `WeakMap` 告警索引、`HostReachabilityBadge` 60s TTL/并发去重缓存与 `React.memo`（含 `MemoTelemetrySection` 包装）消除 1 秒倒计时触发的整页重渲染并重建 `server/static/`。

## Phase 46：容器主动资源限额与 Watcher 自动限制双向联动闭环（v2.2.8）

- **Server 策略下发与单容器原子 API（`server/operations_api.py`、`server/app.py`、`server/control_reconciliation.py`）**：
  - 新增主机级 `manual_resource_limits:{host_id}` 配置与 `GET/PUT /api/v1/ops/hosts/{host_id}/resource-limits`、`PUT /api/v1/ops/hosts/{host_id}/resource-limits/container`、`PUT /api/v1/ops/hosts/{host_id}/bandwidth-limits/container` 接口（支持 Runman 代次 `instance_id` 精确绑定，单容器保存/清除互不覆盖）；
  - 在 `/api/v1/actions/poll` 中随 `operations.resource_limits` 下发策略，`control_reconciliation.py` 将 `manual_limited` 纳入已核实活动状态。
- **Rust 端主动限制与自动保护双向联动（`rust/crates/agent-core/src/manual_resource_limits.rs`、`cpu_guard_exec.rs`、`resource_guard_exec.rs`、`lib.rs`）**：
  - 支持 `cooperate`（协同联动：`min(主动, 自动)` 取更严上限，自动压力缓解后精确回退至 `manual_limit` 而非放开原配额）与 `lock`（锁定主动上限，禁止自动保护继续收紧）；
  - 接管自动保护时保留最初采集的 `original_limit`，消除平台主动限额触发虚假 `manual_override` 状态，并在 `security.manual_resource_limits` 与各 guard 状态中上报 `effective_source` 与读回结果。
- **前端容器抽屉操作闭环（`frontend/src/components/container/ContainerResourceLimitControls.tsx`、`ContainerDrawer.tsx`、`ContainerStateBadges.tsx`）**：
  - 在容器详情抽屉内提供四维裁决来源展示、一键“接管当前自动限额”、CPU/内存/磁盘 I/O 主动限额及联动模式表单、单容器 `tc` 网卡带宽限速与 `ConfirmDialog` 解除确认。

## Phase 45：移除正常代理程序在可疑恶意进程检测中的误报（v2.2.7）

- **解除 `sing-box` 等常规代理二进制的恶意/可疑进程误报（`rust/crates/guard-core/src/security.rs`、`rust/crates/agent-core/src/lib.rs`）**：
  - 将 `PROXY_BINARIES` 匹配分支从 `detect_suspicious_processes` 中移除，与 Python `client/agent.py` 语义对齐：`sing-box`、`xray`、`v2ray` 等代理核心不再触发 `suspicious_process` 恶意进程告警；
  - 保留 `PROXY_BINARIES` / `is_proxy_binary` 供 4D `evaluate_socket_abuse` 使用，并保持挖矿（`xmrig` 等）、反弹 shell、P2P 挂机卖带宽（`traffmonetizer`/`honeygain`/`bitping`/`myst` 等）及 `app-guard`/`protocol-guard` 的策略检测不变；
  - 将 `build_security_alerts_json` 的 `suspicious_process` 告警标题调整为 `"发现疑似恶意/违规进程：{} (PID {})"`，并补充单元测试验证。

## Phase 44：容器遥测字段全量对齐、Conntrack 载荷压缩与单核 `/proc` + 30s 巡检轻量化（v2.2.6）

- **Conntrack 载荷压缩与 NAT 感知去重 IP 统计（`rust/crates/socket-sec/src/lib.rs`、`rust/crates/agent-core/src/lib.rs`）**：
  - 新增 `collect_conntrack_entries`，将上报载荷中的 `security.conntrack` 压缩为摘要 `{"available":...,"count":...,"truncated":...}`（消除单次上报最多 50,000 条 conntrack 原始 JSON 造成的传输与主控 SQLite `reports` 磁盘膨胀）；
  - 在内存中结合 `conntrack` 五元组与容器 `socket_tables` 计算每容器 `security.inbound_unique_ips`、`outbound_unique_ips` 与 `process_count`，恢复服务端多源 CC/扫段排行。
- **容器顶层 `traffic_counters` 与 `top_cpu_process` 对齐（`rust/crates/agent-core/src/lib.rs`、`cpu_guard_exec.rs`）**：
  - 从 `pid_metrics_json.net` 输出容器顶层 `traffic_counters`（恢复 `server/operations.py` 小时/天流量账本），并零开销复用已采样的主机 `proc_infos` 匹配每容器 `top_cpu_process`（展示实时最高 CPU 进程）。
- **单核宿主机 `/proc` 去重与 30s `sample_guards_tick` 轻量化（`rust/crates/runtime-drivers/src/lib.rs`、`rust/crates/agent-core/src/lib.rs`）**：
  - `build_container_telemetry_and_alerts_with_guards` 直接复用 `scoped_procs_by_pid` 构造 `service_audit` 的 `pid_ns_map`，消除一次全量 `/proc` `read_dir` 遍历；
  - 新增 `discover_and_sample_containers_lightweight`，使 30 秒资源守卫巡检跳过全量容器 `socket_tables` 解析，`run_security_guard_cycles` 仅对实际被调度的容器按需延迟采集。

## Phase 43：修复 Rust 宿主机可疑进程扫描为空并补齐 `memory_guard` / `io_guard` 真实限额执行与告警（v2.2.5）

- **修复宿主机可疑进程扫描返回空列表（`rust/crates/proc-probe/src/lib.rs`、`rust/crates/agent-core/src/lib.rs`）**：
  - 在 `proc-probe` 新增 `collect_host_proc_snapshot_from_root` 枚举宿主机全部活动进程（保留 `collect_proc_snapshot_from_root` 对 `init_pid <= 1` 的安全拒绝），并将 `agent-core` `build_report_json_with_containers` 切换至该入口，恢复 XMRig、P2P 挂机卖带宽与恶意代理进程的宿主机级告警检测。
- **落地 Rust 端 `memory_guard` 与 `io_guard` 真实限额执行、读回核验与告警上报（`rust/crates/agent-core/src/resource_guard_exec.rs`、`lib.rs`）**：
  - 新增 `MemoryGuardEnforcer` 与 `IoGuardEnforcer`，在 `build_report_json_with_containers` 与 30s `sample_guards_tick` 中真实写入并读回校验 cgroup v2 `memory.high` 与 `io.max`（支持原值持久化、阶梯加严、人工修改保护与恢复还原）；
  - 为容器填充真实 `memory.pressure` PSI、`memory.high` 与 `io.max` 原始值，并在容器 `security` 中上报 `memory_guard` / `io_guard` 状态，在 `security.alerts` 中发出 `memory_pressure_protection` 与 `io_pressure_protection` 告警。

## Phase 42：修复 Rust `agent-core` 缺失容器顶层指标、`cpu_guard` 动作未执行及单核高负载阈值缺口（v2.2.4）

- **补齐 Rust `agent-core` 容器顶层资源指标（`rust/crates/agent-core/src/lib.rs`）**：
  - `serialize_containers_with_security_json` 补齐顶层 `cpu_percent`、`cpu_effective_cpus`、`mem_bytes`、`mem_limit_bytes`、`mem_percent`、`net_rx_bps`、`net_tx_bps` 与 `conn_count`，使服务端 `reports` 与 `ALERT_CPU_THRESHOLD_PERCENT`（80%）及前端卡片恢复准确数据；
  - 同步修正 `sample_host_cpu()` 首次采样即返回 `ready=true, busy_percent=0.0` 的预热误判。
- **落地 Rust 端 `cpu_guard` 真实限额执行、读回核验与告警上报（`rust/crates/agent-core/src/cpu_guard_exec.rs`、`lib.rs`）**：
  - 新增 `CpuGuardEnforcer` 与安全 cgroup v2 边界解析（支持 Runman `system.slice/runman-<uuid>.service/ct/cpu.max`、Incus `limits.cpu.allowance` 与 Podman `cpu-quota`），在 `build_report_json_with_containers` 与 `sample_guards_tick` 中真实执行 `ApplyLimit` / `EscalateLimit` / `RestoreLimit` 并持久化原配额、人工修改保护与读回校验；
  - 为容器填充真实 `cgroup_cpu_psi_some_avg10`、每容器 `security.cpu_guard` 状态与 `cpu_pressure_protection` 告警。
- **修复单核（1 vCPU）高负载下 70%–85% 区间竞争判定（`rust/crates/guard-core/src/lib.rs`、`client/cpu_guard.py`）**：
  - 在 1 vCPU 宿主机极度饱和（`busy >= 95%` 或 `busy >= 85% && load_1m >= 1.0`）时，将单核判定门槛由 `85%` 下调至 `70%`，防止因其它进程争用导致容器在 `73%–88%` 间波动时反复清零观察计数。

## Phase 41：`auto-update.sh` Git 锁防半合并卡死与 Rust `/proc` 单遍批量扫描优化（v2.2.3）

- **修复 `scripts/auto-update.sh` 因 `.git/HEAD.lock` 导致工作区半合并污染**：
  - 在 `git fetch` 与 `git merge --ff-only` 之前显式检查 `.git/HEAD.lock` / `.git/index.lock` 是否仍存在；若存在则立即安全退出，避免 `merge` 更新工作区后 `update_ref` 失败造成 `HEAD` 滞后、后续被误判为“本地有未提交修改”而永久拒绝更新。
- **Rust `abuse-guard` / `agent-core` 单遍 `/proc` 批量进程扫描优化（`rust/crates/abuse-guard/src/collection.rs`、`rust/crates/agent-core/src/lib.rs`）**：
  - 新增 `scoped_host_processes_batch`（并让 `scoped_host_processes` 复用同一实现），将多容器场景下 `build_container_telemetry_and_alerts` 与 `run_security_guard_cycles` 的每容器一次全量 `/proc` 扫描合并为每轮单次扫描，大幅降低单核宿主机 syscall 与 CPU 开销。
- **防滥用策略全链路核查**：
  - 核对 `admission-guard`（SNI 白名单 + CN 无 SNI 阻断 + GeoIP + `security_policy` 热更新）、`service-audit`（脱敏审计 + 违规协议/开放代理/隧道告警与服务端自动限流）、`abuse-guard`（恶意进程/P2P 挂机/自动隔离）、`vmess`/`trojan`/`speedtest`/`pasarguard`/`microburst`/`udp_blackhole`/`anti_spoof` 与资源守卫，均已在 Rust 主线正常接线生效。

## Phase 40：修复 Rust `narwhal-agent` 缺失 `operations.managed_upgrade` 上报导致托管升级跳过节点（v2.2.2）

- **Rust `agent-core` 补齐托管升级能力声明（`rust/crates/agent-core/src/lib.rs`、`tests.rs`）**：
  - 新增 `managed_upgrade_available` / `managed_upgrade_available_with_cmd_check`（与 `client/operations.py` 保持一致，校验 `managed-client-update.sh`、`systemd-run`、`client-auto-update.env` 及 `archive`/`git` 可信源与干净工作区），并在 `AgentState` 中缓存 60 秒以减少单核宿主机进程开销；
  - 在 `build_report_payload` 的 `operations` 载荷中输出 `"managed_upgrade": <bool>`，使已切流至 Rust 主线的托管节点重新被 `server/fleet_updates.py` 与 `server/operations_api.py` 识别并纳入灰度/分批升级；补充 Rust 单元测试覆盖 `archive`/`git` 模式与上报载荷校验。

## Phase 39：单核宿主机 Agent CPU 尖峰治理与历史 Python 节点自动切流 Rust 主线（v2.2.1）

- **历史节点自动切流纯 Rust 主线（`scripts/install-client.sh`、`scripts/managed-client-update.sh`）**：
  - 修复在 v1.8.43–v1.9.8 期间安装或升级的宿主机因 `client.env` 固化 `NARWHAL_AGENT_MODE=python` 而在后续 `install-client.sh update` 中一直停留于 Python `agent.py` + `narwhal-probe` 双进程模式的问题（例如 US-LAX1 / US-LAX4）；`update` 模式下若未显式设置 `NARWHAL_FORCE_PYTHON_MODE=true` 或环境变量 `NARWHAL_AGENT_MODE=python`，自动将 `NARWHAL_AGENT_MODE` 升级为 `rust` 并切换 `ExecStart` 至原生 `narwhal-agent`（彻底消除 `incus exec` 轮询风暴与 `narwhal-probe` 重复派生）。
  - `scripts/managed-client-update.sh` 回滚清理优先支持 `narwhal-agent --release-admission`，兼容无 Python `.venv` 的纯 Rust 节点。
- **Rust `narwhal-agent` 单核 CPU 与子进程减负优化（`rust/crates/runtime-drivers`、`rust/crates/agent-core`）**：
  - **Incus Unix Socket 原生容器发现**：`runtime_drivers::discover_and_sample_containers` 优先通过 `/var/lib/incus/unix.socket` 直连 `GET /1.0/instances?recursion=2&all-projects=true`，并扩展 `parse_incus_list_json` 同时支持 CLI 数组与 REST `{"metadata":[...]}` 包裹结构，避免每 30 秒派生 `incus list` CLI 子进程。
  - **空策略 `tc-guard` 与无告警 MOTD 零 `exec` 短路**：`configure_operations_bandwidth_and_cleanup` 在 `bandwidth_limits` 策略版本未变、无配置限额且本地无残留 `tc` 状态时跳过每 10 秒一次的 `ip -j address show` 与 `reconcile_live_samples`（存在活动限额时节流至 60 秒对账）；`sync_container_security_banners` 在容器无活动告警/通知且尚未写入过临时提醒时不执行 `incus exec` / `podman exec` 注入空横幅。
  - **单遍 `/proc` 命名空间扫描与 `PasarGuard` 快照复用**：`build_container_telemetry_and_alerts` 与 `run_security_guard_cycles` 合并 `extract_live_listeners_and_sockets_with_procs` 与 `extract_protocol_configs_with_procs` 的 `scoped_host_processes` 调用，修正容器内 `NSpid` 与宿主机 `host_pid` 在 `/proc/<host_pid>/fd` 及 `/proc/<host_pid>/root` 的映射；`LivePasarBackend::snapshot` 直接复用当轮已采样的 `(pid, instance_id)` 与 `/proc/<pid>` 代次校验，消除每 30 秒重复的容器状态查询。

## Phase 38：服务端热点路径、SQLite 锁释放与历史峰值回填深度优化（v2.2.0）

- **Slice 1 数据库 I/O 节流、索引补全与历史峰值在线回填（`server/admission_api.py`、`server/tcping.py`、`server/operations.py`、`server/buyer_notifications.py`、`server/investigation.py`、`server/db_maintenance.py`）**：
  - `admission_api._write_admission_status` 新增 `ADMISSION_UNCHANGED_WRITE_INTERVAL_SECONDS`（默认 `25`s），通过 `_semantic_admission_payload` 忽略 `observed_at` / `sampled_at` 时间戳抖动，在状态未变化且位于时间窗内时跳过 `admission_states` 写入并计入 `admission_readonly_hits`；`tcping` 的 `GET /api/public/tcping/jobs/{job_id}` 先只读检查任务状态与 `deadline_at`，仅在目标活跃任务已过期时才执行 `expire_active` 与 `commit()`。
  - `db_maintenance.run_cleanup` 在 `PRAGMA incremental_vacuum(2048)` 前调用有界批处理 `_backfill_missing_peak_columns`，按 `batch_size` 与时间预算回填 `reports`（`inbound_unique_ips`、`outbound_unique_ips`）与 `host_security`（`total_rx_bps`、`total_tx_bps`）历史 `NULL` 峰值列并记录 `cleanup_status['backfilled_peak_rows']` 与 `backlog`；`operations.initialize` 新增 `idx_ops_incidents_open` 部分索引，`operations.backup` 动态按库大小计算超时上限并将增量页数提升至 `1024`（`sleep=0.01`）。
  - `buyer_notifications.initialize` 新增 `idx_buyer_outbox_alert_status` 与 `idx_buyer_user_notices_alert_status`，`reconcile()` 通过 `_preload_reconcile_state` 批量预加载待发送/待处理记录与活跃计数以消除 N+1 查询；`investigation` 新增 `_approx_row_count` / `_approx_below_cap` / `_CapTracker`，在 `MAX(rowid)` 低于上限时短路 `COUNT(*)` 全表扫描。
- **Slice 2 热点缓存、早期 ETag/单遍压缩、覆盖索引拆分与 Telegram 锁隔离（`server/app.py`、`server/telegram_service.py`、`tests/test_server_perf_v2.py`）**：
  - `server/app.py` 新增内容校验 LRU `_report_payload_cache`（`_parse_report_payload` 校验 `report_id` 与原始 JSON 字符串完全一致以防 SQL 原地更新脏读并避免调用方就地修改缓存对象）；`latest()` 新增 `_compute_latest_early_etag` 在解析与序列化前提前返回 `304 Not Modified`，并对非 304 响应启用单遍 JSON + gzip 预压缩 `_latest_response_cache`（同时将 `/api/v1/latest` 加入 `SelectiveGZipMiddleware` 排除列表，避免重复 `Vary` 与忽略 `gzip;q=0`）。
  - `init_db()` 新增 `idx_reports_null_peaks` 与 `idx_host_security_null_peaks` 部分索引并清理缓存；`_compute_security_status` 将峰值窗口查询拆分为覆盖索引快路径（含 `OperationalError` 兼容回退）与 `NULL` 峰值部分索引回退路径；`_process_report_sync` 将提交后状态同步合并至单 SQLite 连接（保留 `dispatch_buyer_notifications_for_alerts` 测试兼容入口）。
  - `telegram_service.sync_configured_bot_alert_messages` 重构为「短读释放连接 -> 无锁执行 Telegram HTTP API -> 短写持久化与投递状态」三阶段；新增 `tests/test_server_perf_v2.py`（11 项测试）覆盖全部 Slice 1/2 性能优化与正确性边界。

## Phase 37：零写入轮询、响应压缩/ETag 缓存、核心服务模块化与 SSE 自观测（v2.1.0）

- **P0 轮询零写入快路径、历史压缩与网络传输优化（`server/gfw_monitor.py`、`server/tcping.py`、`server/db_maintenance.py`、`server/admission_api.py`、`server/app.py`）**：
  - 将 `GFW_HISTORY_RETENTION_DAYS` 默认值由 `14` 天调整为 `7` 天（`server/gfw_monitor.py`），并在 `server/db_maintenance.py` 新增 `_compact_aged_payloads` 对过期非最新历史 `reports` / `host_security` 大 JSON 载荷执行有界字段裁剪。
  - `POST /api/v1/actions/poll`（通过 `gfw_monitor.has_pending_work`、`tcping.has_pending_work` 与心跳写入节流）与 `POST /api/v1/admission/status` 在无变更空轮询时走零写入只读快路径，减少 SQLite `BEGIN IMMEDIATE` 写锁竞争。
  - 挂载 `SelectiveGZipMiddleware`（排除 Agent 路由与 `/api/v1/events/stream`），并为 `/api/v1/latest` 与 `/api/v1/security/status` 增加 `ETag` / `304 Not Modified` 条件缓存支持。
- **P1 服务模块化拆分、SSE 实时推送与自观测面板（`server/telegram_service.py`、`server/firewall_service.py`、`server/alert_service.py`、`server/live_events.py`、`server/server_metrics.py`、`server/operations_api.py`、`server/Dockerfile`、`frontend/src/`）**：
  - 从 `server/app.py` 拆出 `telegram_service.py`、`firewall_service.py` 与 `alert_service.py`，`server/app.py` 精简至 3,797 行并同步更新 `server/Dockerfile` 镜像打包清单。
  - 新增 `server/live_events.py`（`GET /api/v1/events/stream` SSE 实时推送）与 `server/server_metrics.py`（`GET /api/v1/ops/server-metrics` 路由耗时分布、慢请求追踪与只读/304/SSE 指标统计）。
  - 前端 `DashboardV2.tsx` 接入 `EventSource` SSE 实时推送订阅与断线轮询回退，`OperationsView.tsx` 与 `frontend/src/api/client.ts` 新增服务端性能自观测面板并同步构建 `server/static/`，补充 `tests/test_server_perf_and_modularization.py` 与 `tests/test_admission_ui.cjs` 测试覆盖。

## Phase 36：生产库离线压缩与 `server/legacy_pages.py` 路由抽离（v2.0.5）

- **生产数据库离线压缩与开启增量回收（`15.204.57.108:8721`）**：
  - 在短暂停服维护窗口对 `/opt/narwhal-monitor/server-data/monitor.db` 执行跨分区 `VACUUM INTO` 并开启 `PRAGMA auto_vacuum=INCREMENTAL`（`auto_vacuum=2`），完成全表行数与 `PRAGMA integrity_check` 校验后安全切换上线。
  - `monitor.db` 体积由 `2.8G`（`3,000,680,448 B`，空闲页 `1.67 GiB`）缩减至 `1.1G`（`1,151,029,248 B`，空闲页 `0`），根分区可用空间由 `2.0G`（90%）释放至 `2.6G`（87%），服务重启后 WAL 与 `/login` 探活均正常。
- **内联降级页面抽离（`server/legacy_pages.py`、`server/app.py`、`server/Dockerfile`）**：
  - 将 `server/app.py` 末尾 ~880 行旧版降级 HTML/CSS/JS 页面处理器（`/alerts/history`、`/`、`/container-detail`、`/stats`）拆入独立模块 `server/legacy_pages.py`，同步更新 `server/Dockerfile` 镜像构建清单并在 `server/app.py` 保留兼容性导出与测试函数封装。

## Phase 35：单核服务端轮询热路径与 SQLite 性能优化（v2.0.4）

- **消除高频轮询中的全表扫描与热事务阻塞（`server/gfw_monitor.py`、`server/tcping.py`、`server/admission_api.py`）**：
  - 为 `gfw_probe_jobs`、`gfw_cycles`、`tcp_jobs`、`admission_states`、`security_alerts`、`reports` 与 `host_security` 补齐缺失索引与部分索引。
  - 将 `gfw_monitor.lease_job`、`tcping.lease_jobs` 与 `POST /api/v1/admission/status` 每次请求内联触发的历史表 `DELETE` 扫描统一移入 `server/db_maintenance.py` 有界批清理；`gfw_monitor.lease_job` 增加 `_schedule` 节流与 `_store_route_capabilities` 变更短路，`_store_route_capabilities` 无记录或路由无变化时不写入。
  - `/api/v1/admission/status` 与 `/api/v1/admission/events` 的阻塞 DB 操作移入 `asyncio.to_thread` 执行，并按条件短路历史 `admission_unverified` 告警关闭更新。
- **合并写入事务、消除 `json_extract` 全表解析并提升 SQLite 缓存（`server/app.py`、`server/db_maintenance.py`）**：
  - 提升连接配置为 `cache_size=-16384`（16 MiB）、`temp_store=MEMORY`、`wal_autocheckpoint=2000`；将 `POST /api/v1/actions/poll` 与 `POST /api/v1/report` 的同步 DB 逻辑移入 `asyncio.to_thread`，并合并 `actions/poll` 的两次 `BEGIN IMMEDIATE` 写事务为单事务（以 `SAVEPOINT probe_lease` 保持 probe 队列容错隔离）。
  - 为 `reports` 新增 `inbound_unique_ips`/`outbound_unique_ips`、为 `host_security` 新增 `total_rx_bps`/`total_tx_bps` 冗余列与覆盖索引，`GET /api/v1/security/status` 通过 `COALESCE(col, json_extract(...))` 避免实时采样对 `payload_json` 做 JSON 全文解析，并将缓存提升至 10s + 单飞计算锁；同步优化 `GET /api/v1/latest` 合并 `buyer_targets` 查询与复用已读取的 `reports` 行。
  - 修正 `db_maintenance.run_cleanup` 的 `backlog` 判定，避免已排空过期数据后后台任务仍按 5 秒间隔空转。

## Phase 34：按方案 B「现代浅色 SaaS 工作台」落地主控端前端视觉与布局重构（v2.0.2 / v2.0.3）

- **Clean Light SaaS Workbench 设计令牌与基础样式（`frontend/src/v2/styles/theme-v2.css`、`frontend/src/styles/index.css`）**：
  - 将画布与卡片体系切换至方案 B 浅石板灰（`#f8fafc`）+ 纯白悬浮卡片（`#ffffff`、`#e2e8f0` 边框与柔和扩散阴影），搭配靛蓝主强调色（`#4f46e5` / `#6366f1`）与翡翠绿在线状态色（`#10b981` / `#059669`），同步更新 `.rn2-card-head`、`.rn2-btn-*` 与 `@theme` 语义令牌。
- **左侧固定分组导航栏 + 顶部面包屑壳层（`frontend/src/v2/layout/ConsoleShell.tsx`、`console-shell.css`、`DashboardV2.tsx`、`CountdownTimer.tsx`）**：
  - 桌面端（`>= 1024px`）引入 `240px` 纯白固定左侧栏 `ConsoleSidebar`，按「监控与安全」「平台与运维」「外部探测」分组呈现 8 大主视图与 `/tcping` 入口，激活态使用靛蓝胶囊高亮；顶部保留轻量化白色面包屑栏与实时轮询/全局检索/退出控制；平板及移动端（`< 1024px`）自动折叠为紧凑网格顶栏并保持全断点零溢出。
- **总览 KPI 卡片与登录页同步美化（`frontend/src/v2/dashboard/HeroKpiBar.tsx`、`frontend/src/v2/auth/LoginViewV2.tsx`）**：
  - 将 `HeroKpiBar` 重构为 4 张纯净悬浮白卡 KPI + 彩色圆角图标徽章 + Workspace Focus 焦点切换条；同步将 `LoginViewV2` 升级为浅石板灰画布与纯白悬浮登录卡片，保留既有 E2E 交互契约并重新构建 `server/static/`（`VERSION` 递增至 `2.0.2`）。

## Phase 33：`service-audit` 代理面板 SQLite 数据库只读脱敏解析（v2.0.1）

- **`service-audit` 面板库直读（`rust/crates/service-audit/src/lib.rs`）**：
  - 新增 `read_bounded_bytes` 与 `parse_panel_db_inbounds`（`#![forbid(unsafe_code)]`、无外部 C 依赖），支持从 `x-ui.db` / `3x-ui` 等面板 SQLite 文件（默认 `/etc/x-ui/x-ui.db` 或 `-db` 参数）中安全提取脱敏后的协议与 SNI 配置（不读取也不导出任何 UUID/密码/私钥），并补充 `test_proxy_panel_sqlite_db_sanitized_audit` 单元测试。

## Phase 32：Narwhal Monitor 2.0 全新 RackNerd BlackFriday / ctrl. 交互与视觉体系重构（v2.0.0）

- **2.0 双对比度基础主题与设计原语（`frontend/index.html`、`frontend/src/v2/styles/theme-v2.css`、`frontend/src/styles/index.css`、`frontend/src/v2/components/Primitives.tsx`、`common/*.tsx`）**：
  - 确立 Light-Ice 高亮工作区（`#f2f7ff` 画布、`#ffffff` 卡片、`#f4f8fd` 规格条、`#0b1636` 深墨正文、`#cedae7` / `#dce5ef` 边框）与 Deep Midnight Navy 头部/品牌区（`#02182f` / `#03182e` / `#031d3d` / `#163957`）双对比度视觉体系，搭配电光蓝（`#087bff` / `#00b6ec` / `#54c7ff`）、RackNerd 橙主 CTA（`#ff6b00 -> #ff8100`）与青绿健康色（`#147468`）。
  - 构建 `.rn2-card`、`.rn2-card-head`、`.rn2-spec-strip`、`.rn2-btn-*`、`.rn2-input`、`.rn2-table-wrap`、`.rn2-pill-*` 与 `Primitives.tsx`（`SpecCard`、`SpecStrip`、`StatusPill`、`Eyebrow`、`EmptyWell`、`SectionTitle`），并将 `.ui-*` 旧类名映射至 Light-Ice 2.0；重构 `ConfirmDialog`、`Toast`、`StatusBadge`、`CountdownTimer` 与 `ErrorBoundary`。
- **2.0 登录页、午夜导航壳层与命令面板（`LoginViewV2.tsx`、`ConsoleShell.tsx`、`console-shell.css`、`CommandPaletteV2.tsx`）**：
  - 重构 `LoginPage`（`LoginViewV2`）为 `#02182f` 径向午夜 Hero 与 `#ffffff` 登录规格卡，严格保留零首屏 Dashboard 预加载与登录 E2E 契约；重构 `AppHeader`（`ConsoleShell`）为 `#03182e` 午夜导航顶栏，保留 8 大主标签与 `/tcping` 独立入口。
  - 升级 `CommandPalette`（`CommandPaletteV2`），支持一键检索并直达 8 大主控制台视图、14 项运维工具、主机安全遥测与容器详情抽屉。
- **2.0 总览看板、宿主机快捷联动与容器详情抽屉（`DashboardV2.tsx`、`HeroKpiBar.tsx`、`dashboard/*.tsx`、`container/*.tsx`、`alerts/{ProtocolGuardEvidence,SocketAbuseEvidence,SocksPasswordReview,UserNoticeAction}.tsx`）**：
  - 新建 `DashboardV2` 与 `HeroKpiBar`（4 格午夜 KPI 横条、快捷运维入口及工作区焦点切换），并将快捷操作与 `CommandPalette` 打通至 `OperationsView`（`initialSection` / `initialHostId`）与 `FirewallView`（`initialHostId`）。
  - 全量重构 `HostContainerList`（新增单宿主机命令栏）、`QuarantinePanel`、`SecurityAlertSection`、`TelemetrySection`、`HostReachabilityBadge`（`ReachCheckPanel` 弹窗同步切换 Light-Ice）及 `ContainerDrawer`（`ctrl.` 风格粘性午夜头部与锚点跳转栏），并将 `ResourceChart` / `NetworkChart` 切换为 Light-Ice ECharts 配色。
- **运维中心、母机防火墙与全子视图升级（`OperationsView.tsx`、`FirewallView.tsx`、`SettingsView.tsx`、`CommerceView.tsx`、`StatsAnalyticsView.tsx`、`AlertHistoryView.tsx`、`UserInvestigationView.tsx`、`tcping/*`）**：
  - `OperationsView` 将 14 个运维子模块升级为 4 大主题分组与即时关键字过滤；`FirewallView` 与 `FirewallNodePicker` 升级为 Light-Ice 主从策略工作台；同步完成系统设置与买家通知、经营分析（浅色 ECharts）、数据统计、告警历史、用户排查及全国 TCP 测速 / GFW 可达性面板重构，并将 `VERSION` 升级至 `2.0.0`。

## Phase 31：RackNerd BlackFriday 2026 风格全站 UI 与交互重构（v1.9.37）

- **主题与字体系统重构（`frontend/index.html`、`frontend/src/styles/index.css`、`AppHeader`、`LoginPage`）**：
  - 引入 `Plus Jakarta Sans` + `Inconsolata` + `Fira Code` 字体栈；构建深午夜蓝画布（`#02182f` / `#031d3d`）、电光蓝青高亮（`#087bff` / `#00b6ec` / `#54c7ff`）及高对比橙色主 CTA（`#ff6b00 -> #ff8100`）；新增 `.rn-spec-card`、`.rn-spec-card-head`、`.rn-spec-grid`、`.rn-eyebrow` 规格卡片体系。
  - `AppHeader` 升级为 `#03182e` 午夜顶栏；`LoginPage` 升级为午夜 Hero 规格卡与橙色主按钮，严格保留 E2E 无障碍标签与懒加载隔离。
- **总览看板与容器详情重构（`dashboard/*.tsx`、`container/*.tsx`）**：
  - `KpiGrid`、工具栏、宿主机/容器卡片、安全告警、隔离复核、`TelemetrySection`、`ContainerDrawer` 与 `AdmissionStatus` 全面切换至双层午夜规格卡片与 `tabular-nums` 等宽指标网格。
- **全控制台子视图统一（`SettingsView`、`FirewallView`、`OperationsView`、`CommerceView`、`StatsAnalyticsView`、`AlertHistoryView`、`UserInvestigationView`、`tcping-redesign.css`）**：
  - 统一 7 大子视图与 TCP 测速页的午夜卡片头部、规格网格与高对比橙色主操作按钮。

## Phase 30：`tc-guard` 全量模块拆解、`server/db_maintenance.py` 抽离与合规联动修复（v1.9.35 / v1.9.36）

- **`tc-guard` 模块化拆分（`rust/crates/tc-guard/src/`）**：
  - 将原 5,340 行单文件 `lib.rs` 拆分为 `types`、`json`、`policy`、`filter`、`runner`、`verify`、`tc_ops`、`auto_throttle`、`state`、`reconcile` 共 10 个内聚子模块，`lib.rs` 保留公共导出。
- **`protocol-guard` 单测拆分（`rust/crates/protocol-guard/src/speedtest_tests.rs`）**：
  - 将 `speedtest.rs` 内联单元测试拆出至独立 `speedtest_tests.rs`。
- **服务端数据库清理模块抽离（`server/db_maintenance.py`、`server/app.py`）**：
  - 将 `cleanup_old_reports` 核心保留与容量裁剪逻辑拆入独立模块 `server/db_maintenance.py`，`app.py` 保留向后兼容封装。
- **动态策略持久化 SQLite 契约修复与单测补充（`server/security_routes.py`、`tests/test_server_runtime.py`）**：
  - 修复 `save_dynamic_security_policy` 写入 `system_settings` 缺少 `updated_at` 及 `maybe_enqueue_auto_compliance_connlimit` 写入 `security_actions` 缺少 `alert_id=0` / `status='queued'` / `updated_at` 的约束问题，并补充对应集成测试。

## Phase 29：违规服务自动限流策略、`service-audit` TOML/INI 解析与 `actions`/`vmess` 单测拆分（v1.9.34）

- **违规服务自动合规限流联动（`server/security_routes.py`、`server/app.py`、`SettingsView.tsx`）**：
  - 在动态安全策略中心新增 `auto_block_disallowed_service` 开关（默认关闭，安全按需启用）；开启后当节点上报 `service_disallowed_protocol` 或 `service_tunnel_relay` 时，主控自动为对应 Incus/Runman 容器排队下发 30 分钟 `500` 并发 TCP 限额（带 30 分钟去重防抖）。
- **`service-audit` TOML/INI 配置解析（`rust/crates/service-audit/src/lib.rs`）**：
  - 新增 `parse_toml_or_ini_service_inbounds` 并扩展目录扫描支持 `.toml`/`.ini`/`.conf`，覆盖 `frps.toml`/`frpc.toml`/`gost` 等服务配置脱敏审计。
- **剩余大文件单测拆分（`agent-core/src/actions_tests.rs`、`protocol-guard/src/vmess_tests.rs`）**：
  - 从 `agent-core/src/actions.rs`（3,526 行）与 `protocol-guard/src/vmess.rs`（4,313 行）拆出独立单元测试文件。

## Phase 28：SNI 白名单阻断全链路可见性与 `guard-core` 单测拆分（v1.9.33）

- **Dashboard SNI 拦截统计常驻与明细展开（`frontend/src/components/dashboard/SecurityAlertSection.tsx`、`frontend/src/api/client.ts`）**：
  - 将 `nodeHealth`（SNI 拦截总数、CN 无 SNI 数、Top 非白名单域名、RFW 异常节点、待更新节点）移至 `alerts.length === 0` 分支之外，确保即使当前无活动告警也始终可见；
  - 新增可点击展开的近期 SNI 拦截明细面板，展示历史已自动 `resolved` 的阻断记录（域名/原因、协议/端口、节点与容器、阻断时间）。
- **容器准入状态累计 SNI 拦截计数（`rust/crates/admission-guard/src/policy.rs`、`guard.rs`、`frontend/src/components/container/AdmissionStatus.tsx`、`types.ts`）**：
  - 在 `Policy` 与 `admission_states` 快照中持久化 `sni_blocked_total`、`sni_cn_missing_total` 与最多 16 条 `sni_recent_blocked` 域名聚合记录；
  - 容器详情抽屉的「容器网络准入保护」卡片同步回显累计 SNI 拦截次数与近期被拦域名/端口标签。
- **`guard-core` 单测拆分（`rust/crates/guard-core/src/lib.rs`、`rust/crates/guard-core/src/tests.rs`）**：
  - 将原 `guard-core/src/lib.rs` 内的单元测试模块拆出至独立 `tests.rs`。

## Phase 27：动态安全策略前端控制台、`service-audit` 目录扫描与数据库高频表裁剪（v1.9.32）

- **动态安全策略前端控制台（`frontend/src/components/settings/SettingsView.tsx`、`frontend/src/api/client.ts`）**：
  - 在系统设置页新增「动态安全策略中心（SNI 白名单 & 服务合规）」卡片，支持可视化配置 `sni_enforcement`、`block_cn_missing_sni`、`service_audit_enabled`、`sni_whitelist` 与 `disallowed_protocols`，保存后随心跳实时热下发。
- **`service-audit` v2 目录配置与面板进程识别（`rust/crates/service-audit/src/lib.rs`）**：
  - 支持 `-confdir` / `-D` / `-C` 目录型配置扫描（单目录最多 16 个 `.json`/`.yaml`/`.yml` 文件）及 `x-ui`/`3x-ui`/`marzban` 代理面板进程识别，并补充对应单测。
- **`net-guard` 单测拆分（`rust/crates/net-guard/src/lib.rs`、`rust/crates/net-guard/src/tests.rs`）**：
  - 将 `net-guard` 单元测试模块拆出至独立 `tests.rs`。
- **高频历史表容量兜底（`server/app.py`）**：
  - 在 `cleanup_old_reports` 的 `disk_pressure` 模式下增加对 `ops_rollups` 与 `gfw_probe_results` 的 50,000 行上限裁剪，防止 `/data` 磁盘持续增长。

## Phase 26：阶段三/四 `tc-guard` 单测拆分、动态策略集成单测与文档对齐（v1.9.31）

- **`rust/crates/tc-guard/src/tests.rs`**：从 6,687 行的 `tc-guard/src/lib.rs` 拆出 1,347 行单元测试模块至独立 `tests.rs`。
- **`rust/crates/agent-core/src/tests.rs`**：新增 `test_dynamic_security_policy_hot_reload_and_service_audit`，覆盖动态 SNI 白名单热覆盖、`block_cn_missing_sni` 与 `disallowed_protocols` 解析联动。
- **`project.md`**：更新 `Client Agent` 架构说明，准确反映 Rust `narwhal-agent` 主线实现。

## Phase 25：阶段二（P1）动态安全策略热下发与前端容器服务配置画像（v1.9.30）

- **动态安全策略中心（`server/security_routes.py`、`server/app.py`）**：
  - 新增 `GET / POST /api/v1/security/policy`，将 `sni_enforcement`、`block_cn_missing_sni`、`sni_whitelist`、`service_audit_enabled`、`disallowed_protocols` 持久化到 `system_settings` 并随 `POST /api/v1/report` 响应实时下发至节点。
- **Rust 端热更新联动（`admission-guard`、`service-audit`、`agent-core`）**：
  - `Guard::update_sni_policy` 与 `evaluate_inbound_sni_with_policy` 支持动态白名单与 CN 无 SNI 开关热切换，无需重编或重启 `narwhal-agent`；
  - `service-audit` 同步读取动态白名单与受限协议列表；`AgentState::apply_dynamic_security_policy` 在上报回包后即时生效。
- **前端容器抽屉「服务配置画像」（`frontend/src/components/container/ContainerDrawer.tsx`）**：
  - 展示已脱敏的容器运行引擎、PID、监听协议/端口、SNI 与认证配置状态，并重新构建 `server/static/`。

## Phase 24：阶段一（P0）数据库容量自适应治理与 `admission` 失败细节透传（v1.9.29）

- **主控数据库磁盘压力自适应裁剪（`server/app.py`）**：
  - 在 `cleanup_old_reports` 新增 `/data` 磁盘水位检测（可用空间 `< 15%` 或 `< 2 GiB` 时自动收紧 `reports` 上限至 `15,000`、`host_security` 上限至 `8,000` 及原始保留窗口至 48 小时，仍严格保留每个容器/主机的最新一条采样）；
  - 补充 `ops_rollups`（按 `bucket`）、`host_reachability_history`（14 天）与孤立 `gfw_probe_results` 的分批清理任务，并将 `incremental_vacuum` 步长提升至 `2048` 页。
- **`admission_states` 透传 `failure_detail`（`server/admission_api.py`）**：
  - 在 `normalized_alert` 中保留节点上报的截断 `failure_detail`（最长 200 字符），便于直接从服务端定位剩余 `unsupported_network` / `sample_failed` 根因。

## Phase 23：容器服务配置安全审计与合规判定（`service-audit`，v1.9.28）

- **新增独立 crate `rust/crates/service-audit`（`#![forbid(unsafe_code)]`）**：
  - 仅针对容器内正在运行的代理/隧道进程（`sing-box`、`xray`、`v2ray`、`hysteria2`、`tuic`、`gost`、`mihomo`、`frps`/`frpc`），经 `/proc/<pid>/root` 路径逃逸校验与 256 KiB 有界读取配置文件；
  - 严格脱敏提取 `{engine, protocol, port, tls_enabled, sni_list, auth_configured}`，不导出任何 UUID、密码、私钥或原文配置；
  - 内置 4 类违规判定：`service_disallowed_sni`（非白名单 SNI 配置前置预警）、`service_disallowed_protocol`（`vmess`/`trojan`）、`service_open_proxy`（无认证开放代理）与 `service_tunnel_relay`（`frps`/`frpc`）。
- **联动 `agent-core` 与 `server/buyer_content.py`**：
  - 在 `agent-core` 采样周期中一次性构建 PID namespace 映射并执行 `audit_container_with_pid_ns`，上报脱敏 `security.service_audit` 摘要并产生对应告警（同步触发 TG 私信与容器 SSH/Shell Banner 提醒）。

## Phase 22：超大历史单文件模块化拆分与工程规范化（v1.9.26）

- **`rust/crates/app-guard/src/`**：将原 7,478 行单文件 `lib.rs` 拆分为 `util.rs`、`incus_health.rs`、`socks_detector.rs`、`disk_cleanup.rs`、`security_banner.rs` 与 `tests.rs`（`lib.rs` 仅保留 ~25 行模块导出与 `#![forbid(unsafe_code)]` 声明），100% 保持原有公共接口与单测。
- **`rust/crates/agent-core/src/`**：将 `banner.rs`（`MotdDeliveryState`、`fnv1a_hex`、`build_shell_banner_install_script`、`build_ssh_banner_install_script`）与 `tests.rs` 从 `lib.rs` 拆出。
- **`server/security_routes.py` & `server/app.py`**：将 `collect_sni_and_node_health` 拆入独立模块 `server/security_routes.py`，`app.py` 保持薄路由委托与兼容导出。

## Phase 21：纯 Rust Netlink NFQUEUE、前端 SNI/节点健康条、镜像自动清理与细化失败回执（v1.9.25）

- **1. 纯 Rust `NETLINK_NETFILTER` NFQUEUE 后端（`rust/crates/nfq-netlink`、`rust/crates/admission-guard`）**：
  - 新增零外部依赖的 `nfq-netlink` crate，直接通过 `AF_NETLINK` / `NETLINK_NETFILTER` 协议绑定 NFQUEUE（`copy_range=2048`、`maxlen=1024`）并下发 `NF_ACCEPT` / `NF_DROP` 判决；
  - `Guard::open_live_unix()` 切换至 `NativeNfqBackend`，彻底移除节点运行时的 `python3` NFQUEUE 子进程与 hex IPC 开销，同时保持 `admission-guard` crate `#![forbid(unsafe_code)]`。
- **2. 前端安全告警中心接入 SNI 阻断与节点健康条（`frontend/src/api/client.ts`、`SecurityAlertSection.tsx`）**：
  - 接入 `GET /api/v1/security/sni-and-node-health`，在安全告警中心顶部展示 SNI 拦截总数、CN 无 SNI 数量、高频非白名单 SNI、RFW 异常节点及待更新/更新异常节点。
- **3. 服务端自动更新后清理旧镜像（`scripts/auto-update.sh`）**：
  - `server` 端更新完成后自动执行 `podman image prune -f`，防止 20G 系统盘因悬空旧镜像堆满。
- **4. `admission-guard` 失败细节上报（`rust/crates/admission-guard/src/guard.rs`）**：
  - 在 `Guard::failed` 状态快照中附带截断后的 `failure_detail`（最多 200 字符），便于直接从服务端排查 `firewall_apply_failed` / `sample_failed` 具体报错。

## Phase 20：全链路治理迭代落地（v1.9.23）

- **1. Runman 容器内部隧道网卡误判 `unsupported_network` 修复（`rust/crates/admission-guard/src/observe.rs`）**：
  - 排查发现容器内创建 `tun`/`wireguard`/`bridge`/`dummy`/`vxlan`/`ifb` 等内部接口并分配全局 IP 时会触发 `actual_addresses != ips_set` 从而被判定为 `unsupported_network`、绕过准入与 SNI 阻断。已调整为仅校验非内部接口的全局地址，保留反伪造校验的同时消除误判豁免。
- **2. Rust Agent 全运行时 Banner 覆盖与 `motd_delivery` 回执（`rust/crates/agent-core/src/lib.rs`）**：
  - `sync_container_security_banners` 扩展支持 `runman`、`incus` 与 `podman` 容器，除 pre-auth SSH Banner 外同步写入交互式 Shell MOTD（`/etc/narwhal-banner.txt` + `/etc/profile.d/90-narwhal-banner.sh`），增加内容哈希节流缓存，并在容器上报 `security.motd_delivery` 联动服务端 `buyer_notifications.observe` 回执状态。
- **3. 客户端 `auto-update` 残留锁自愈与状态上报（`scripts/auto-update.sh`、`rust/crates/agent-core/src/lib.rs`）**：
  - 在 `scripts/auto-update.sh` 增加 `cleanup_stale_git_locks`：无活跃 `git` 进程且 `.git/HEAD.lock` / `.git/index.lock` 超过 300 秒时自动清理陈旧锁。
  - 在 `agent-core` 增加 `collect_auto_update_status_json` 随 `operations.auto_update` 上报升级状态与最近错误。
- **4. SNI 阻断/RFW/自动更新异常观测接口（`server/app.py`）**：
  - 新增 `GET /api/v1/security/sni-and-node-health`，聚合展示 `sni_whitelist_violation` 阻断明细与高频非白名单 SNI、CN 无 SNI 计数、RFW 未安装/异常节点（含修复指引）以及未升级/更新报错节点。

## Phase 19：修复 NFQUEUE 抓包截断导致 SNI 无法解析的问题（v1.9.22）

- **`rust/crates/admission-guard/src/linux.rs`**：
  - 将 `SubprocessNfqBackend` 中 `nfq_set_mode(qh, 2, ...)` 与 `C.string_at(ptr, min(length, ...))` 的拷贝上限由 `256` 字节提升至 `2048` 字节，避免现代 TLS ClientHello（含 X25519/ML-KEM `key_share`）及 RFC 9000 QUIC Initial（>=1200 字节）在到达 SNI 扩展前被截断。

## Phase 18：Rust Agent 容器 SSH Pre-Auth Banner 联动落地（v1.9.21）

- **`rust/crates/agent-core/src/lib.rs`**：
  - 在 `AgentState` 中持久化 `motd_states_json` 与 `last_alerts_json`，并在 `run_loop` 解析 `POST /api/v1/report` 返回的 `motd_states` 列表。
  - 在 `run_security_guard_cycles` 末尾接入 `sync_container_security_banners`（`#[cfg(unix)]`）及跨平台脚本构造器 `build_ssh_banner_install_script`，通过 `app_guard::security_banner::{select_motd_entries, render_motd_banner_entries}` 结合活动告警与未过期 `user_notice` 渲染文本，并通过 `run_container_guest_script` 为 `runman` 容器写入 `/etc/ssh/narwhal-banner` 与 `/etc/ssh/sshd_config.d/90-narwhal-banner.conf`（校验 `sshd -t` 并重载 `ssh`/`sshd`）。
  - 新增单元测试 `test_build_ssh_banner_install_script_and_motd_render`。

## Phase 17：容器入站 SNI 白名单强制（TCP TLS + QUIC Initial）、CN 无 SNI 阻断与私信/SSH Banner 联动（v1.9.19）

- **`rust/crates/admission-guard`（`sni.rs`、`guard.rs`、`linux.rs`）**：
  - 新增纯 `std`、`#![forbid(unsafe_code)]` 的 `sni` 模块，实现 TCP TLS ClientHello 与 RFC 9001 QUIC v1/v2 Initial 解包（HKDF-SHA256 + AES-128-GCM）的 SNI 提取，以及 9 域名白名单校验（`dl-cdn.alpinelinux.org`、`deb.debian.org`、`crates.io`、`pypi.org`、`rubygems.org`、`addons.mozilla.org`、`formulae.brew.sh`、`static.rust-lang.org`、`cpan.org`）。
  - `nftables` 入站链新增握手首包轻量化引流（TCP `ct bytes < 4096` established + UDP `ct bytes < 2048` new）；`Guard::decision_at` 阻断非白名单 SNI 及来自 `CN` 且缺失/畸形 SNI 的握手并产出去重后的 `SniViolationEvent`。
- **`rust/crates/geoip-probe`、`agent-core`、`app-guard` & `server/buyer_content.py`**：
  - `geoip-probe` 新增 `is_country_ip`，`agent-core` 自动将 `CN` 判定注入 `admission-guard` 并将 `sni_whitelist_violation` 告警合入 `security.alerts`。
  - `server/buyer_content.py` 与 `app-guard::security_banner` 接入 `sni_whitelist_violation` 话术，自动触发买家 Telegram 私信与容器内 SSH Banner 提醒。

## Phase 16：`scripts/auto-update.sh` 客户端 RFW `wireguard CN` 阻断幂等安全钩子（v1.9.18）

- **`scripts/auto-update.sh`**：新增 `ensure_rfw_cn_wireguard_rule()`（仅在 `SIDE == "client"`、`rfw.service` 运行中、支持 `wireguard` 且当前规则中尚无启用的 `in / wireguard / block / CN` 规则时执行）：
  - 优先通过 Runman `/run/narwhal-agent/firewall.sock` (`GET /v1/firewall/readback`) 做只读幂等检查；
  - 未命中时仅发现 `rfw.service` `MainPID` 监听在回环地址上的本地 RFW HTTP API，核验 `/api/status` 与 `/api/rules` 后调用 `POST /api/rules` 追加 `in / wireguard / block / CN` 规则，不覆盖任何已有规则且全程 fail-open（不阻塞 Agent 自动升级）。

## Phase 15：修复 Rust `agent-core` RFW 读回接口路径与 `control_api` 上报契约（v1.9.17）

- **`rust/crates/agent-core/src/host_audit.rs` & `actions.rs`**：
  - 修复 `collect_host_firewall_full_json` 与 `execute_apply_host_firewall_policy` 误将 `POST /v1/firewall/policy` 当作 `GET` 读回路径导致的 `405 -> readback_http_error` 问题，统一改为请求 **`GET /v1/firewall/readback`**。
  - 补齐 `host_firewall.control_api`、`control_api_reason`、`control_api_http_status` 与 `observed_at` 上报（与 Python `client/agent.py` 对齐：`GET /v1/firewall/policy` 返回 `405` 或 `200` 均判定 `control_api = "ready"`）。

## Phase 14：RFW 空规则（0 协议拦截）检测告警与主面板/防火墙页协议数量展示（v1.9.16）

- **服务端读回协议统计（`server/app.py`）**：
  - `_host_firewall_live_readback` 新增 `supported_protocol_count`、`active_blocked_protocols` 与 `active_blocked_protocol_count` 统计（按实时规则快照中的启用 `block` 规则聚合）。
  - `/api/v1/security/status` 为每台主机附带 `rfw_readback` 摘要，使主面板可直接识别“RFW 服务在跑但规则数为 0（未拦截任何协议）”的空载状态。
- **前端主面板与防火墙页可视化（`TelemetrySection.tsx` + `FirewallView.tsx`）**：
  - **`TelemetrySection.tsx`**：在主机网络与安全遥测头部与主机明细“主机 RFW”卡片中，当 `rfw.service` 运行中但实时读回 `rule_count === 0` 时，自动标黄告警 `未拦截(0规则)` 并列出对应主机；有规则时展示“已拦截 X 类协议（Y 条规则）· 支持 Z 种协议”。
  - **`FirewallView.tsx`**：在每台主机的 RFW 明细中直接列出“支持协议 X 种 · 当前拦截 Y 类协议”，0 规则时显式提示 `（未拦截任何协议）`。

## Phase 13：带宽变现 / P2P 住宅代理滥用检测、自动双向断网隔离与面板展示（v1.9.14）

- **Rust 检测与自动隔离（`guard-core` + `abuse-guard`）**：
  - **`rust/crates/guard-core/src/security.rs`**：新增 `BANDWIDTH_MONETIZATION_BINARIES` 识别 `traffmonetizer-cli`/`traffmonetizer`/`tmclient`、`bitpingd`/`bitping`、`antgain`、`proxybase-peer`/`proxybase`、`mysterium`/`myst`、`honeygain`、`earnapp`、`pawns-cli`/`pawns`、`iproyal`、`packetstream`/`psclient`、`peer2profit`/`p2pclient`、`repocket`、`proxyrack`、`grass`、`gaganode`、`titan-edge`、`castarsdk`，输出 `category="bandwidth_monetization"`、`severity="critical"` 可疑进程告警并对命令行敏感参数脱敏。
  - **`rust/crates/abuse-guard`（`detection.rs`、`collection.rs`、`engine.rs`）**：新增 `bandwidth_monetization` 高置信度检测，同时支持进程名/`argv[0]` 匹配（含 `(deleted)` 与 `.exe` 规范化）与宿主 `/proc/<host_pid>/exe` 有界（<=8MB）二进制指纹+SHA-256 采集（防御改名绕过）；经 >=20s 连续两个新鲜内核 `(pid, start_ticks)` 样本核实后自动触发 `net-guard` 双向断网隔离并保留容器现场等待管理员复核。
- **服务端、Telegram 与前端展示（`server/abuse_api.py` + `frontend/src/components/dashboard/QuarantinePanel.tsx`）**：
  - `server/abuse_api.py` 的 `KINDS` 与 `labels` 接入 `bandwidth_monetization`（中文标题“挂机卖带宽 / P2P 代理节点”），Telegram 告警卡与 `/api/v1/abuse/events` 完整保留工具名、PID、连续佐证次数与 SHA-256 摘要且过滤凭据敏感字段。
  - `QuarantinePanel.tsx` 新增 `bandwidth_monetization` 标签并重建 `server/static/` 静态资源。

## Phase 12：Swarm 全量迁移 `abuse-guard` / `admission-guard` / `protocol-guard` 并接入 `agent-core`（v1.9.13）

- **新增纯 `std`、`#![forbid(unsafe_code)]` Rust crates（零新增外部 Cargo 依赖，纳入 `rust/Cargo.toml` workspace）**：
  - **`rust/crates/abuse-guard`**：迁移 `abuse_collection.py`、`abuse_detection.py`、`abuse_guard.py`（含纯 Rust Python 入口静态结构与可达性分析器 `py_ast`/`source_evidence`、`/proc` 进程作用域与 symlink-safe 入口读取、`network_evidence` SYN-fanout 归属、>=20s 多样本核实与 `net-guard` 隔离触发/降级状态机）。
  - **`rust/crates/admission-guard`**：迁移 `admission_policy.py`、`admission_observe.py`、`admission_linux.py`、`admission_guard.py`（含观测与 TCP 并发准入策略 `Policy`、veth/bridge 归属校验、IPv4/IPv6 包解析、`nwguard_<16hex>` `nftables` 生成与回读摘要校验、Linux `#[cfg(unix)]` `SubprocessNfqBackend`、恢复日志与 `--release-all`/`--release-admission` 清理）。
  - **`rust/crates/protocol-guard`**：迁移 `vmess_guard.py`、`speedtest_guard.py`、`pasarguard_guard.py`、`microburst_guard.py`、`file_guard.py`（含 VMess/Trojan 保守端口阻断与安全恢复、Speedtest 策略持久化与 hosts/nftables 协同、PasarGuard ELF `.go.buildinfo` 解析与清理脚本、微突发检测及容器敏感落盘扫描）。
- **`rust/crates/agent-core` 主线全量集成（`lib.rs` + `actions.rs` + `main.rs`）**：
  - **`lib.rs`**：为每个容器采集并上报 `security` 遥测（`abuse_guard`、`vmess_guard`、`trojan_guard`、`speedtest_guard`、`sensitive_file_events`、`microburst`、`udp_blackhole`、`anti_spoof`、`admission`）与告警事件（含自动 `udp_flood_blackhole` 触发）；周期调度 `abuse_guard`、`admission_guard`（Unix 启用 `SubprocessNfqBackend`，缺失依赖 fail-closed 为 `unverified`）与 `pasarguard_guard`（含 `runman` `/v1/exec` 支持），投递 `/api/v1/abuse/events`、`/api/v1/admission/status`、`/api/v1/admission/events`。
  - **`actions.rs` & `main.rs`**：`apply_host_firewall_policy` 补齐 `requires_rfw` 分支与 `speedtest::save_policy` 持久化；`release_network_quarantine` / `confirm_replaced_network_quarantine` 同步清理 `abuse_guard` 状态；新增 `--release-admission` CLI 入口。
- **兼容性保留**：`client/*.py` 原样保留供显式配置 `NARWHAL_AGENT_MODE=python` 的宿主机兼容回退，Server 控制面 `server/` 维持 Python；后续新客户端功能均在 Rust 实现。

## Phase 11：Swarm 多 Agent 协同迁移 `net-guard` / `tc-guard` / `app-guard` 并接入 `agent-core`（v1.9.11）

- **新增纯 `std`、`#![forbid(unsafe_code)]` Rust crates（零新增外部 Cargo 依赖，纳入 `rust/Cargo.toml` workspace）**：
  - **`rust/crates/net-guard`**：迁移 `udp_guard.py`、`anti_spoof_guard.py` 与 `network_quarantine.py` 的隔离日志/驱动（Incus/Podman/Runman）与恢复契约。
  - **`rust/crates/tc-guard`**：迁移 `manual_bandwidth.py`（策略校验、`0x6` SHA-256 句柄、`tc clsact` 应用与读回校验、80%/300s/600s 自动节流分级状态机、原子状态持久化及 Podman `""`/`"default"` 项目名对齐）。
  - **`rust/crates/app-guard`**：迁移 `incus_health.py`、`socks_detector.py`（含 `allow_panel_domains`/`disallow_panel_domains` 原子写入）、`disk_cleanup.py`/`disk_cleanup_worker.py`（只读快照、策略校验、安全白名单清扫与自动调度）及 `security_banner.py`。
- **`rust/crates/agent-core` 主线集成（`actions.rs` + `lib.rs`）**：
  - **`actions.rs`**：接入 `apply_udp_blackhole` / `release_udp_blackhole`、`apply_anti_spoof` / `release_anti_spoof`、`release_network_quarantine` / `confirm_replaced_network_quarantine`、`allow_panel_domains` / `disallow_panel_domains`、`disk_cleanup_scan` / `disk_cleanup_execute`（含后端异步安全清扫与脱敏日志 fail-closed 核验），在 `stop_container`（Incus）接入带超时控制（`command_timeout_seconds`）的 `incus_stop_preflight`，并将 `check_expected_node_id` 加固为 `node_id` 为空时拒绝执行。
  - **`lib.rs`**：在 `/api/v1/actions/poll` 同步 `operations.bandwidth_limits`（含 `host_audit::collect_interface_inventory_json` 桥接清单）与 `operations.disk_cleanup`（强制校验 `node_id`）、按周期投递清理完成回执与自动调度，并在 `/api/v1/report` 上报 `security.manual_bandwidth_limits`、`security.incus_runtime`（及 `operations.health` / `incus-runtime-health-v1`）与 `operations.disk_cleanup`。

## Phase 10：防火墙事件流与读回对齐、Runman 限流/停止/清马 Action 与服务探针（v1.9.10）

- **`rust/crates/agent-core/src/host_audit.rs`**：对齐服务端 `_validate_host_firewall_readback` 契约，将 `readback` 输出修正为 `status: "ready" | "unavailable"` + `observed_at` + `snapshot` + `reason`，并新增 `/run/narwhal-agent/firewall.sock` `GET /v1/firewall/events` 游标增量拉取（`firewall_event_cursor`）。
- **`rust/crates/agent-core/src/actions.rs`**：修正 `apply_host_firewall_policy` 读回校验同时核对 `policy_revision`、`status == "in_sync"`、`drift_count == 0`、`missing_count == 0`；新增 `apply_container_connlimit` / `release_container_connlimit`（`/v1/connlimit/target` 实证复核 + `/v1/connlimit`）、`stop_container`、`request_deep_sample` 与 `remediate_malicious_process`（白名单 + `start_ticks` 核验）及对应单元测试。
- **`rust/crates/agent-core/src/lib.rs`**：自动探测系统 GeoIP MMDB（`GEOIP_MMDB_PATH` / `/opt/narwhal-monitor/GeoLite2-Country.mmdb` / `/usr/share/GeoIP/GeoLite2-Country.mmdb`），并新增纯 `std` 的 `operations.services` TCP/HTTP 服务探针（`configure_operations_services` / `probe_operations_services_json`）与单测。

## Phase 9：Rust `narwhal-agent` 主线功能齐备与默认主线切换（v1.9.9）

- **Rust `gfw_probe` 与 `host_audit`（`rust/crates/agent-core/src/{gfw_probe.rs,host_audit.rs}`）**：
  - 新增纯 `std`、`#![forbid(unsafe_code)]` 的 `gfw_probe` 模块：采集 `/proc/net/route` 与 `/proc/net/ipv6_route` 默认路由能力（随 `/api/v1/actions/poll` 上报 `gfw_probe_capabilities`），完整校验服务端下发的 GFW 探测任务签名摘要（`targets_hash` 与逐目标 ID SHA-256），并发探测并回传 `/api/v1/gfw-probe/{report,failure}`。
  - 新增只读 `host_audit` 模块（300 秒缓存并支持 `host_security_rescan` 立即刷新）：采集 `/etc/os-release`、`/etc/passwd`（含非 root UID 0 审计）、SSH 公钥数量与 `sshd_config` 安全配置检查、关键配置 SHA-256 基线变更告警、SSH 认证日志可读性及 dpkg/apk 包统计（严格标注离线跳过 OSV 的 `partial` 覆盖度）；并补齐 `host_firewall.interface_inventory` 与 `/run/narwhal-agent/firewall.sock` 读回采集。
- **全量主机/容器 Action 闭环与 `systemd-run` 托管升级（`rust/crates/agent-core/src/actions.rs`）**：
  - 修复 `managed_upgrade` 并新增 `managed_rollback`，统一通过 `systemd-run --no-block --collect` 投递独立瞬态单元（传参 `action_id` 并返回 `running`），避免服务重启中断升级。
  - 新增 `update_host_config`（白名单键校验与原子写入 `client.env` 后平滑重启）、`self_uninstall`（含隔离日志检查）、`discover_access_logs`、`host_security_rescan`、`restart_container`、`freeze_container`/`unfreeze_container`（纯 Rust `cgroup.freeze` 与运行时回退）及 `apply_host_firewall_policy`/`delete_host_firewall_rule`（Runman firewall socket + 读回校验）。
- **主线安装脚本默认切换与自检门禁（`scripts/install-client.sh`）**：
  - 将默认 `NARWHAL_AGENT_MODE` 从 `python` 切换为 `rust`；安装与更新均下载 `narwhal-probe` 与 `narwhal-agent`（保留已有 `client.env` 中的显式模式配置），在执行 `narwhal-agent --check-config` 验证通过后启用纯 Rust 运行（跳过 `.venv` 依赖，二进制缺失或自检失败自动安全回退到 Python），并补充 `tests/test_rust_agent_mainline.py` 端到端契约测试。

## Phase 8：`narwhal-agent` 原生访问日志增量解析、运维健康基线与升级回执（v1.9.8）

- **`rust/crates/agent-core/src/lib.rs`**：
  - 在 `Config` 接入 `SECURITY_ACCESS_LOG_PATHS`、`SECURITY_ACCESS_LOG_MAX_BYTES` 与 `SECURITY_WEB_SCAN_PATTERNS`，并在 `AgentState` 新增 `access_log_states`（inode + 字节偏移游标）。
  - 实现零外部依赖、纯 `std` 的 `parse_access_log_line`（支持 Caddy/Nginx JSON 与 Combined/Common 文本格式）、`expand_access_log_globs`（支持 `*`/`?` 通配符）及 `collect_access_log_stats`（首次仅对齐 EOF、轮转归零、截取最近 20,000 行、统计 QPS/Top IP/4xx/5xx/Web 扫描路径），同时填充 `security.access_log` 与 `security.access_sources`。
  - 完善 `operations` 上报结构：新增 `health`（`http_logs`、`network_counters`、`security` 三项状态）、`architecture`、`interval_seconds`、`upgrade_result`（读取 `/opt/narwhal-monitor/managed-update-result.json`）、`capabilities`（`["operations-v1","agent-rust-v2","public-tcp-v2"]`）与 `schema_version`，并补充对应单元测试。

## Phase 7 完善：`narwhal-agent` 宿主机网络可达性、运行时清单与安全告警原生生成（v1.9.7）

- **`rust/crates/agent-core/src/lib.rs`**：
  - 新增纯 `std` 零发包内核路由探测 `host_ip_family_available`（`UdpSocket::bind` + `connect`），替换 `build_report_json` 中硬编码的 `container_network` / `podman_network`（`ipv4_ok`/`ipv6_ok`）。
  - 新增 `detect_runtime_inventory_json`，探测宿主机 Runman Unix socket 与 `podman`/`docker`/`incus` 运行时，生成符合服务端契约的 `operations.runtime_inventory` 对象（`state`/`runtimes`/`container_count`）。
  - 新增 `build_security_alerts_json`，将 `evaluate_socket_abuse`（`socket_abuse_suspected`）与 `detect_suspicious_processes`（`suspicious_process`）结果实时转化为 `security.alerts` 上报项，并补充单元测试。

## 发布修复：前端 `getSecurityStatus` 透传 RFW 与 Agent 元数据字段（v1.9.6）

- **`frontend/src/api/client.ts`**：`getSecurityStatus()` 在映射 `/api/v1/security/status` 返回项时先展开 `...item`，修复之前手动重建对象时丢弃 `rfw_service_health`、`agent_version`、`last_seen`、`last_seen_utc8` 与 `collection_health` 导致界面始终显示 `Agent 未知 · 最近上报 —` 和 `主机 RFW | Agent 未上报 | 需升级 Agent 获取检查结果` 的问题，并重新构建 `server/static/` 静态资源。

## 发布修复：托管 Agent 升级的 Git 锁与定时器状态（v1.9.5）

- 生产回执显示，多台旧 Agent 在升级回滚时遇到配置仓库 `.git/index.lock`。只在托管升级安装阶段，锁文件超过 5 分钟且确认无该仓库 Git 进程时清除精确锁文件。
- 托管升级期间不再重新启用 Client 的 15 分钟自动更新定时器；避免无条件更新绕过受控批次。
- 发布后需观察新 campaign 对剩余旧 Agent 的托管升级与新鲜 RFW 服务报告；不把版本安装成功等同于主机报告验证通过。

## Phase 7 性能优化：纯 Rust 多截止期无漂移事件调度器（替换 Python 轮询计时器）（v1.9.4）

- **`rust/crates/agent-core/src/lib.rs`**：
  - 将 `run_with_config` 升级为基于 `Instant` 的多截止期无漂移调度器（独立驱动 `report_interval` 上报、`action_poll_interval` 动作轮询与 `guard_interval` 快速守卫采样，默认 `30s`/下限 `15s`），并加入基于 `node_id` FNV-1a 哈希的确定性启动抖动（`deterministic_jitter_secs`），彻底摆脱 Python 固定 sleep 轮询与 GIL 调度拖累。
  - 新增 `AgentState::sample_guards_tick()`，在不序列化完整上报 JSON 的前提下高频更新 CPU/Memory/IO 守卫状态机与跨 Tick 增量基线。
  - 消除 Windows 非 Linux 目标下的 3 处 `dead_code` 警告，保持全 workspace 零编译器警告并补充单元测试。

## Phase 7 完善：统一探针版本注入与宿主机防火墙零子进程检测（v1.9.3）

- **`rust/crates/narwhal-probe/src/main.rs`**：通过 `include_str!("../../../../VERSION")` 嵌入仓库根目录版本号，使 `narwhal-probe --version` 与发行版本一致。
- **`rust/crates/agent-core/src/lib.rs`**：保留 `build.rs` 注入的 `NARWHAL_AGENT_VERSION`（支持 `NARWHAL_VERSION` 环境变量覆盖）与 `rfw_service_health`，并新增零子进程 `detect_host_firewall_json()` 填充 `security.host_firewall`。

## 发布修复：Rust Agent 使用仓库版本（v1.9.2）

- `rust/crates/agent-core/build.rs` 在构建时读取仓库根目录 `VERSION` 并注入 `AGENT_VERSION`，避免常量求值错误，并让 Agent 上报版本与托管升级目标一致。

## Phase 7：跨 Python/Rust Agent 的宿主机 RFW 服务告警（v1.9.1）

- Python 与 Rust Agent 只读读取 `rfw.service` 的 systemd 状态；识别停止、systemd 自动重启及短时间反复重启。
- Server 只筛选并返回状态字段；不把该状态送入外部通知或处置管道。
- 主机遥测卡片展示健康状态；新鲜报告发现服务停止或重启循环时，在主机列表直接显示带检查命令的告警卡片。过期样本抑制实时告警，容器内 Agent 明确报告不可检查宿主机。
- 检查不操作 RFW。生产覆盖率需要确认 Server 发布完成、对应节点 Agent 升级并上报新字段后才能计算。

## Phase 6 大版本性能里程碑：并行容器采样、跨 Tick 增量速率引擎与零告警 Rust Workspace（v1.9.0）

- **`rust/crates/runtime-drivers/src/lib.rs`**：
  - 实现 `enrich_samples_parallel`（`std::thread::scope` 有界 4 线程并行执行容器 PID/socket/cgroup 采集），消除多容器串行阻塞。
  - 修复全部 5 处非 Unix/通用编译警告（`cargo check` / `cargo test` 零警告）。
- **`rust/crates/agent-core/src/lib.rs`**：
  - 在 `AgentState` 新增跨 Tick 增量追踪（`prev_container_cpu`、`prev_host_disks`、`prev_container_io`、`prev_container_net`），实时计算容器 CPU%、`diskstats` 磁盘繁忙度/吞吐、cgroup `io.stat` 读写速率及网络 rx/tx bps/pps，全面喂入 `CpuGuardTracker`、`MemoryGuardTracker`、`IoGuardTracker` 与 `"security"` 指标，并补充双 Tick 增量单测。
- **`rust/crates/guard-core/src/security.rs`**：清理冗余辅助函数，实现全 workspace 零编译器警告构建。

## Phase 5 收口：`narwhal-agent` 全链路真实采集与 Runman/进程处置闭环（v1.8.48）

- **`rust/crates/agent-core/src/lib.rs`**：`AgentState::build_report_json()` 接入真实进程快照解析（`extract_proc_infos_from_snapshot` -> `detect_suspicious_processes`）、容器 cgroup 内存/CPU 样本（`extract_container_guard_samples` -> `memory_guard`/`cpu_guard`）及容器 socket 统计聚合（`aggregate_socket_abuse_from_containers` -> `evaluate_socket_abuse`），并补充单元测试。
- **`rust/crates/agent-core/src/actions.rs`**：新增 `kill_pid` / `stop_socks_process`（`pid > 1` 与 `/proc/<pid>/stat` 校验）与 `runman_restart_overload` / `runman_stop_overload`（`runtime_drivers::runman_request` Unix-socket 处置）及参数拦截单测。
- **`.gitignore`**：忽略本地构建产物 `rust/target/` 与 `rust/Cargo.lock`。

## Phase 5 扩展：Rust 运行时驱动、4D 安全检测与动作执行闭环（v1.8.47）

- 新增并集成纯 `std`、`#![forbid(unsafe_code)]` 容器运行时驱动 crate `rust/crates/runtime-drivers`（纳入 `rust/Cargo.toml` 与 `agent-core` 依赖）：
  - 支持 Unix-socket Runman（`/run/narwhal-agent/connlimit.sock`）与 Podman/Docker/Incus 容器发现及 `pid-metrics`/`socket-sec`/`cgroup-probe` 采集，接入 `AgentState::build_report_json()` 填充 `"containers"`。
- 在 `rust/crates/guard-core/src/security.rs` 实现纯 Rust `guard-core::security`：
  - `evaluate_socket_abuse`（4D socket 滥用评估）与 `detect_suspicious_processes`（矿机/代理/反弹 Shell 检测与命令行密钥脱敏），并接入 `AgentState::build_report_json()` 的 `"security"` 上报字段。
- 新增 `rust/crates/agent-core/src/actions.rs`（`agent-core::actions`）并接入 `poll_actions_once()`：
  - 支持 `managed_upgrade`、`tcp_ping` 与 `cpu_limit`/`memory_limit`/`io_limit`（systemd 限制）动作解析、参数校验、执行与 `/api/v1/actions/result` 回执上报。

## Phase 5：Rust `narwhal-agent` 全功能代理骨架与双二进制分发（v1.8.44）

- 新增纯 `std`、`#![forbid(unsafe_code)]` 的 Rust workspace crates：
  - `rust/crates/transport`：HTTP/1.1 + TLS/HTTPS 客户端、HMAC-SHA256 请求签名与响应验签。
  - `rust/crates/guard-core`：通用守卫状态机原语、限流与策略数据结构。
  - `rust/crates/agent-core`：常驻代理主循环与 `narwhal-agent` 二进制入口（`rust/Cargo.toml` 纳入 workspace）。
- CI 与服务端分发：
  - `.github/workflows/build-and-push-ghcr.yml` 扩展 `rust-probe` 为双二进制静态编译（`--bin narwhal-probe --bin narwhal-agent`，覆盖 `amd64`/`arm64` musl 并写入 `SHA256SUMS`）。
  - `server/app.py` 抽取 `_serve_client_binary` 并新增 `GET /api/v1/update/agent/{arch}` 鉴权分发端点（接入 `_AGENT_ONLY_PATHS`）。
- 客户端安装与自更新支持 `NARWHAL_AGENT_MODE=rust`：
  - `scripts/install-client.sh` 新增 `fetch_narwhal_agent()` 与 `NARWHAL_AGENT_MODE`（`python`/`rust`）校验及 `ExecStart` 切换。
  - `scripts/managed-client-update.sh` 兼容无 `.venv` 的 `rust` 模式升级与回滚，并补充 `tests/test_managed_update_scripts.py` 单测。

## Phase 4 扩展：`net-probe` Rust 原生 TCP Ping 探测与 `tcp_probe` 桥接（v1.8.42）

- 新增零外部依赖、`#![forbid(unsafe_code)]` 的 `rust/crates/net-probe`：
  - 实现 `is_global_ipv4`（过滤内网/环回/CGNAT/链路本地/保留/组播 IPv4）、`is_allowed_host` 与 `probe_tcp_target`（原生 DNS 解析 + 多样本 `TcpStream::connect_timeout` 毫秒测速），消除 Python 每目标创建 DNS 子进程的开销。
  - 在 `rust/crates/narwhal-probe/src/main.rs` 新增 `tcp-probe --target-id --host --port --samples` 子命令及单测。
- 在 `client/native_probe.py` 与 `client/tcp_probe.py` 接入 `tcp_probe` 桥接，保留 `resolve` / `safe_ip` / `socket.socket` mock 感知与纯 Python 回退；补充 `tests/test_native_probe.py` 单测。

## Phase 4 扩展：`socket-sec` 全量连接计数/远端 IP 提取与 Tick 缓存复用（v1.8.41）

- 在 `rust/crates/socket-sec/src/lib.rs` 新增 `total_lines` 统计字段并补充单测断言，使单次 `socket-sec` 调用同时满足连接数统计、TCP/UDP 远端 IP 汇总与连接安全分析。
- 在 `client/socket_collector.py` 新增 `_native_socket_sec_payload(pid)`（接入 `proc_scanner._collection_tick_cache`），将 `_count_connections_from_pid`、`_collect_tcp_remote_ips`、`_collect_udp_remote_ips` 与 `_collect_socket_security` 统一复用同一次 Rust 探针结果（单容器单轮采集仅需 1 次 `socket-sec` 调用），保留 `builtins.open` / 解码函数 mock 感知与纯 Python 回退。
- 补充 `tests/test_native_probe.py` Tick 缓存复用单元测试。

## Phase 4 扩展：`pid-metrics` 容器 PID cgroup/网络/协议计数器统一探针（v1.8.40）

- 在 `rust/crates/proc-probe/src/lib.rs` 新增 `collect_pid_metrics` / `collect_pid_metrics_from`（`#![forbid(unsafe_code)]`、纯 `std`）：
  - 单次采集容器 `init_pid` 的 cgroup v2/v1 内存占用与占比（`memory.current`/`memory.max`）、进程数（`pids.current`）、`/proc/<pid>/net/dev` 收发字节与包数，以及 `/proc/<pid>/net/{snmp,netstat}` TCP/UDP/TcpExt 协议计数器，并补充 Rust 单元测试。
  - 在 `rust/crates/narwhal-probe/src/main.rs` 接入 `pid-metrics --pid <pid>` 子命令（支持 `serve` 常驻管道）。
- 在 `client/native_probe.py` 与 `client/runtime_drivers.py` 桥接 `_read_mem_usage_from_pid`、`_read_process_count_from_pid`、`_read_net_stats_from_pid` 与 `_read_protocol_counters`，保留 `builtins.open` mock 感知与 100% Python 回退；补充 `tests/test_native_probe.py` 单测。

## Phase 4 扩展：`geoip-probe` Rust MMDB 原生查询与 `geoip_enricher` 桥接（v1.8.39）

- 新增零外部依赖、`#![forbid(unsafe_code)]` 的 `rust/crates/geoip-probe`：
  - 纯 `std` 解析 MaxMind `.mmdb` 元数据、24/28/32 位搜索树（支持 IPv4/IPv6 与 `ipv4_start_node` 加速）及指针压缩记录，提取 `country.iso_code`。
  - 通过进程内 `DB_CACHE` 在 `narwhal-probe serve` 模式下复用已解析数据库，避免重复读盘。
  - 在 `rust/crates/narwhal-probe/src/main.rs` 新增 `geoip-lookup --db <path> --ips <csv>` 子命令及单测。
- `client/native_probe.py` 与 `client/geoip_enricher.py` 接入 `geoip_country_batch`，在无 `maxminddb` 或原生探针可用时自动走 Rust 本地查询，并保留 `maxminddb` mock 感知与回退。

## Phase 4 性能优化：Rust `narwhal-probe serve` 常驻管道模式（v1.8.36）

- 已完成 `rust/crates/narwhal-probe/src/main.rs` 常驻管道模式（`narwhal-probe serve`）：
  - 支持从 `stdin` 逐行读取命令（`\t` 分隔参数或空白分隔），单行 JSON 输出到 `stdout` 并立即 flush，消除高频采集时的 `fork`/`exec` 子进程创建开销。
  - 新增 `parse_serve_line` 与嵌套 `serve` 防护的 Rust 单元测试。
- 已完成 `client/native_probe.py` 线程安全常驻管道客户端（`_run_via_serve` + `close_serve_process` + `atexit` 清理）：
  - 复用单个 `narwhal-probe serve` 子进程（支持 `NARWHAL_NATIVE_PROBE_SERVE=0` 开关、超时与 `MAX_STDOUT_BYTES` 保护、异常/断管自动清理并无感回退至单次 `subprocess.run` 与纯 Python 实现）。
- 已补充 `tests/test_native_probe.py` 常驻管道复用、开关旁路与断管回退单元测试。

## Phase 3 完整闭环：Runtime / Memory / IO Guard 原生探针全链路接入（v1.8.34）

- **Rust `narwhal-probe` 扩展 (`rust/crates/host-metrics/src/lib.rs`, `rust/crates/cgroup-probe/src/lib.rs`, `rust/crates/narwhal-probe/src/main.rs`)**：
  - `host-metrics` 新增 `diskstats` 子命令解析 `/proc/diskstats` 块设备读写与 `busy_ms` 计数。
  - `cgroup-probe` 的 `cgroup-metrics` 输出 `io.stat` 逐设备明细 `devices`，供 `io_guard` 直接消费。
- **Python 守卫与驱动层桥接 (`client/native_probe.py`, `client/runtime_drivers.py`, `client/memory_guard.py`, `client/io_guard.py`, `tests/test_native_probe.py`)**：
  - `runtime_drivers._sample_cgroup_cpu_metrics` 接入 `native_probe.cgroup_metrics`（含 Runman `/ct` 父级 `cpu.max` 兜底）。
  - `memory_guard._read_pressure` 接入 `native_probe.psi_snapshot` 加速宿主机与容器内存 PSI 读取。
  - `io_guard._parse_diskstats` 与 `_parse_io_stat` 接入 `native_probe.diskstats` 与 `native_probe.cgroup_metrics`，所有路径均保留 mock 感知与 100% Python 回退。

## Phase 3 扩展：`proc-sockets` 与 `host-metrics` Rust 原生探针及 Python 桥接（v1.8.33）

- **进程级 Socket FD 归属探针 (`rust/crates/proc-probe/src/lib.rs`, `rust/crates/narwhal-probe/src/main.rs`)**：在 `proc-probe` 新增 `std`-only、`#![forbid(unsafe_code)]` 的 `collect_proc_sockets` / `collect_proc_sockets_from`，单次读取 `/proc/<init_pid>/net/{tcp,tcp6,udp,udp6}` 并按 `max_fds` 有界扫描 `/proc/<pid>/fd/*` 归属 socket inode，接入 `narwhal-probe proc-sockets` 子命令与 Rust 单测。
- **宿主机指标采集 Crate (`rust/crates/host-metrics/`, `rust/Cargo.toml`, `rust/crates/narwhal-probe/`)**：新增 `std`-only、零外部依赖的 `host-metrics` crate，单次读取 `/proc/{meminfo,loadavg,uptime,stat,net/dev}` 并输出结构化 JSON，接入 `narwhal-probe host-metrics` 子命令与 Rust 单测。
- **Python 桥接与全量回退 (`client/host_metrics.py`, `client/native_probe.py`, `client/proc_scanner.py`, `client/agent.py`, `tests/test_native_probe.py`)**：新增 `native_probe.proc_sockets()`、`native_probe.host_metrics()` 与 `client/host_metrics.py`（`agent.collect_host_metrics` 向后兼容重导出），并在 `_collect_host_proc_socket_details` 与 `collect_host_metrics` 中接入原生探针加速及 mock/不可用时的 100% Python 回退路径，补充对应单测。

## Phase 3 扩展：`cgroup-probe` Rust Crate 与 `cpu_guard` 原生 PSI/stat 采样桥接（v1.8.32）

- **新增 Rust `std`-only Crate (`rust/crates/cgroup-probe/`)**：实现 `#![forbid(unsafe_code)]`、零外部依赖的 `psi-snapshot`（单次调用读取宿主机 `/proc/pressure/{cpu,memory,io}`、`/proc/stat` 与容器 `<cgroup>/{cpu,memory,io}.pressure`）与 `cgroup-metrics`（读取 `cpu.stat`、`cpu.max`、`memory.{current,max,stat}`、`io.stat`），并接入 `narwhal-probe` CLI 与 Rust 单测。
- **`cpu_guard` 无缝桥接 (`client/native_probe.py`, `client/cpu_guard.py`, `tests/test_native_probe.py`)**：`sample_host_cpu()`、`_host_psi()` 与 `_container_psi()` 在 `narwhal-probe` 可用且 `builtins.open` 未被 mock 时自动走原生探针，异常或不可用时透明回退纯 Python 路径，并新增单测覆盖。

## 修复 `narwhal-probe` POSIX 单测兼容与回退确定性（v1.8.31）

- **`client/proc_scanner.py` & `client/native_probe.py`**：调整 `_collect_host_proc_process_snapshot` 检查顺序，优先判断 `_has_mocked_proc_primitives`，避免在 `os.stat` 被单测 mock 时触发 `native_probe.is_available()`；同时 `probe_binary_path()` 改用 `os.path.abspath(__file__)` 避免 `Path.resolve()` 触发 `os.stat(..., follow_symlinks=...)`。
- **`tests/test_native_probe.py`**：在 `test_socket_security_consumes_native_probe_and_falls_back` 的回退分支显式 mock `builtins.open` 抛出 `FileNotFoundError`，消除 Linux 宿主机真实 `/proc/321/net` 存在时导致的非确定性。

## Rust 原生热路径探针 `narwhal-probe` 与渐进式混合架构落地（v1.8.30）

- **Rust `std`-only 工作区 (`rust/`)**：新增零外部依赖、`#![forbid(unsafe_code)]` 的 `narwhal-probe` Cargo workspace（`proc-probe`、`socket-sec`、`narwhal-probe`），提供 `proc-snapshot`（`/proc` 进程树 BFS 扫描与 stat/status 解析）、`socket-sec`（`/proc/<pid>/net/{tcp,tcp6,udp,udp6}` hex 解码与状态统计）及 `conntrack`（`/proc/net/nf_conntrack` 解析）子命令与单测。
- **Python 无缝桥接与回退 (`client/native_probe.py`, `client/proc_scanner.py`, `client/socket_collector.py`, `tests/test_native_probe.py`)**：在 POSIX 且可执行 `$APP_DIR/bin/narwhal-probe` 就绪时自动走原生探针（保留 Python 侧增量 CPU 计算、命令脱敏与 `tick_cache`），不可用或被单测 mock 时无缝回退至纯 Python 路径。
- **多架构静态编译、Server 分发与节点校验升级 (`.github/workflows/build-and-push-ghcr.yml`, `server/Dockerfile`, `server/app.py`, `scripts/install-client.sh`, `tests/test_managed_update_scripts.py`)**：CI 新增 `rust-probe` 任务交叉编译 `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` 静态二进制并生成 `SHA256SUMS`，打包进 Server 镜像 `/app/client_bins/`；Server 新增 HMAC 签名 `/api/v1/update/probe/sha256` 与 `/api/v1/update/probe/{arch}`；`install-client.sh update` 按 `TARGET_ARCH` 下载并校验 `SHA256SUMS`，失败时非致命回退纯 Python。

## Runman 连续资源过载自动重启（Watcher v1.8.29，Agent 最低版本 v1.8.28）

- 在 v1.8.27 模块化客户端结构上新增资源过载保护：CPU 或内存达到 90%、持续满 3600 秒、至少 5 次有效样本且最大间隔 900 秒后才触发。
- Server 绑定节点 node ID、Runman UUID 与实例代次；Agent 重读 inventory 和当前指标、串行锁定重启、复核精确 systemd unit 与 MainPID，并恢复读回原 `ct/io.max`。
- 动作记录为 `ops_resource_guard` 非滥用保护信号；服务端镜像显式包含策略模块，Agent 报告响应字段保持原样。
- 本地 Python 语法、前端 TypeScript 检查和 Vite 生产构建通过；GitHub Actions 的 Python 3.11/3.12 兼容检查、完整测试集、amd64/arm64 镜像烟测均通过。未部署生产节点。

## 运维中心「节点升级」交互重设计：版本下拉选择与一键全选（v1.8.27）

- **后端 (`server/operations_api.py`)**：`/api/v1/ops/upgrades` 返回 `server_revision` 与 `available_releases`（自动关联当前主控 `VERSION` + `NARWHAL_REVISION` 及历史发布记录）；`POST /api/v1/ops/upgrades` 在未显式传入 `revision` 且目标等于当前主控版本时自动填充 `NARWHAL_REVISION`。
- **前端 (`frontend/src/components/operations/OperationsView.tsx`)**：移除反直觉的「已发布的 main 提交 SHA」与版本号手工输入框，改为目标版本下拉菜单自动绑定对应 `main` SHA，并在节点列表上方新增「全选待升级」「全选全部」「清空选择」与实时已选计数。

## 修复 `runtime_drivers.py` Linux Runman `security_banner` 导入与代次字典同步（v1.8.26）

- 补充 `client/runtime_drivers.py` 中缺失的 `security_banner` 导入，修复 Linux `/proc` 校验路径下的 `NameError`。
- 将 `_runman_inventory_containers()` 中的 `_runman_instance_generations` 重置与更新改为原地 `.clear()` / `.update()`，确保与 `agent._runman_instance_generations` 共享同一字典引用。

## 客户端核心采集模块拆分与覆盖升级/回滚跨架构基建加固（v1.8.25）

- **需求背景**：
  1. 为后续 Rust 渐进式替换（Strangler Fig 路线）铺平道路，需先将 14,595 行单文件 `client/agent.py` 按职责拆分为内聚模块，同时保持现有 `agent.*` 导入、单测 mock 与命令行入口 100% 兼容。
  2. 原 `scripts/managed-client-update.sh` 存在硬编码 `*.py` 清单与回滚盲区（不备份/不恢复新拆分模块、原生二进制、`narwhal-monitor-client.service` 及更新器自身），且 `install-client.sh` / `update_archive.py` 缺少统一的 `uname -m` 架构归一化校验。
- **全链路落地与实现**：
  1. **阶段 1：Python 客户端核心热点模块化拆分 (`client/agent.py`, `client/proc_scanner.py`, `client/geoip_enricher.py`, `client/socket_collector.py`, `client/runtime_drivers.py`)**：
     - 将 `client/agent.py` 从 14,595 行精简至 9,282 行，拆出 `proc_scanner.py`（667 行，`/proc` 进程树与快照缓存）、`geoip_enricher.py`（550 行，MMDB 查询与 TTL 缓存）、`socket_collector.py`（2,527 行，连接安全、conntrack 与四维滥用评估）及 `runtime_drivers.py`（2,231 行，Podman/Incus/Docker/Runman 运行时发现与 cgroup/容器指标采集）。
     - `client/agent.py` 保留完整向后兼容重导出与 `client.*`/本地双路径导入回退，并向各拆分模块注册 `globals()` 引用，确保既有 `mock.patch.object(agent, ...)` 与 `spec_from_file_location` 加载用例 100% 兼容。
  2. **阶段 2：升级/回滚动态化与跨架构分发基建加固 (`scripts/managed-client-update.sh`, `scripts/install-client.sh`, `scripts/update_archive.py`, `tests/test_managed_update_scripts.py`)**：
     - `managed-client-update.sh` 将 `py_compile`、快照备份与 `restore()` 改为动态遍历 `client/*.py` 与可选 `client/bin/` 二进制，并记录 `installed-files.manifest` / `staged-files.manifest` 以在回滚时清理本次新增文件；同步快照与还原 `/etc/systemd/system/narwhal-monitor-client.service`（回滚后执行 `systemctl daemon-reload`）、`managed-client-update.sh` 与 `update_archive.py`。
     - `install-client.sh` 与 `update_archive.py` 新增 `normalize_arch`（`x86_64|amd64 -> amd64`，`aarch64|arm64 -> arm64`，未知架构明确报错退出），并在 `install-client.sh update` 中动态同步全部 `client/*.py`、可选 `client/bin/*` 与更新器脚本。
     - 新增 `tests/test_managed_update_scripts.py` 并更新 `tests/test_managed_upgrade.py`、`tests/test_socks_detector.py` 断言以覆盖动态发现、清单清理、`systemd` 单元回滚与架构归一化测试。

## Agent 单核 CPU 尖峰消除与 Incus/Runman 多容器争抢及 `/ct` 子 cgroup CPU 保护优化（v1.8.24）

- **需求背景**：
  1. 单核（1 vCPU）主机上 `narwhal-monitor-client` 存在周期性 ~56.8% CPU 尖峰，导致主机卡顿。
  2. 多容器（`incus` / `runman`）并发运行时各自占用落在 `/ct` 子 cgroup 且均配置为 `CPUQuotaPerSecUSec=1s`（单容器上限 100%），单容器未达 85% 持续 300s 阈值但合计打满单核主机引发卡死。
- **全链路落地与修复实现**：
  1. **Agent 采集性能与调度优化 (`client/agent.py`, `tests/test_agent_perf.py`)**：
     - 引入 `_collection_tick_scope()` 与 `_scan_host_proc_tree()`（`O(descendants)` BFS 与轻量 `_extract_proc_ppid`，每 256 个 PID 让出调度），单轮采集中 `/proc` 仅扫描一次并按 `init_pid` 缓存快照，复用至 `collect_top_cpu_process`、`collect_suspicious_processes` 与 `collect_panel_pairing_indicators`。
     - 跳过 `runman` 已有 `container_fs_available` 时的冗余 `df`、重复 `_sample_cgroup_cpu_metrics` 与重复 `_enrich_socket_ips_geoip`；新增 `_apply_low_priority_scheduling()`（`AGENT_NICE=10`）与容器循环 `AGENT_COLLECT_YIELD_SECONDS=0.02`。
     - 修复 `incus` 在 `_incus_stats` 报告 `cpu_percent > 0` 时跳过 cgroup `cpu.stat`/`cpu.max` 采样的问题，修复 `runman` `pid_start_ticks` 传递，支持 `/ct/cpu.max` 为 `max` 时回退读取父单元 `.service/cpu.max` 并受主机容量上限约束。
  2. **Incus/Runman 多容器争抢保护与快速限额 (`client/cpu_guard.py`, `tests/test_resource_protection.py`)**：
     - 新增 `_runman_effective_cpus_from_cgroup`，在 `/ct/cpu.max` 为 `max` 时回退读取父 unit `cpu.max`；支持 Incus 百分比配额（如 `50%`）解析。
     - 新增多容器主机争抢检测与按比例公平限额（`_target_limit`、`CPU_AUTO_LIMIT_MAX_SIMULTANEOUS`），将默认失控/争抢确认窗口缩短至 `180s`（`interval` 下限 `30.0s`），保留读回验证（`readback_confirmed`）、`reason_is_user_abuse: False` 与压力回落后自动恢复。

## 四维连接证据紧凑折叠卡片重构与单核节点 Runman 持续高 CPU 采样及自动限额修复（v1.8.23）

- **需求背景**：
  1. 用户反馈 `Socket / 代理连接四维判断依据` 告警卡片高度过高（默认展开 6 张纵向 IP 卡片与 4 张场景评估大卡片导致总高超 800px，且左侧连接状态拆解框存在大面积空白黑洞，来源网络去重标签重复渲染多次）。
  2. 用户反馈单核节点（如 `JINX` 1 vCPU）上 `runman` Rust 容器 CPU 异常占满 100% 持续 40 分钟未被监测到且未触发自动限制（需人工重启容器恢复）。
- **全链路落地与修复实现**：
  1. **四维判断依据卡片紧凑横条化与按需折叠重构 (`SocketAbuseEvidence.tsx`, `SecurityAlertSection.tsx`, `AlertHistoryView.tsx`, `ContainerDrawer.tsx`)**：
     - **四层紧凑架构（默认高度缩减 $>75\%$）**：顶栏单行汇总结论与代理对称度徽章；4 维核心指标采用 `grid-cols-1 sm:grid-cols-2 lg:grid-cols-4` 等高水平紧凑卡片（含 `tabular-nums` 核心数字、`h-1.5` 状态占比条与单行副指标），彻底消除左右高度失衡与空白黑洞；业务场景评估压缩为单行水平胶囊条（带颜色状态点、概率标签与首要倾向依据）。
     - **原生 `<details>` 按需披露与双列 IP 网格**：将入站/出站公网 IP 样本、脱敏代理进程启动命令及完整排查说明收纳进原生 `<details>` 折叠面板（`展开 IP 与诊断明细` / `收起明细`，兼顾键盘无障碍与 `Ctrl+F` 页内检索）；展开后 IP 列表采用 `md:grid-cols-2` 紧凑双列网格，并对 `source_networks` 按网络分类标签聚合去重（附 ASN 明细）。
     - **冗余提示整合**：当告警已携带四维判断依据且无独立深度快照时，将多段式保护说明折叠为单行提示条，并避免抽屉内重复渲染同一四维卡片。
  2. **Runman 容器 cgroup v2 / 宿主 `/proc` 增量 CPU 采样与单核节点自动 `cpu.max` 限额闭环 (`client/agent.py`, `client/cpu_guard.py`, `server/control_reconciliation.py`)**：
     - **Runman 多源增量 CPU 采样兜底**：新增 `_sample_cgroup_cpu_metrics` 按代次校验后的容器 cgroup 读取 `cpu.max`（提取 `quota_cpus`）与 `cpu.stat`（计算 `usage_usec` 跨周期增量 CPU%）；`_collect_host_proc_process_snapshot` 新增按 `(host_pid, start_ticks)` 追踪进程级 `(utime+stime)` 增量 CPU%，解决长周期进程（如 `xray`）瞬时满载被生命周期均值稀释及无 `ps -eo pcpu` 时的漏采问题；`collect_runman_report` 与 `collect_container` 统一汇总 API、cgroup 增量与 `top_cpu_process` 并正确透传 `cpu_pressure_percent`、`cpu_pressure_sample_available` 与 `cpu_effective_cpus`。
     - **单核节点（如 `JINX`）失控 CPU 压力确认与自动限额 (`cpu_guard.py`)**：新增 `_container_cpu_pressure_confirmed`，在单核主机饱和（`single_core_host_cpu_saturation`）、单容器占满主机 $\ge 75\%$ 容量、容器 cgroup CPU PSI 达标或主机高负载（`busy >= 95%` / `load_1m >= logical_cpus`）时确认 CPU 压力，解决单核机器单线程跑满 100% 但内核 `/proc/pressure/cpu` `some avg10 < 5%` 导致计数被清空的问题；支持在 `cpu_effective_cpus <= 0` 时自动回退至 `cpu.max` 或主机逻辑核数，跨短暂 `warming` 周期保留候选计数，连续 2 次采样即抓取 `top_process` 并产生 `warning` 观察告警，满 300s 失控窗口自动下发 Tier 1 `cpu.max`（如单核 `50000 100000`）并完整回填读回验证字段（`readback_confirmed`、`original_limit`、`active_limit`、`actual_limit`）。

## 经营分析初次进入自动同步补位、后台独立业务日志与会话凭证加固（v1.8.20）

- **需求背景**：
  - 用户反馈进入经营分析页面时默认不会自动同步，且此前上游快照停留于 03:18:00 UTC，要求排查服务端日志并确认原因。
- **全链路落地与功能实现**：
  1. **页面进入智能静默补位同步 (`CommerceView.tsx`)**：
     - 用户初次切换或打开「经营分析」面板时，组件自动评估当前快照时效；若快照未就绪、标记为陈旧或距上次同步超过 5 分钟（300 秒），前端自动在后台向 `/api/v1/commerce/sync` 派发异步同步请求，并无感轮询状态直至完成无缝更新，彻底消除「点进来默认不刷新」的体验割裂。
  2. **后台独立业务日志与诊断透明化 (`server/commerce.py`)**：
     - 引入专用 `logger = logging.getLogger("narwhal.commerce")`，对后台自动定时轮询任务的唤醒、各账号调度、耗时以及错误完整输出至标准容器日志，支持管理员随时通过 `podman logs` 进行精准排查与审计。
  3. **会话持久化与跨上下文 Binding 防御 (`server/commerce.py`)**：
     - 在快照持久化 SQL 更新时引入 `row.get("binding") or binding(conn, username)`，在 `_auto_sync_loop` 中同步拉取 `binding` 字段，确保无论后台异步工作线程是否处于活跃会话上下文中，均能绝对匹配并持久化上游快照。

## 经营分析全自动后台静默轮询同步与前端免刷新实时联动（v1.8.19）

- **需求背景**：
  - 用户询问经营分析页面的数据是否可以自动同步，避免每次都需要人工点击「同步经营数据」。
- **全链路落地与功能实现**：
  1. **后台自动定时轮询引擎缺省自启与健壮性加固 (`server/commerce.py`)**：
     - 用户在配置并保存个人 API Key 时，系统自动在 `commerce_notification_settings` 表中初始化缺省自动同步规则（`auto_sync=1`, 轮询间隔 5 分钟，开启订单与退款实时 TG 推送）。
     - 重构 `_auto_sync_loop` 调度查询为 `LEFT JOIN`，确保无论用户是否曾手动提交过设置表单，后台均能自动为所有已配置 API Key 的账号按设定间隔（3/5/10/15/30 分钟）自动拉取上游快照与最新流水。
  2. **前端页面免刷新静默联动与状态透出 (`CommerceView.tsx`)**：
     - 新增轻量级快照版本监听器（每 30 秒探测一次快照同步时间戳变更），一旦后台自动同步完成，前端各标签页（GMV走势、日度月度、风控名单、忠诚度等）均自动无感刷新，无需人工按 F5。
     - 在顶部操作栏清晰透出当前后台自动同步状态胶囊标签（如 `● 后台自动定时同步中 (5 分钟/次)`），并将手动按钮明确标为「立即手动同步」，让自动与手动并存且一目了然。

## 已删除容器违规隔离归档闭环与经营退款极速买退对冲校准（v1.8.18）

- **需求背景**：
  1. **隔离容器被用户删除导致恢复流程卡死**：部分容器在收到违规通知后，用户直接在控制台删除了容器。此时宿主机上原容器已不复存在，管理员在面板中点击「容器已重装：核验并归档旧隔离」或「复核并恢复原实例网络」时，因各运行时驱动严格检查目标容器存在性而抛错，导致状态始终卡在 `未能验证旧容器身份已被替换；隔离记录仍待管理员复核，未改动任何容器网络。`。
  2. **月度经营退款数字虚高与对冲校准**：上游账单中，买家频繁在 24 小时内（通常 5~10 分钟）进行极速买退换 IP（`escrow_in` 搭配 $\ge 80\%$ 金额的 `escrow_deduct`），旧版逻辑将所有 `escrow_deduct` 简单计为退款，导致退款数字被重复试用放大数倍，GMV 与净收益失真。
- **全链路落地与功能实现**：
  1. **跨运行时旧实例缺席证明与删除归档闭环 (`client/network_quarantine.py`, `client/agent.py`, `server/abuse_api.py`, `QuarantinePanel.tsx`)**：
     - **Incus 驱动**：`prove_replaced()` 与 `release()` 在容器 404 时遍历 `/1.0/instances?recursion=2`；若旧 `instance_id` 与容器名均不存在，确认已被用户销毁并返回 `'none'`，不再强制要求新容器存在。
     - **Podman 驱动**：在容器名 inspect 失败且 `inspect self.instance_id` 返回 `no such container` 时，安全确认为已删除，返回 `'none'`。
     - **Runman 驱动**：新增 `inventory()` 机制查询 `/v1/inventory`；当 `/v1/network-quarantine` 因容器销毁报错时，若库存中旧 `instance_id` 及 VM UUID 均已消失，安全确认为已删除，返回 `'none'`。
     - **服务端与 Agent 协议放宽**：回执支持 `container_deleted=true` 与 `current_instance_id=none`，自动将告警与隔离记录归档为 `replaced` 并置为 `resolved`，提示语更新为 `管理员复核确认旧实例及容器已被用户删除；旧隔离记录已归档`。
     - **前端交互**：按钮与弹窗文案更新为「容器已重装或已删除：核验并归档旧隔离」，解除了管理员卡死死锁。
  2. **卖家 Escrow 账本智能对冲分类与真实经营统计 (`server/commerce.py`)**：
     - 新增 `_classify_seller_escrow` 机制，精准配对 24 小时内的极速试用换 IP（`escrow_in` 与 `escrow_deduct` 差额），将洗牌试用从有效 GMV 和退款中剥离，仅保留真正的中途退款，彻底消除退款虚高。
     - 深度富化母鸡维度风控与买家重点关注列表，正确绑定历史交易记录与已购在期 VM。

## 经营分析与运营中台全面强化：自动同步、TG实时提醒、日报月报、异常退款风控、一键拉黑与忠诚度奖励（v1.8.17）

- **需求背景**：
  - 用户要求强化经营分析能力：
    1. 支持自动同步上游 API 接口，有新的买入订单或退款流水时秒级推送到 Telegram 机器人。
    2. 提供「每日经营分析」与「每月经营分析」看板与定期播报。
    3. 构建「异常退款服务器（母鸡）」与「异常退款用户」风控模型，输出「重点关注买家清单」。
    4. 将买家一键拉黑（Blacklist）功能集成到经营分析中，识别频繁买退用户并阻断。
    5. 构建买家忠诚度评估体系（根据使用在期时长给出徽章标记），并在后台提供一键奖励（添加可用时长操作）。
- **全链路落地与功能实现**：
  1. **后台自动同步与增量比对引擎 (`server/commerce.py`, `server/app.py`)**：
     - 新增 `commerce_notification_settings` 表与后台异步轮询调度器，支持自定义同步间隔（默认 5 分钟，可选 3/5/10/15/30 分钟）。
     - 采用 `commerce_notified_events` 增量指纹比对机制，首次配置静默引导历史事件，后续新产生买入、续费或退款流水时即时格式化并推送到绑定的 Telegram 机器人频道。
     - 支持设置每日播报时间（默认 08:00 UTC+8）自动推送日度经营小结（GMV、退款金额、净收入、母鸡在售率），并于每月 1 日推送全月收支与热销母鸡排行。
  2. **异常退款分析与重点关注清单 (`server/commerce.py`, `CommerceView.tsx`)**：
     - **母鸡维度**：计算各母鸡退款率，对退款率 $\ge 15\%$ 或短期连续退款节点进行标红预警，提供线路与 IP 可用性排查建议。
     - **买家维度**：识别购买后 24 小时内极速退款的试用/羊毛党、以及历史退款率 $> 50\%$ 的用户，自动生成「重点关注清单」。
  3. **上游原生黑名单拉黑集成 (`server/commerce.py`, `openapi.yaml`)**：
     - 对接上游 `POST /vms/{id}/block-user`、`GET /machines/blocked-users` 与 `DELETE /machines/blocked-users/{user_id}`。
     - 支持在重点关注清单中一键拉黑违规买家（关停其所有自动续费并禁止新购），并在黑名单专区支持一键解除拉黑。
  4. **用户忠诚度评估与一键赠送时长 (`server/commerce.py`, `CommerceView.tsx`)**：
     - 基于在期天数、续费次数及履约记录自动计算买家忠诚等级（💎 钻石老客 / 🥇 黄金老客 / 🥈 常规履约）。
     - 对接上游 `POST /vms/{id}/compensate` 接口，在前端提供一键赠送可用时长（1~365 天）弹窗，自动计算预估扣减的托管余额并完成延期。
  5. **经营分析 UI 现代化重构 (`frontend/src/components/commerce/CommerceView.tsx`)**：
     - 升级为多标签页架构：`[📊 概览与走势]`、`[📅 日度与月度经营]`、`[🚨 异常退款与重点关注]`、`[👑 用户忠诚与奖励]`、`[🚫 黑名单管理]`、`[⚙️ 同步与推送设置]`。
     - 包含近 30 日 GMV/净收柱状走势图、近 12 个月月度统计表、一键补偿与拉黑弹窗。

## Socket / 代理异常深度采集与四维证据面板美化重构（v1.8.16）

- **需求背景**：
  - 用户反馈当前 Socket 滥用四维卡片“留白过多、不够美观”，且针对异常用户（如通过 Cloudflare WARP/多出口中继接入 SOCKS5、出站多目标 Web 服务的真实场景）需要进一步丰富采集信息以供人工排查与准确判断。
- **全链路落地与视觉/诊断增强**：
  1. **深度采集增强与协议参数脱敏 (`client/agent.py`)**：
     - **代理进程参数采集 (`_socks_process_commands`)**：自动捕获并脱敏记录代理进程（如 `gost`、`danted`、`xray`）的完整启动命令、监听参数（`-L`）与上游转发链（`-F`），自动掩码密码、令牌与用户凭据。
     - **入站访问端口映射 (`local_ports`)**：记录每个入站公网 IP 具体访问了容器的哪些本地端口（验证多个 Cloudflare IP 是否确实访问同一个 SOCKS5 代理端口）。
     - **中继网络智能识别与来源去重 (`_classify_source_network`)**：将 `104.28.0.0/16`、`2a09:bac0::/29`（Cloudflare WARP 出口）、iCloud Private Relay 及主要 IDC/机房网络自动归类，估算独立来源网络数，避免将同一 WARP 用户的多出口 IP 误判为多人共享。
     - **业务场景可能性推断 (`_build_socket_investigation`)**：自动评估「个人自用代理（含 WARP 二级代理）」、「多设备共用 / 小规模共享」、「商业共享 / 机场出口」、「自动化程序 / 爬虫中转」四类场景的可能性与具体事实依据。
  2. **证据面板美观度与留白充实重构 (`SocketAbuseEvidence.tsx`, `types.ts`)**：
     - **维度 1（状态拆解）**：新增 ESTABLISHED vs TIME_WAIT vs SYN_SENT 状态分布彩色占比条与双向并发对称性分析卡片（一目了然确认是否为 TCP 代理一进一出转发）。
     - **维度 2（入站并发源）**：卡片列表化渲染，透出来源网络标签（WARP/中继）与访问的本地端口，并展示来源网络去重透视。
     - **维度 3（出站与进程）**：结构化展示出站目标组织（Tencent、Alibaba、Google 等）聚合与访问端口分布。
     - **维度 4（包速率）**：新增网络流量形态分析卡片、PPS 对称比与单包开销分析，彻底消除下半部分大面积空白。
     - **运营分析与场景推断区**：新增 4 项场景评估卡片（带高/中/低概率进度条）、脱敏后的代理进程启动命令与一键复制按钮、展开式运维排查建议。

## 业务入站准入真实建连 IP 严格过滤与用户邮箱定时自动拉取匹配加固（v1.8.15）

- **需求背景**：
  - 用户核实 `业务入站准入 9/10 IP` 面板中显示的 IP 是真实建立连接 IP 还是被扫描 IP，并要求 `用户邮箱` 支持定时自动拉取匹配。
- **根因诊断与全链路修复**：
  1. **入站准入严格仅确认真实 `ESTABLISHED` 建连 IP (`client/admission_guard.py`, `client/admission_policy.py`, `AdmissionStatus.tsx`)**：
     - **原问题根因**：旧版在 `Guard.decision()` 收到首包 SYN（`confirmed: False` 15秒观察期）时即调用 `nft.admit()` 将该 IP 写入 nftables `@sources4`/`@sources6` 集合（120秒超时），随后 `_refresh_sources()` 把内核集合中的残留 IP (`kernel - seen`) 直接回填并提升为 `confirmed: True`，导致仅发送 SYN 探测包或 Cloudflare 边缘探测未完成三次握手的 IP 也被计入 `活跃并发业务来源`。
     - **修复措施**：
       - `Guard.decision()` 仅对已确认（`confirmed: True`）的来源调用 `nft.admit()`，并在 `Guard.update()` 中仅向内核 `@sources4`/`@sources6` 同步 `confirmed` 来源。
       - `_refresh_sources()` 移除从 `kernel - seen` 提升 `confirmed: True` 的逻辑；只有容器 `/proc/<pid>/net/tcp[6]` 在实际业务 `LISTEN` 端口上观测到 `state == '01'` (`ESTABLISHED`) 的公网 IP 才会转正为 `confirmed: True`（并标记 `active_established`）。
       - 前端 `AdmissionStatus.tsx` 明确展示 `已建连活跃业务来源 (confirmed/limit)`，标注每个 IP 是 `已建连(ESTABLISHED)` 还是 `空闲保持(120s内)`，并将 15 秒观察期内的未完成握手 SYN 探测单独统计显示。
  2. **用户邮箱定时自动拉取与多源匹配闭环 (`server/buyer_mapping.py`, `server/app.py`, `server/operations_api.py`, `ContainerDrawer.tsx`)**：
     - **高频定时与新实例即时触发**：后台自动拉取周期从 15 分钟缩短为 **3 分钟 (`INTERVAL = 180s`)**；当检测到活跃 UUID 实例尚未完成上游映射时，后台循环在 **30 秒内**自动触发即时同步 (`needs_urgent_sync`)。
     - **同母机双运行时 (`incus`/`podman` + `runman`) 全部匹配**：修复 `buyer_mapping.apply()` 对同一母机同时上报 `incus` 与 `runman` 同一 VM UUID 时误判为冲突而拒绝匹配的问题（仅拒绝跨不同 `host_id` 的重复 UUID），解决 `[Oracle]Tokyo arm` 等节点实例显示 `上游实例未匹配` 的问题。
     - **Podman 容器 UUID 名称与短 ID 双向关联**：`operations_api._candidate_vm_ids` 同时按 `container_id` 与 UUID `container_name` 匹配 `buyer_targets` 与 `service_inventory`。
     - **持久化用户邮箱目录 (`buyer_user_directory`) 与同 `user_id` 自动回填**：针对上游 `/machines/{id}/vms` 接口仅返回 `user_id` + `user_name` 而不返回 `user_email` 的情况，新增 `buyer_user_directory(user_id -> user_email, user_name)` 持久化字典，自动从历史 `buyer_targets` 与 `backups/monitor*.db` 备份库提取回填 `user_id -> user_email` 映射，并在手工补充任一容器邮箱时自动关联至该 `user_id` 名下所有容器。

## Socket 滥用复核处置按钮（封禁 / 忽略 / 跳过本次）与采集 IP 国家·省份·运营商 (ISP/ASN) 归属匹配（v1.8.14）

- **需求背景**：
  - 用户要求在 `疑似 Socket / 代理连接滥用` 人工复核告警卡片上直接增加 **「封禁」**、**「忽略」**、**「跳过本次」** 三个快捷处置按钮。
  - 同时要求对采集到的入站与出站公网 IP 自动匹配并展示 **国家 · 省份/地区 · 运营商 (ISP/ASN)**。
  - 修复截图案例中 `runman` 容器四维判断卡片：① 状态拆解连接数与出站活跃数口径对齐；② 区分正常双端口（如 `80/443` CDN/Web 节点）高外部 IP 访问与真正的多端口/高 UDP P2P 扩散。
- **全链路落地实现**：
  1. **「封禁 / 忽略 / 跳过本次」快捷处置闭环 (`SecurityAlertSection.tsx`, `AlertHistoryView.tsx`, `server/app.py`, `client/agent.py`)**：
     - **封禁 (`freeze_container`)**：一键向节点下发容器挂起冻结指令（支持 `incus`、`podman`、`runman`，Agent 自动按运行时解析当前容器 `pid` 与 `instance_id` 执行 cgroup / runtime 挂起定格），并将告警状态更新为 `remediated`（已处理），已冻结容器不再重复触发 `socket_abuse_suspected`。
     - **忽略 (`allow_silent`)**：建立静音放行规则，持续忽略该容器的同类观察提醒（可在告警历史随时恢复提醒）。
     - **跳过本次 (`dismiss_once`)**：仅跳过本轮活动告警，后续风险特征变化时仍可再次提醒。
  2. **采集 IP 国家 · 省份/地区 · 运营商 (ISP/ASN) 自动富化 (`client/agent.py`, `SocketAbuseEvidence.tsx`)**：
     - `_collect_socket_security` 与 `_apply_host_conntrack_security` 同步采集入站 `inbound_top_ips` 与出站 `outbound_top_ips`（含总连接数、已建连数、`SYN_RECV` / `SYN_SENT` 数及目标端口）。
     - 新增 `_enrich_socket_ips_geoip` 与 `_format_geoip_badge`：结合本地 TTL 缓存、公网 IP 归属查询（`ipwho.is`）与 MaxMind 离线库回退，将采集到的入站/出站 Top 公网 IP 自动解析为 `国家·省份/地区 · 运营商 ASxxxx`（如 `中国·江苏省 · China Mobile AS9808`、`美国·California · Cloudflare, Inc. AS13335`）。
     - 前端 `SocketAbuseEvidence.tsx` 在维度 2（入站并发业务源）和维度 3（出站目标与进程画像）中直接渲染每个采集 IP 的连接明细与 **国家 · 省份 · 运营商 (ISP/ASN)** 徽章。
  3. **四维指标口径对齐与 P2P 散度规则收敛 (`client/agent.py`)**：
     - `collect_runman_report` 在合并 `host_conntrack` 后重新执行 GeoIP 富化与 `_evaluate_socket_abuse`，并自动对齐 `tcp_established` 与 `total_sockets` 下界，消除状态拆解 `ESTABLISHED 4` 与出站活跃 `191` 不一致的问题。
     - 收敛 `p2p_or_outbound_fanout_abuse` 判定条件：要求 `outbound_unique_ips >= 120` 且同时满足 `udp_sockets >= 80` 或 `outbound_unique_ports >= 30` 或 `outbound_unique_ips >= 300`，避免仅访问 2 个 Web/CDN 端口（80/443）的正常代理或爬虫被误判为 P2P 扩散。

## Socket / SOCKS 连接滥用四维检测与判断依据引擎（v1.8.13 · 人工核验观察模式）

- **需求背景**：
  - 单纯的 `socket 总数`（如 `ops_policy_signal`: `socket 总数 2030，提醒门槛 500`）混杂了 `TIME_WAIT` 短连接回收堆积与外部被动扫描 `SYN_RECV`，不能直接据此判定滥用。
  - 用户要求按四维逻辑部署 Socket / SOCKS 滥用检测，在出现异常或高连接提醒时输出详细的**四维判断依据**，先由人工核对真实案例是否准确，后续再开启自动化处置。
- **全链路落地实现**：
  1. **底层 `/proc/<pid>/net` 证据增强 (`client/agent.py`: `_collect_socket_security`)**：
     - 新增 `syn_sent_count`、`outbound_syn_sent_unique_ips`（主动向外发起握手未完成的目标 IP 数）、`outbound_top_ports` 与 `sensitive_outbound_ports`（針對 `22/SSH, 23/Telnet, 25/SMTP, 445/SMB, 465/SMTPS, 587/SMTP-Sub, 1433/MSSQL, 3306/MySQL, 3389/RDP, 5432/PostgreSQL, 6379/Redis, 6667/IRC` 的连接数、活跃数、`SYN_SENT` 数与独立 IP 散度统计）。
  2. **四维交叉分析与分类判决引擎 (`client/agent.py`: `_evaluate_socket_abuse`)**：
     - 输出四大结构化维度（`dimensions`）与详细判断依据（`judgment_basis` / `compact_basis_text`）：
       - **① 连接状态拆解 (`state_breakdown`)**：区分 `ESTABLISHED` 真实活跃连接、`TIME_WAIT` 短连接等待内核回收占比、`SYN_SENT` 主动向外扫描与 `SYN_RECV` 外部入站探测。
       - **② 入站并发业务源 (`inbound_fanout`)**：聚焦 `inbound_established_unique_ips`（已排除仅 SYN 探测的扫描 IP）、入站活跃连接数、Top 来源 IP 与 SOCKS5 协议/认证状态。
       - **③ 出站目标与进程画像 (`outbound_profile`)**：分析外部目标 IP/端口散度、高危敏感端口命中明细及容器内主通信进程（`process/PID`）。
       - **④ 包速率与带宽特征 (`traffic_profile`)**：结合 `tx_pps` / `rx_pps` 与出站平均包长（`avg_tx_packet_size`）区分正常大包流媒体转发与高频小包扫描/泛洪。
     - 自动识别四大滥用形态（命中时产生 `socket_abuse_suspected` 观察告警，设置 `protection_only=True`、`auto_stop_eligible=False`，不自动停机或封禁）：
       - `outbound_scan_bruteforce`（对外端口扫描 / 敏感端口爆破）
       - `shared_proxy_socks_abuse`（多人共享 SOCKS / 代理节点滥用）
       - `p2p_or_outbound_fanout_abuse`（高散度出站连接 / 疑似 P2P 扩散）
       - `high_socket_packet_flood`（高连接伴随高频小包泛洪）
     - 对高 Socket 但未命中滥用特征的实例（如 `TIME_WAIT` 占比高、入站已建连仅 1~5 个 IP），明确给出 `倾向非滥用 · 正常业务/连接回收堆积`（`benign_high_sockets`）结论与具体排除理由。
  3. **服务端运维信号与连接告警证据注入 (`server/operations.py`, `server/connection_policy.py`, `server/app.py`, `server/buyer_notifications.py`)**：
     - `ops_policy_signal`（`实例使用情况超出提醒范围`）、`container_connection_count`、`socks_inbound_fanout`、`inbound_ip_fanout`、`outbound_fanout`、`outbound_sensitive_ports` 及 `socket_abuse_suspected` 全面附带 `socket_abuse` 四维证据，并在提醒文案中直接展示 `【四维判断依据】`。
     - `socket_abuse_suspected` 纳入自动触发有界深度取证（`queue_connection_alert_deep_samples`）及 `PROTECTION_ONLY_ALERT_TYPES`。
  4. **前端「Socket / 代理连接四维判断依据」可视化卡片 (`SocketAbuseEvidence.tsx`, `AlertHistoryView.tsx`, `SecurityAlertSection.tsx`, `ContainerDrawer.tsx`)**：
     - 在告警历史、仪表盘实时安全告警以及容器详情抽屉中直接渲染四维判断依据卡片，清晰展示结论标签、命中规则说明及 4 个维度的风险等级与核心指标药丸。

## 容器真实业务并发 IP 限制 · 业务端口聚焦与抗公网扫描 DoS 架构（v1.8.12）

- **需求背景**：
  - 用户提出深度架构诉求：“10IP入栈如果是扫描不是真实业务如何界定，我希望限制容器真实业务的并发IP，而不是被几十个IP的入栈扫描就限制”。
  - 若单纯统计首包 SYN，公网全网扫描器（如 Censys、Shodan、ZoomEye、Masscan）的随机探测包将迅速耗尽 10 个入站名额，导致合法业务用户被拒绝（扫描引发的 DoS）。
- **全链路落地与深度架构加固**：
  1. **业务监听端口动态聚焦 (`client/admission_linux.py` / `client/admission_observe.py`)**：
     - `observe.sockets(pid)` 在无感知兼容原有调用解包前提下，精确提取容器内实际处于 `LISTEN` 状态的端口列表（`listening_ports`）。
     - nftables 准入表底层新增内核快速旁路规则：`incoming meta l4proto tcp tcp dport != { listening_ports } return`。
     - **防扫描效果**：针对未开放业务端口的公网随机扫描（扫 22, 80, 443, 3389, 8080 等非业务端口），在内核态直接 return 绕过准入队列，**零入队、零占位、100% 免疫非业务端口扫描**。
  2. **基于 ESTABLISHED 真实会话的状态占位 (`client/admission_policy.py`)**：
     - 引入会话确认（`confirmed`）与试用期隔离机制（`PROBATION_GAP = 15s`）：
     - 只有在容器业务监听端口上**成功完成 TCP 三次握手进入 `ESTABLISHED` 状态**的来源 IP（通过内核 `/proc/<pid>/net/tcp` 提取的 `inbound` 验证），才被确认为**真实业务并发来源（Confirmed Business Source）**。
     - 针对业务端口的单向 SYN 探针、半开扫描（`SYN_RECV`）或握手后立即断开的探测探针，因未形成持续业务会话，在 15 秒试用期后自动被清理，**绝不占用持续业务并发配额**。
  3. **并发业务容量判决与精准拦截 (`client/admission_guard.py`)**：
     - 准入决策以 **“当前活跃已确认业务并发 IP”** 为判断基准（`confirmed_count < source_limit`）。
     - 当且仅当容器内部确实存在 $\ge 10$ 个不同的真实业务客户端同时保持活跃连接时，第 11 个新来源才会被拦截并触发 `inbound_source_blocked` 告警。
  4. **前端状态面板与文案精准回显 (`frontend/src/components/container/AdmissionStatus.tsx`)**：
     - 回显文案优化为 `业务入站准入 ${confirmedCount}/${sourceLimit} IP`。
     - 明确提示“已启用业务监听端口聚焦与真实已建立会话识别，公网扫描不消耗配额。超过上限的新来源连接已被自动阻断。”
  5. **全量验证保障**：
     - 新增非业务端口 50 次并发扫描零占位测试、未建立会话探针 15s 自动淘汰测试及真实 10 并发业务拦截测试。
     - 993 项单元与集成测试全部通过；13 项 Playwright E2E UI 脚本全部通过。

## 单容器多 IP 入站限制防护 · 默认 10 IP 阈值、超限阻断与告警（v1.8.11）

- **需求背景**：
  - 用户提出容器网络安全管控需求：“目前没有限制单容器多 IP 入站的能力，开发一下默认限制单容器 10 IP 入站，超过的阻断新连接并警告”。
- **架构设计与全链路落地**：
  1. **入站准入策略引擎与活跃来源滑动窗口 (`client/admission_policy.py`)**：
     - 新增 `DEFAULT_SOURCE_LIMIT = 10` 与 `source_limit_from_env()`，支持通过环境变量 `SECURITY_ADMISSION_SOURCE_LIMIT` 灵活配置（设为 0 时平滑回退为仅观察模式）。
     - 重构 `admit_source(src, now)`：维护容器当前活跃来源 IP 集合（容量上限 10）。
     - 超出 10 IP 的新增来源首包被严格判定为不放行（`accepted = False`），并计入 `blocked` 来源明细（包含 `first_seen`, `last_seen`, `packets`），递增 `blocked_packets` 计数器。
     - **智能空闲过期（Sliding Window Idle Expiry）**：活跃来源在 120 秒无流量交互后自动释放名额，新来源可平滑接替。
  2. **Linux 内核级双通道高效阻断与状态保护 (`client/admission_linux.py`)**：
     - 在 nftables 准入表内定义动态 set：`sources4` 与 `sources6`，配置 `timeout 120s; size 256;`。
     - **已有连接零损耗放行**：首条规则 `incoming ct state != new return` 确保已有合法连接、双向回包完全不受影响，不产生任何连接断开。
     - **内核快速通道更新**：`incoming ip saddr @sources4 update @sources4 { ip saddr timeout 120s }` 命中活跃集合自动在内核态续期 120s 快速通行。
     - **未知新流队列判决**：`incoming ct state new queue num {queue} bypass` 将未知新连接送入用户态 NFQUEUE 判定；若用户态服务重启使用 `bypass` 避免容器失联。
  3. **守卫判决与安全告警触发 (`client/admission_guard.py`)**：
     - `Guard` 初始化加载 `self.source_limit`（默认 10）。
     - NFQUEUE 回调中，对新入站流调用 `state.admit_source(src, now)`：超限直接 `return False`（内核直接丢弃该 SYN 包！），合法新流则同步写入 nftables 动态集合。
     - `alerts(container)`：当检测到 `source_limit_enforced` 为真且近 2 分钟存在有效阻断来源时，自动触发 `inbound_source_blocked` 级别为 `warning` 的告警，附带上限阈值、阻断来源数与被拦截 IP 样本。
  4. **服务端告警标准化与买家面板通知优化 (`server/admission_api.py` / `server/buyer_content.py`)**：
     - 告警标题格式化为 `单容器入站已达 10 IP 上限并阻断新连接`，提示已有活跃连接保持，空闲 120 秒自动释放。
     - 买家端友好说明超限阻断原因与合规建议，避免客户误解。
  5. **前端交互与状态面板重构 (`frontend/src/components/container/AdmissionStatus.tsx`)**：
     - 区分现代多 IP 限制（`isModernEnforced`）与历史旧版：状态栏清晰回显 `入站准入 ${sources.length}/${sourceLimit} IP`，并在超限阻断时高亮呈现 `已拦截 ${blocked.length} 个超限来源`。
     - 展开视图中以 Bento 双列网格清晰展示当前活跃入站来源列表（附首次观测时间）及近两分钟超限阻断来源列表（附拦截数据包数）。
  6. **全量验证保障**：
     - 补充针对 10-IP 限制、第 11 个来源拦截、重复探测计数、已有来源保持与 120s 空闲过期的全套单元测试。
     - 991 个单元测试全部通过（0 失败）；13 个 Playwright UI 端到端回归脚本全部通过。
