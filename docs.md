# `gpt-share-scout` 系统架构文档

## 1. 项目定位与边界

本系统是一套低成本、高吞吐、按需运行的全网公开 HTTPS 域名发现、清洗与目标识别流水线，按职责拆分为两个完全解耦的交付层：

| 层次 | 入口与运行环境 | 职责边界 | 当前状态 | 
| ----- | ----- | ----- | ----- | 
| **云端基础设施层（阶段 1～3）** | `cmd/harvester`（Linux 静态二进制，GitHub Actions） | 纯基础设施级 ETL：CZDS Zone 清洗、Static CT 证书提取、跨分片去重与公网 DNS 探活；**绝不包含业务指纹或业务 HTTP 请求** | 已实现并闭环验证 | 
| **边缘业务探测层（阶段 4）** | `cmd/prober`（Windows 静态二进制，本地桌面端） | 拉取云端交付包，执行低侵入、防风控的 5 步 HTTPS 探测，识别 `jurieo/gpt-share-server` 目标服务并导出名单 | 待开发（下一步重点） | 

### 核心技术选型原则

* **数据源组合**：以 ICANN CZDS 权威已注册主域为白名单，与三大主干 Static CT 日志（Google、Let's Encrypt、Geomys）求交集，在发起任何 DNS/HTTP 探测前提前剔除过期、注销与停靠域名。

* **按需批处理架构**：放弃常驻单机监控，将高带宽与高计算阶段放到 GitHub Actions 按需执行、跑完即焚；边缘探测放到本地 Windows 环境以避开机房 IP 拦截与低配 VPS 瓶颈。

* **Go + 外部 DuckDB CLI（零 CGo）**：网络流式处理、二进制协议解析与高并发探测由 Go（`go 1.23+`）实现；亿级数据的过滤、关联与全局去重通过外部 DuckDB CLI 执行内嵌 `.sql` 完成 Out-of-Core 磁盘外排序，避免 OOM 并保持纯静态交叉编译能力。

* **纯 GitHub Release 中转**：放弃 Actions Artifact（绕过 500 MB 免费限额与 `.zip` 二次封装开销），所有中间产物与最终交付包统一通过 `batch-<RUN_ID>` Release 流转，收尾自动清理临时附件。

## 2. 系统全景与数据契约

```
[阶段 1: prepare-zones (GitHub Actions 单容器)]
  CZDS 授权 Zone 流 + Chrome v3 log_list.json
    ──► DuckDB 剔除停靠域与 xn-- ──► zones.parquet + shards_matrix
                                             │
                                             ▼
[阶段 2: scan-shards (GitHub Actions Matrix，最大 6 并行)]
  各 Static CT 分片 /checkpoint + tile/data/...
    ──► 二分定位窗口 ──► 逐 Tile 过滤 ──► DuckDB 关联 zones.parquet ──► shard_<name>.jsonl.zst
                                                                                │
                                                                                ▼
[阶段 3: finalize (GitHub Actions 单容器)]
  全部 shard_*.jsonl.zst
    ──► DuckDB 全局去重 ──► 流式高并发公网 DNS 探活 ──► harvest_<run_id>.jsonl.zst（正式发布）
                                                                                │
                                                                                ▼
[阶段 4: prober (Windows 边缘端，待开发)]
  拉取 harvest_<run_id>.jsonl.zst
    ──► 会话级 DNS Pinning + 5 步 HTTPS 状态机 ──► 本地 SQLite (WAL) ──► JSONL / CSV 目标名单

```

### 阶段间核心数据契约

| 产物 | 生产阶段 | 消费阶段 | 预估体积 | 契约约束 | 
| ----- | ----- | ----- | ----- | ----- | 
| `zones.parquet` | 阶段 1 | 阶段 2 | 900 MB ～ 1.1 GB | Parquet + Zstd，含已清洗注册主域及完整读取的 `covered_tlds` 集合 | 
| `shards_matrix` | 阶段 1 | 阶段 2 | 单行 JSON | 输出至 `GITHUB_OUTPUT`，字段为 `name`（文件安全标识）、`operator`、`monitoring_url` | 
| `shard_<name>.jsonl.zst` | 阶段 2 | 阶段 3 | 50 MB ～ 400 MB / 分片 | 分片内按 `hostname` 去重的存活候选，阶段 3 收尾后删除 | 
| `harvest_<run_id>.jsonl.zst` | 阶段 3 | 阶段 4 | 500 MB ～ 1.4 GB | 稳定低于 GitHub Release 2 GiB 上限；仅保留 `hostname`、`origin`、`ct_evidence`（**不固化 IP**，防止 TTL 过期） | 

## 3. 云端清洗层设计（阶段 1～3，`cmd/harvester`，已实现）

### 3.1 阶段 1：`prepare-zones`

* **做什么**：拉取授权 CZDS Zone 文件并清洗为 `zones.parquet`，同时筛选活跃 Static CT 分片列表。

* **怎么做与关键约束**：

  * **凭证优先级**：`CZDS_TOKEN` 环境变量 → `--czds-token-file` → 本地 `./czds.token` / `./czds.tonke` → `CZDS_USERNAME` + `CZDS_PASSWORD` 换取 Token（严禁打印或持久化凭证）。

  * **流式零落盘解析**：拉取链接列表后直接流式 `GET` + `gzip` 解压（严禁逐个 `HEAD`），大体积 Zone 不设总时长硬超时，行缓冲扩容至 `1 MiB` 兼容长 `DNSKEY`/`RRSIG` 记录。

  * **Out-of-Core 清洗**：解析结果直接流式写入临时文件，由 `internal/zones/sql/zones.sql` 过滤 `xn--` 与停靠平台 NS 并导出 `zones.parquet`；仅完整无错读完的 TLD 写入 `covered_tlds`，未覆盖后缀（如 `.ai`、`.io`、`.me`、`.cc`）走后续配额规则。

  * **分片筛选**：严格按 Chrome v3 Schema 读取 `operators[].tiled_logs`（禁止回退传统 RFC 6962 `logs[]`），筛选 Google、Let's Encrypt、Geomys 中 `usable` 且时间窗口相交的分片。

### 3.2 阶段 2：`scan-shard`

* **做什么**：扫描单个 Static CT 分片，提取有效域名并与 `zones.parquet` 求交集。

* **怎么做与关键约束**：

  * **纯 Static CT 协议**：仅访问 `monitoring_url`，按 C2SP `tlog-tiles` Base-1000 分层路径拉取数据 Tile（严格校验 HTTP `200` + `application/octet-stream`），按 C2SP `static-ct-api` `TileLeaf` 规范流式解析。

  * **窗口定位与三步裁剪**：通过二分查找定位回溯起始 Tile（常规 200 天，Let's Encrypt 90 天）；逐 Tile 即时释放内存，依次剔除过期证书、预证书（`entry_type == 1` 或含 Poison OID）及公有云/CDN 默认分配后缀（泛域名剥离前导 `*.`）。

  * **动态交集与配额**：由 `internal/ct/sql/intersect_zones.sql` 完成关联——已覆盖 TLD 要求 `eTLD+1` 精确命中 `zones.parquet`，未覆盖 TLD 按主域限最多保留 20 个子域，分片内去重输出。

### 3.3 阶段 3：`finalize`

* **做什么**：跨分片全局去重并执行公网 DNS 存活探活，发布最终交付包。

* **怎么做与关键约束**：

  * **Out-of-Core 去重**：通过 `cmd/harvester/sql/finalize.sql` 对全部 `shard_*.jsonl.zst` 按 `hostname` 全局去重并落盘临时文件，Go 流式分批读取（禁止全量读入内存）。

  * **公网探活策略**：使用 `miekg/dns` 负载均衡查询可配置上游 DNS（默认 `1.1.1.1`、`8.8.8.8`、`9.9.9.9`）；采用 IPv4 优先（`A` 无有效结果再查 `AAAA`），通过 `net/netip` 严格拒绝私网、回环、CGNAT、链路本地、保留与多播地址。

  * **死主域缓存边界**：仅当 `eTLD+1` 主域自身（`host == apex`）返回 `NXDOMAIN` 时才标记为死主域，子域 `NXDOMAIN` 绝不拉黑同主域下其他兄弟子域。

## 4. 边缘探测层设计（阶段 4，`cmd/prober`，待开发）

阶段 4 独立消费 `harvest_<run_id>.jsonl.zst`，核心目标是高吞吐、低误报、避风控并适配 Windows 桌面网络栈。

### 4.1 传输与防风控机制（`internal/probe`）

* **会话级 DNS Pinning**：使用独立上游 DNS（不读系统 `resolv.conf`），单站点会话内维护 `hostname → []netip.Addr` 映射；允许同 `eTLD+1` 跨子域重定向，阻断跨主域跳转与私网 DNS 重绑定。单连接超时 `1.5s`，单请求超时 `4s`。

* **并发与限流**：全局并发默认 `256`（Windows 可调至 `512`），普通单 IP 限 `2` 并发；命中 Cloudflare / Fastly / AWS CloudFront 共享网段时豁免单 IP 限流。

* **泛解析抑制与极速截断**：非目标泛解析主域拉黑 `900s`（WAF 挑战页绝不触发拉黑）；非挑战页且非 JSON 响应读满 `4 KiB` 即刻关闭流；正常响应上限 `512 KiB`，白名单保留响应头（不存 `Set-Cookie`）。

### 4.2 五步递进识别状态机（`internal/evaluate`）

规则基线：`gpt-share-20261104115846-v3`（所有 JSON 解析需防重复键）。

| 步骤 | 请求路径 | 核心判定逻辑 | 熔断 / 流转行为 | 
| ----- | ----- | ----- | ----- | 
| **1** | `GET /frontend-api/getConfig` | 校验 `code == 1`、`backendVersion`（14 位时间戳）并提取注册/支付配置 | 非 WAF、非 JSON 且前 4 KiB 不含 `gpt`/`share`/`laike` 时立即熔断为 `Unknown` | 
| **2** | `GET /frontend-api/getLoginConfig` | 补充登录/注册配置，或绕过单路径拦截 | 继续向下校验 | 
| **3** | `GET /list.js` 与 `/laike/index.html` | 静态文件精确大小与 SHA-256 哈希匹配（`/list.js`: 44,264 B, `ec022d83...`；`/laike/index.html`: 1,266 B, `76bd767c...`） | 强特征确认 | 
| **4** | `GET /frontend-api/getOfficialStatus` | 同时包含 `claudeStatus`、`claudeCodeStatus`、`chatgptStatus`、`grokStatus` 且取值为标准状态枚举 | 辅助特征确认 | 
| **5** | `GET /frontend-api/getSubType` | 核验公开套餐（`Available`）或识别未登录标准信封（`code == -1`） | 输出最终评估结论 | 

### 4.3 结论存储与 Windows 适配（`internal/store`）

* **存储分级**：`PublicPurchaseCandidate`、`NeedsReview`、`Blocked` 写入纯 Go SQLite（`modernc.org/sqlite`，WAL 模式）；`Unknown` 绝不落库。

* **Windows 专项要求**：瞬态重试队列（最多 3 次指数退避，尊重 `Retry-After`）需覆盖 `WSAENOBUFS` 错误；所有文件、解压器与 SQLite 句柄显式关闭，捕获 `SIGINT`/`SIGTERM` 安全提交 WAL 事务。

## 5. 仓库结构、CI/CD 与工程红线

### 5.1 仓库结构映射

```
gpt-share-scout/
├── cmd/
│   ├── harvester/                  # [已实现] 阶段 1~3 入口及 finalize.sql
│   └── prober/                     # [待开发] 阶段 4 Windows 边缘探针入口
├── internal/
│   ├── model/                      # [已实现] Candidate、CtEvidence 及流式 .jsonl.zst 读写
│   ├── zones/                      # [已实现] CZDS 下载清洗、Chrome v3 log_list 与 zones.sql
│   ├── ct/                         # [已实现] Static CT 解析与 intersect_zones.sql
│   ├── dns/                        # [已实现] 高并发公网 DNS 探活与死主域缓存
│   ├── probe/                      # [待开发] 会话级 DNS Pinning、CDN 豁免与 HTTP 传输
│   ├── evaluate/                   # [待开发] 5 步识别状态机与规则基线
│   └── store/                      # [待开发] 纯 Go SQLite 存储、重试队列与导出
├── scripts/e2e_local.sh            # [已实现] 本地离线全链路仿真脚本
├── testdata/                       # [已实现] 确定性 Zone 与 C2SP Tile 测试夹具
├── .github/workflows/              # release.yml（构包发版）与 harvest.yml（零编译普查）
├── AGENTS.md                       # 开发规范、编码红线与本地校验约定
└── Makefile                        # 统一质量门禁（make verify）

```

### 5.2 CI/CD 与质量门禁

* **编译与运行分离**：具体流水线配置直接以 `.github/workflows/release.yml` 与 `.github/workflows/harvest.yml` 为准。打 `v*` Tag 时触发门禁并编译发布静态二进制；手动触发普查时**零 checkout、零 Go 编译、零 Artifact**，直接下载预编译二进制并带抖动重试上传分片至 `batch-<RUN_ID>` Release。

* **四条不可违背的编码红线**（详见 `AGENTS.md`，由 `make verify` 强制校验）：

  1. **Context 贯穿**：所有网络请求与外部进程调用首个参数必须为 `ctx context.Context` 并显式控制超时。

  2. **零错误吞没与零句柄泄漏**：禁止丢弃 `error`，所有响应体、流与文件句柄必须显式关闭。

  3. **禁用默认 HTTP 客户端**：统一使用带自定义 Dial、TLS 与响应头超时的 `http.Client`。

  4. **全链路 Out-of-Core 与跨环境洁净**：大数据处理禁止全量载入 Go 内存；调用 DuckDB 子进程剔除 `CODEX_CI`；代码与脚本不硬编码 `.local/` 路径。

* **本地验收入口**：提交前运行 `make verify`（格式化、静态检查、竞态单测与静态构建）与 `bash scripts/e2e_local.sh`（离线全链路仿真）。