# `gpt-share-scout` 系统架构文档

## 1. 项目定位与边界

本系统是一套低成本、高吞吐、按需运行的全网公开 HTTPS 域名发现、清洗与目标识别流水线，按职责拆分为两个完全解耦的交付层：

| 层次 | 入口与运行环境 | 职责边界 | 当前状态 | 
| ----- | ----- | ----- | ----- | 
| **云端基础设施层（阶段 1～3）** | `cmd/harvester`（Linux 静态二进制，GitHub Actions） | 纯基础设施级 ETL：CZDS Zone 清洗（Binary Fuse Filter）、Static CT 证书提取与按 Apex 16 路并行流式去重直出；**绝不包含业务指纹或业务 HTTP 请求** | 已在 GitHub Actions 生产闭环（v0.9.6） | 
| **云端/边缘探测与聚类层（阶段 4）** | `cmd/prober`（Linux / Windows 静态二进制，云端 Actions + 本地 Web UI） | 流式解密拉取交付包，执行低侵入六步 HTTPS 探测、五态模型落库、同后端并查集聚类与精选 Pro 车清单导出 | 已在云端与本地双模生产闭环（v0.9.6） | 

### 核心技术选型原则

* **数据源组合**：以 ICANN CZDS 权威已注册主域为白名单，与三大主干 Static CT 日志（Google、Let's Encrypt、Geomys）求交集，在发起任何 DNS/HTTP 探测前提前剔除过期、注销与停靠域名。

* **按需批处理架构**：放弃常驻单机监控，将高带宽与高计算阶段放到 GitHub Actions 按需执行、跑完即焚；边缘探测放到本地 Windows 环境以避开机房 IP 拦截与低配 VPS 瓶颈。

* **Go + 外部 DuckDB CLI（零 CGo）**：网络流式处理、二进制协议解析与高并发探测由 Go（`go 1.23`）实现；亿级数据的过滤、关联与全局去重通过外部 DuckDB CLI 执行内嵌 `.sql` 完成 Out-of-Core 磁盘外排序，避免 OOM 并保持纯静态交叉编译能力。

* **纯 GitHub Release 中转**：放弃 Actions Artifact（绕过 500 MB 免费限额与 `.zip` 二次封装开销），所有中间产物与最终交付包统一通过 `batch-<RUN_ID>` Release 流转，收尾自动清理临时附件。

## 2. 系统全景与数据契约

```
[阶段 1: prepare-zones (GitHub Actions 单容器)]
  CZDS 授权 Zone 流 + Chrome v3 log_list.json
    ──► DuckDB 剔除停靠域与 xn-- ──► zones.parquet + shards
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
[阶段 4: prober (Windows 边缘端)]
  拉取 harvest_<run_id>.jsonl.zst
    ──► 会话级 DNS Pinning + v4 五步状态机（五态判定） ──► 本地 SQLite (WAL) ──► JSONL / CSV 导出

```

### 阶段间核心数据契约

| 产物 | 生产阶段 | 消费阶段 | 预估体积 | 契约约束 | 
| ----- | ----- | ----- | ----- | ----- | 
| `zones.parquet` | 阶段 1 | 阶段 2 | 900 MB ～ 1.1 GB | Parquet + Zstd，含已清洗注册主域及完整读取的 `covered_tlds` 集合 | 
| `shards` | 阶段 1 | 阶段 2 | 单行 JSON | 输出至 `GITHUB_OUTPUT`，字段为 `name`（文件安全标识）、`operator`、`monitoring_url` | 
| `shard_<name>.jsonl.zst` | 阶段 2 | 阶段 3 | 50 MB ～ 400 MB / 分片 | 分片内按 `hostname` 去重的存活候选，阶段 3 收尾后删除 | 
| `harvest_<run_id>.jsonl.zst` | 阶段 3 | 阶段 4 | 500 MB ～ 1.4 GB | 稳定低于 GitHub Release 2 GiB 上限；仅保留 `hostname`、`origin`、`ct_evidence`（**不固化 IP**，防止 TTL 过期） | 

## 3. 云端清洗层设计（阶段 1～3，`cmd/harvester`，已实现）

### 3.1 阶段 1：`prepare-zones`

* **做什么**：拉取授权 CZDS Zone 文件并清洗为 `zones.parquet`，同时筛选活跃 Static CT 分片列表。

* **怎么做与关键约束**：

  * **凭证优先级**：`CZDS_TOKEN` 环境变量 → `--czds-token-file` → 本地 `./czds.token` / `./czds.tonke` → `CZDS_USERNAME` + `CZDS_PASSWORD` 向 `https://account-api.icann.org/api/authenticate` 换取 Token（兼容 `accessToken` 驼峰字段，严禁打印或持久化凭证）。

  * **流式零落盘解析**：拉取链接列表后直接流式 `GET` + `gzip` 解压（严禁逐个 `HEAD`），大体积 Zone 不设总时长硬超时，行缓冲扩容至 `1 MiB` 兼容长 `DNSKEY`/`RRSIG` 记录；支持 `--max-zones` 与 `--max-lines-per-zone` 有限验证。

  * **Out-of-Core 清洗**：解析结果直接流式写入临时文件，由 `internal/zones/sql/zones.sql` 过滤 `xn--` 与停靠平台 NS 并导出 `zones.parquet`；仅完整无错读完的 TLD 写入 `covered_tlds`，未覆盖后缀走后续配额规则。

  * **分片筛选**：严格按 Chrome v3 Schema 读取 `operators[].tiled_logs`（禁止回退传统 RFC 6962 `logs[]`），筛选 Google、Let's Encrypt、Geomys 中 `usable` 且时间窗口相交的分片。

### 3.2 阶段 2：`scan-shard`

* **做什么**：扫描单个 Static CT 分片，提取有效域名并与 `zones.parquet` 求交集。

* **怎么做与关键约束**：

  * **纯 Static CT 协议**：仅访问 `monitoring_url`，携带标准 `User-Agent` 并针对 HTTP `429`/`5xx` 执行带 `Retry-After` 的指数退避重试；按 C2SP `tlog-tiles` Base-1000 分层路径拉取数据 Tile（校验 HTTP `200` + `application/octet-stream`），按 C2SP `static-ct-api` `TileLeaf` 规范流式解析；支持 `--max-tiles` 有限验证。

  * **窗口定位与三步裁剪**：二分查找定位回溯起始 Tile（常规 200 天，Let's Encrypt 90 天）；逐 Tile 即时释放内存，依次剔除过期证书、预证书（`entry_type == 1` 或含 Poison OID）及公有云/CDN 默认分配后缀（泛域名剥离前导 `*.`）。

  * **动态交集与配额**：由 `internal/ct/sql/intersect_zones.sql` 完成关联——已覆盖 TLD 要求 `eTLD+1` 精确命中 `zones.parquet`，未覆盖 TLD 按主域限最多保留 20 个子域，分片内去重输出。

### 3.3 阶段 3：`finalize`

* **做什么**：跨分片全局去重并执行公网 DNS 存活探活，发布最终交付包。

* **怎么做与关键约束**：

  * **Out-of-Core 去重**：通过 `cmd/harvester/sql/finalize.sql` 对全部 `shard_*.jsonl.zst` 按 `hostname` 全局去重并落盘临时文件，Go 流式分批读取（禁止全量读入内存）。

  * **公网探活策略**：使用 `miekg/dns` 负载均衡查询可配置上游 DNS（默认 `1.1.1.1`、`8.8.8.8`、`9.9.9.9`）；采用 IPv4 优先（`A` 无有效结果再查 `AAAA`），通过 `net/netip` 严格拒绝私网、回环、CGNAT、链路本地、保留与多播地址。

  * **死主域缓存边界**：仅当 `eTLD+1` 主域自身（`host == apex`）返回 `NXDOMAIN` 时才标记为死主域，子域 `NXDOMAIN` 绝不拉黑同主域下其他兄弟子域。

## 4. 边缘探测层设计（阶段 4，`cmd/prober`）

阶段 4 独立消费 `harvest_<run_id>.jsonl.zst`，核心目标是高吞吐、跨版本准确识别、明确标注 WAF 拦截状态并适配 Windows 桌面网络栈。

### 4.1 传输与响应分类机制（`internal/probe`）

* **会话级 DNS Pinning**：复用 `internal/dns` 的独立上游 DNS 与公网校验（不读系统 `resolv.conf`），单站点会话内维护 `hostname → []netip.Addr` 映射；允许同 `eTLD+1` 跨子域重定向，阻断跨主域跳转与私网 DNS 重绑定。单连接超时 `1.5s`，单请求超时 `4s`。

* **两级并发与 CDN 豁免**：全局并发默认 `256`（Windows 可调至 `512`），普通单 IP 限 `2` 并发；命中 Cloudflare / Fastly / AWS CloudFront 共享网段时豁免单 IP 限流。

* **响应分类与极速截断**：统一区分正常响应（`OK`）、WAF 挑战（`WAFChallenge`，如 `cf-mitigated: challenge` 或标准挑战页特征）、临时限流（`RateLimited`，`429`/`503`）与网络瞬态错误（`NetworkError`）；非挑战页且非 JSON 响应读满 `4 KiB` 即刻关闭流；正常响应上限 `512 KiB`，白名单保留响应头（绝不存 `Set-Cookie`）。

* **泛解析抑制与 WAF 例外**：非目标泛解析主域拉黑 `900s`；命中 `WAFChallenge` 时**绝不写入泛解析黑名单**，也绝不进入重试队列空转。

### 4.2 跨版本五步递进识别状态机（`internal/evaluate`）

规则基线：`gpt-share-20261127140856-v4`（基于 `jurieo/gpt-share-server:20261127140856` 镜像实测，所有 JSON 解析均使用防重复键解码器）。所有 4 套前端主题（`laike`、`pastel`、`user`、`user-new`）共享同一套 `/frontend-api/*` 协议，以**协议特征 + 跨版本静态结构 + 稳定图标哈希**为核心总特征：

| 步骤 | 请求路径 | 核心判定逻辑 | 熔断 / 流转行为 | 
| ----- | ----- | ----- | ----- | 
| **1** | `GET /frontend-api/getConfig` | 校验 `code == 1`、`backendVersion`（14 位时间戳）及专有配置字段（注册/支付/通知开关） | 遇 `WAFChallenge` 立即返回 `WAF`；常规非 JSON 且前 `4 KiB` 不含 `gpt`/`share`/`laike`/`pastel` 时立即熔断为 `Unknown` | 
| **2** | `GET /frontend-api/getLoginConfig` | 补充登录/注册/微信开关与当前主题 `theme`，在 `getConfig` 单路径受限时兜底确认 | 遇 `WAFChallenge` 立即返回 `WAF`；否则继续校验 | 
| **3** | 跨版本静态特征（`/laike/index.html`、`/list.js`、`/laike/logo.svg`） | 优先校验内容结构（`localStorage.getItem('laike_theme')` + `/laike/assets/`；`/list.js` 前 `4 KiB` 含 `isEnabledVoice` 与 `/frontend-api/`）及稳定图标哈希（`/laike/logo.svg` `454` B `f6005b45...`），多版本精确哈希作加分项 | 强特征辅助确认 | 
| **4** | `GET /frontend-api/getOfficialStatus` | 同时包含 `chatgptStatus`、`claudeStatus`、`claudeCodeStatus`、`grokStatus` 且取值为标准状态枚举 | 高置信度辅助确认 | 
| **5** | `GET /frontend-api/getSubType` | 核验公开可购套餐（`code == 1` 且含有效套餐数组）或识别未登录标准信封（`code == -1`） | 结合身份与可用性输出最终五态结论 | 

### 4.3 五态判定、纯 Go SQLite 存储与 Windows 适配（`internal/store`）

| 状态标记（`verdict`） | 含义 | 是否落库 | 说明 | 
| ----- | ----- | ----- | ----- | 
| **`PublicPurchaseCandidate`** | 身份已确认，且开放注册或存在公开可购套餐 | 落库 | 主目标名单 | 
| **`NeedsReview`** | 身份已确认，但受限（如未登录无法查看套餐） | 落库 | 保留证据待人工复核 | 
| **`WAF`** | 命中 Cloudflare 等 WAF 挑战页拦截 | 落库（支持 `--skip-waf-store` 开关） | 遇盾即停，记录 `reason`（如 `cloudflare_challenge`） | 
| **`Blocked`** | 非 WAF 挑战类的明确访问拒绝（如常规 `403`/`451`） | 落库 | 与 `WAF` 分离，便于定位拦截原因 | 
| **`Unknown`** | 干净的负面证据，确认为非目标站点 | **绝不落库** | 避免噪音写入本地库 | 

* **纯 Go SQLite（`modernc.org/sqlite`，WAL 模式）**：包含 `results`（按 `verdict` 建索引，记录 `reason` 与证据 JSON）、`probe_jobs`（瞬态重试队列，最多 3 次指数退避，尊重 `Retry-After` 并显式识别 Windows `WSAENOBUFS`）、`scan_progress`（支持 `--resume` 断点续跑）。

* **导出与优雅退出**：`prober export` 支持按 `--verdict` 导出 JSONL/CSV；入口通过 `signal.NotifyContext` 捕获 `SIGINT`/`SIGTERM` 安全提交 WAL 并显式关闭全部句柄。

## 5. 仓库结构、CI/CD 与工程红线

### 5.1 仓库结构映射

```
gpt-share-scout/
├── cmd/
│   ├── harvester/                  # 阶段 1~3 云端入口及 finalize.sql
│   └── prober/                     # 阶段 4 Windows 边缘探针入口（run / export）
├── internal/
│   ├── model/                      # Candidate、CtEvidence 及流式 .jsonl.zst 读写
│   ├── zones/                      # CZDS 下载清洗、Chrome v3 log_list 与 zones.sql
│   ├── ct/                         # Static CT 解析、429 重试与 intersect_zones.sql
│   ├── dns/                        # 高并发公网 DNS 探活与死主域缓存
│   ├── probe/                      # 会话级 DNS Pinning、两级并发/CDN 豁免与响应分类
│   ├── evaluate/                   # v4 跨版本五步状态机与五态判定
│   └── store/                      # 纯 Go SQLite (WAL)、断点续跑、重试队列与导出
├── scripts/e2e_local.sh            # 本地离线全链路仿真脚本
├── testdata/                       # 确定性 Zone 与 C2SP Tile 测试夹具
├── .github/workflows/              # release.yml（双平台构建发版）与 harvest.yml（零编译普查）
├── AGENTS.md                       # 开发规范、编码红线与本地校验约定
└── Makefile                        # 统一质量门禁（make verify）

```

### 5.2 CI/CD 与质量门禁

* **双平台构建与零编译运行分离**：`.github/workflows/release.yml` 固定 `go-version: '1.23.x'`，打 `v*` Tag 时运行门禁并同时编译发布 `harvester-linux-amd64` 与 `prober-windows-amd64.exe`；`.github/workflows/harvest.yml` 仅手动触发（支持 `release_tag`、`max_zones`、`max_lines_per_zone`、`max_tiles`），零 checkout、零编译、零 Artifact，自动定位最新 `v*` Release 二进制。

* **四条不可违背的编码红线**（详见 `AGENTS.md`，由 `make verify` 强制校验）：

  1. **Context 贯穿**：所有网络请求与外部进程调用首个参数必须为 `ctx context.Context` 并显式控制超时。

  2. **零错误吞没与零句柄泄漏**：禁止丢弃 `error`，所有响应体、流、数据库与文件句柄必须显式关闭。

  3. **禁用默认 HTTP 客户端**：统一使用带自定义 Dial、TLS 与响应头超时的 `http.Client`。

  4. **全链路 Out-of-Core 与跨环境洁净**：大数据处理禁止全量载入 Go 内存；调用 DuckDB 子进程剔除 `CODEX_CI`；代码与脚本不硬编码 `.local/` 路径。

* **本地验收入口**：提交前运行 `make verify`（格式化、静态检查、竞态单测与双平台静态构建）与 `bash scripts/e2e_local.sh`。
## 6. 架构演进与当前生产基线（v0.7.0 ～ v0.9.4）

> 本节同步自 `v0.7.0` ～ `v0.9.4` 的实测架构演进，覆盖前文早期设计中已变更的环节（以本节为当前生产真相）。

### 6.1 云端瘦身与 16 分卷直出（`v0.7.0` ～ `v0.8.0`）
- **移除云端 DNS 探活**：鉴于公网 DNS 存活率高达 ~90% 且云端高并发查询易受限流，`cmd/harvester` 已移除云端 DNS 探活，直接由 DuckDB 按 Apex 16 路并行单遍去重并发布 16 个加密分卷（`harvest_<id>_part_00..15.jsonl.zst.enc`，每卷 ~521 MiB < GitHub Release 2 GiB 上限），同时原子推进 `state-latest` 增量水位。
- **CT 证书元数据前置剪枝（`internal/ct/ct.go`）**：拉取阶段直接剔除 OV/EV 组织证书、SAN > 10、≥5 级深层子域及基础设施/邮件噪声，实测减少 21.86% 候选体积。
- **全程透明加密**：公开仓库所有暂存分片与最终发布包均使用 Actions Secret `ARTIFACT_KEY`（`openssl enc -aes-256-cbc -pbkdf2 -salt`）加密；`prober` 内置纯 Go 流式解密器（`internal/model/openssl_decrypt.go`），支持单文件、目录与通配符读取。

### 6.2 双模边缘探测、AI 白名单与轻量打包（`v0.8.0` ～ `v0.8.3`）
- **三端发布**：`release.yml` 同步构建 `harvester-linux-amd64`、`prober-linux-amd64` 与 `prober-windows-amd64.exe`。
- **云端/本地双模式**：
  - 云端 `.github/workflows/probe.yml` 支持最高 20 路并发分片探测，自动去重合并加密发布。
  - 本地 `prober ui` 提供内嵌 Web 控制台（含实时 KPI、白名单匹配/跳过计数、Top 5 归一化重试报错面板与一键 CSV/JSONL 导出）。
- **可选关键词白名单（`internal/probe/keywords.go`）**：`--keyword-filter` 默认留空执行**全量扫描**（完整保留）；填 `ai` 启用内置 55 高频子串 + 6 边界短词（`ai`/`oai`/`xai`/`chat`/`bot`/`poe`）AI 共享站白名单，亦支持逗号分隔自定义词表。
- **轻量预筛打包（`prober filter` + `.github/workflows/filter-pack.yml`）**：可在云端将 8.14 GiB 全量分卷流式过滤为约 167.5 MiB 的单个加密包（如 `filter-ai-46151799062`），便于本地下载。

### 6.3 六步深度评估与 ChatGPT 增强特征（`v0.9.0` ～ `v0.9.4`，基线 `gpt-share-20261127140856-v8`）
基于 `jurieo/gpt-share-server:20261127140856` 镜像逆向，在原五步状态机基础上扩展为六步深度画像：
1. **`GET /frontend-api/getConfig`**：新增提取 `siteName`、`isAuth`（ChatGPT 开通）、`isEnableFreeChatgpt`（免费公共池）、`isEnabledProCarList`（Pro/Team 车队开关）、`isEnableChatgptWork`、`isAuthCodex`/`codexClientUrl`、`isBuyCrossChat`（跨车同步）、`isChatGptFileBackup`（文件云备份）、`isEnabledVoice`（实时语音）、`isShowChatgptUsage`、`isEnabledChatBuySub`、`fakaUrl`、多产品授权矩阵（Claude/Gemini/Grok/Midjourney/ImageVideo/ClaudeCode/Codex）与 OAuth 登录渠道。
2. **`GET /frontend-api/getOfficialStatus`**：同步记录 `chatgptStatus`（`正常运行`/`部分故障`/`故障`）。
3. **`GET /frontend-api/getSubType`**：深度解析每个套餐的 `subType` 与 `detail` JSON 数组（`name=="chatgpt"` 时 `isPlus=1` 为 **Plus**，`isMax=1`/`isPro=1`/`isChatgptPro=1` 为 **Pro**），同步提取 ChatGPT 专属 `isApi`、最低价 `money`、Pro 最低价及配额窗口（`limit`/`per`/`billingType`）。
4. **新增 Step 6：`POST /frontend-api/carpage`（及 `?isPublicFleet=1`）**：通过 `Session.PostJSON` 探测公开车队，统计总车数、在线车数、无冷却立即可用车数（排除 `clears_in`/`team_clears_in`/`clears_in_usage`）、活跃繁忙车数（`desc`/`color`/`dayUsedNums`/`count`）、Pro/Team/Plus/Work 车数、免费公共车数，以及单车 `usage` 内的 **Deep Research**、**生图** 与 **Codex** 实时余量车数。
5. **严格去假 Pro 与分价核算（`v0.9.2`）**：`isEnabledProCarList` 仅作为 UI 开关备注（`pro_evidence=switch_only`），**不再单独判为 Pro**；仅当存在实测在线无冷却 Pro 车（`chatgpt_pro_car_online > 0`，并同步记录带真实 `usage` 对象的 `chatgpt_pro_car_with_usage` 以区分虚拟充数车）或公开 Pro 套餐（`isMax=1`）时才评定为 `Pro`（标注 `car+plan` / `car_online` / `plan`），同时将 Plus 最低价/天数与 Pro 最低价/天数/≤45天最低折合天价（仅统计 `1 <= validDays <= 45` 的短期 Pro 套餐，排除 >45 天长周期与永久卡）彻底拆开统计。
6. **自动分级与使用程度评分**：输出 `chatgpt_tier`（`Pro` / `ProOffline` / `Plus` / `Standard` / `None`）、`pro_evidence` 及综合活跃度 `usage_score`（0～100）/ `usage_level`（`High` / `Medium` / `Low`），并同步展示于本地 Web UI 与 CSV 导出。
7. **同后端归因与多域名聚类指纹（`v0.9.4`）**：自动提取 `car_pool_hash`（排序后的 `carID` 集合哈希）、`plan_set_hash`（套餐库签名哈希）、`turnstile_site_key`、`faka_url`、`custom_logo_url`、`notice_hash`（公告文本哈希）、非 CDN `origin_ip` 与 `is_proxy`（分销代理标记），支持跨域名/跨 Cloudflare 自动聚类同源后端。

### 6.4 生产实测基线与聚类去重结果（截至 2026-12-01）
- **全量 CT 采集**：`batch-46151799062`（16 加密分卷，共 8.14 GiB，约 3.01 亿去重域名；`state-latest` 增量水位已就绪）。
- **AI 白名单定向探测**：`probe.yml` 16 路并发 30 分 05 秒完成 5,559,617 条 AI 域名探测（过滤 98.15%），确认 77 个 `PublicPurchaseCandidate` 目标站。
- **`v0.9.4` 深度核验与同后端去重**：77 个域名归因聚类为 **41 个独立后端**（含 18 个多域名镜像/分销集群），其中 **9 个独立后端经实测拥有在线且带真实余量的 ChatGPT Pro 车**（按 `1 ≤ validDays ≤ 45` 短期口径统计折合最低天价）。

### 6.5 架构吞吐与内存稳定性优化（`v0.9.5`）
面向剩余 2.95 亿全量域名的高并发探测与云端低成本运行，完成五项核心架构优化（零新增外部 Go 依赖）：
1. **全局共享 HTTP Transport 与 4096 桶每 IP 限流（`internal/probe/probe.go`）**：将 `http.Transport` 提升至 `Client` 级全局复用，通过 `context.WithValue` 透传会话级 `pinned` IP 映射，在严格保持 DNS Pinning 与防重绑定边界的同时消除每域名创建/销毁 `Transport` 的 GC 抖动；将 `perIPShards` 从 `256` 扩容至 `4096` 桶并给 `wildcardDeny` 增加 `65,536` 条容量上限。
2. **DNS 热路径零分配与有界缓存（`internal/dns/prober.go`）**：将 `IsPublicUnicast` 中的保留网段前缀提升为包级只读预编译切片，复用 `mdns.Client`，新增 `60s` TTL 有界正向缓存（上限 `65,536`）与 `deadApex` 上限保护（`131,072`），并导出 `IsPermanentError`。
3. **存储层无状态零写入与异步批量重试（`internal/store/store.go`、`cmd/prober/main.go`）**：永久性 DNS/会话错误（`NXDOMAIN`/`DeadApex`/`NoPublicAddress` 等）不再进入 SQLite 重试队列；瞬态重试改为异步批量事务写入（`ScheduleRetriesBatch`）；云端 `--resume=false` 模式下自动启用 `skipProgress=true`，对占总量 99.9%+ 的 `Unknown` 批次实现零 SQLite 事务开销。
4. **状态机前置熔断与已确认目标并发画像（`internal/evaluate/evaluate.go`）**：对无关 `200` JSON（无 `code`/`data` 且无目标词）和双 `403`/`451` 提前熔断；对 Step 1 确认身份的 `ConcurrentFetcher`（`*probe.Session`）在复用 HTTP/2 连接上并行拉取 `getLoginConfig`/`getOfficialStatus`/`getSubType`/`carpage` 并按确定性顺序归并证据。
5. **零反序列化字节级预过滤（`internal/model/jsonl_zstd.go`、`cmd/prober/main.go`）**：新增 `NextRaw`、`WriteRaw` 与 `ExtractJSONHostname`，在 `prober run` 和 `prober filter` 中先按关键词白名单和分片索引过滤原始 JSONL 字节行，再按需反序列化，省去 75%～98% 无效 JSON 编解码 CPU 开销。

### 6.6 全链路流式化与原生聚类闭环（`v0.9.6`）
1. **原生同后端聚类与精选导出子命令（`internal/cluster`、`prober cluster`）**：内置并查集（Union-Find）同源归因引擎（基于 `car_pool_hash`/`plan_set_hash`/`turnstile_site_key`/`faka_url`/`custom_logo_url`/`notice_hash`/`origin_ip`），透明流式解密 `.jsonl.enc` 分片并一次性产出合并去重 JSONL、全量同后端聚类 CSV 与在线 Pro 车去重精选 CSV；`.github/workflows/probe.yml` `collect` 阶段已全面切换为直接调用 `prober cluster`，移除手工与内联 Python 脚本。
2. **`harvester finalize` 零临时 CSV 管道直出（`cmd/harvester/main.go`）**：将 `inspectParquetColumns` 提升至桶循环外仅执行一次，并通过 `duckdb -csv` 的 `stdout` 管道直接流式写入 `.jsonl.zst`，消除多 GB 未压缩临时 CSV 的磁盘写读放大。
3. **泛解析自动抑制与 IPv4/IPv6 分组 CDN 匹配（`internal/probe/probe.go`、`cmd/prober/main.go`）**：按 IPv4/IPv6 拆分 CDN CIDR 匹配表减半热路径遍历；落地 `RecordNonTargetHost`/`ResetWildcardCounter`，仅在同一 `(apex, 非 CDN IP)` 连续出现 `≥12` 个非目标 `Unknown` 子域时自动抑制 `900s`（绝不误伤共享 CDN 或 WAF 站点）。
4. **重试排空时序修复（`cmd/prober/main.go`）**：主扫描阶段先关闭 `jobs`/`retryCh` 并等待全部异步重试批次落库后，再触发 `ListDueRetries` 独立重试轮次，彻底修复首轮瞬态重试尚未刷盘即查询的时序缺陷。
