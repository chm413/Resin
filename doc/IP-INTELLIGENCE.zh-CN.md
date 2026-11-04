# 出口 IP 类型识别与代理标注

本文说明 Resin 对节点出口 IP 的两类识别能力、实现落点，以及「代理 IP 标注」可选的第三方数据源。**第三方数据源的最终选型待确认**，代码默认不启用任何外部查询。

## 1. 判定口径

### 1.1 原生 IP / 广播 IP

这是代理行业的约定说法，不是协议属性。通用判定：

| 结果 | 判定 |
| --- | --- |
| 原生 IP（native） | IP 的**注册国家**与 GeoIP **实际定位国家**一致 |
| 广播 IP（broadcast） | 两者不一致（常见于跨国 IDC、云厂商海外节点、使用他国 IP 段的 VPS） |
| 未知（unknown） | 任一数据缺失 |

Resin 使用 MaxMind 兼容库中的两个字段：

- `country.iso_code`：观测/定位国家（Cloudflare trace 的 `loc` 也会作为节点区域写入 `egress_region`，但不参与本判定）；
- `registered_country.iso_code`：网络注册国家。

`registered_country` 由 `internal/geoip` 直接读取，**无需新增外部接口**。当前 `country.mmdb` 来自 MetaCubeX/meta-rules-dat，其结构源自 GeoLite2-Country，包含 `registered_country`。

已知局限（务必在使用时知晓）：

- Anycast / CDN / 公共 DNS（如 1.1.1.1、8.8.8.8）没有单一「实际国家」，比对结果无意义，应视为未知；
- GeoIP 定位是估算，城市级差异不代表非原生，判定只比较国家；
- MaxMind 已于 2025-02 从 MMDB 中移除 `is_anonymous_proxy` / `is_satellite_provider`，因此**不能**依赖本地库判断代理，必须借助外部情报源；
- 该结论只描述「注册地/落地地是否一致」，不代表 IP 一定会被目标平台接受。

### 1.2 代理 IP 标注

由外部 Provider 返回，统一抽象为三态：`yes / no / unknown`。`unknown` 与 `no` 严格区分：Provider 未配置、配额耗尽或响应缺少字段时保持 `unknown`，不会误报为「干净」。

## 2. 代码落点

| 位置 | 作用 |
| --- | --- |
| `internal/geoip/geoip.go` | 新增 `LookupDetail`，返回 `Country` + `RegisteredCountry` |
| `internal/ipintel/` | 判定服务、Provider 接口、三种内置适配器 |
| `internal/node/ipprofile.go` | 节点运行时 IP 画像（原子字段） |
| `internal/probe/manager.go` | 出口探测成功后调用 `IPLookup` 富化并写回节点 |
| `internal/topology/pool.go` | `UpdateNodeIPProfile`；出口 IP 变化时自动清空旧画像 |
| `internal/state/migrations/cache/000003_node_ip_profile.*` | `nodes_dynamic` 新增画像列 |
| `internal/service/control_plane_platform.go` | 节点 API 输出 `ip_type` / `is_proxy` / `proxy_*` 等字段 |
| `webui/src/features/nodes/` | 列表与详情展示「原生/广播」「代理/干净」 |

数据流：`出口探测 → Cloudflare trace 得到 IP → 本地 mmdb 比对 → （可选）Provider 查询 → 写节点 → 落 cache.db → API/UI`。

## 3. 可选数据源对比（待确认）

| 数据源 | 原生/广播 | 代理/VPN/Tor | 机房判定 | 风险分 | 免费额度 | 认证 | 备注 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 本地 `country.mmdb` | ✅ 已实现 | ❌ | ❌ | ❌ | 无限（离线） | 无 | 默认启用，零成本、无隐私外发 |
| **ipapi.is** | 可配合本地 mmdb | ✅ `is_proxy`/`is_vpn`/`is_tor` | ✅ `is_datacenter` | 仅 `abuser_score` 文本 | 1,000 次/天（需 key） | Query key | 字段最全、接入简单，适合作为首选试点 |
| **proxycheck.io** | 可配合本地 mmdb | ✅ `proxy` + `type` | ✅（type 含 Hosting） | ✅ 0–100 | 1,000 次/天（需 key）；无 key 100 次/天 | Query key | 免费额度友好，响应按 IP 键名组织 |
| **iplocation.net（实验性）** | 可配合本地 mmdb | ✅ VPN/Proxy/TOR 卡片 | ✅ `Network Type` / `Proxy=Data Center` | ✅ `Fraud Score` 0–100 | 无公开 API，网页抓取 | 无 | 已实现 `iplocation`，解析 SSR 摘要卡片；无 SLA、可能被限流或改版，默认关闭 |
| **ipinfo.io** | 可配合本地 mmdb | ✅ `privacy.proxy/vpn/tor/relay` | ✅ `privacy.hosting` | ❌ | Lite 免费但**不含** privacy | Bearer/Token | 数据质量好；privacy 需 Core 及以上付费计划 |
| MaxMind GeoIP2 Anonymous IP / Anonymous Plus | 可配合本地 mmdb | ✅ 含 VPN/公共代理/Tor/住宅代理 | ✅ | 置信度 | 付费，支持离线 MMDB | License key | 大规模场景最优：本地查询、无请求配额 |
| IP2Location / IP2Proxy | 可配合本地 mmdb | ✅ | ✅ `usage_type` | ✅ Fraud Score | 付费，提供离线库 | License key | 离线库适合 10 万级节点 |
| IPQualityScore | 可配合本地 mmdb | ✅ | ✅ | ✅ `fraud_score` | 试用 | Key | 风控维度多，价格较高 |
| Scamalytics | 可配合本地 mmdb | ✅ | 部分 | ✅ | 有限免费 | Key | 偏欺诈评分 |
| VPNAPI.io | 可配合本地 mmdb | ✅ VPN/proxy/Tor/relay | ✅ | ❌ | 1,000 次/天 | Key | 字段简单，无风险分 |
| ipbot.com | ✅ `classification.country_alignment`（aligned/mismatch/multi_region/unknown） | 质量维度另计 | — | — | 需查看其条款 | Key | 直接暴露原生/广播对齐状态，含 anycast 处理 |
| ping0.cc 等网页检测 | ✅（人工查看） | ✅ | ✅ | — | 网页 | 无稳定公开 API | 仅适合人工抽查，不建议生产集成 |

选型要点：

1. **配额**：`节点数 × 探测频率` 决定成本。10 万节点、24h 一轮就是 10 万次/天，任何 1,000 次/天的免费额度都不够。此时应选**离线库**（MaxMind Anonymous Plus / IP2Proxy），或只对部分平台/节点启用。
2. **隐私与合规**：启用外部 Provider 会把节点出口 IP 发送给第三方，请确认业务允许。
3. **判定语义**：部分服务的 `hosting/datacenter` 常被业务方等同于「代理」，Resin 默认只把 `proxy/vpn/tor` 计为代理标注，`datacenter` 单独保留在 Provider 明细中（当前仅透传 kind）。
4. **缓存**：同一出口 IP 会被多个节点共享，服务内已按 IP + TTL 缓存，避免重复计费。

## 4. 当前实现与配置

默认 `none`：只做本地原生/广播判定，不产生任何外部请求。

### 4.0 前置条件：GeoIP 库必须是真实地理库

原生/广播判定依赖 `country` 与 `registered_country` 两个字段的国家码是否一致。**不是所有 `country.mmdb` 都提供这两个字段**：

| 库 | `country.iso_code` | `registered_country` | 能否判定 |
| --- | --- | --- | --- |
| GeoLite2-Country | 真实国家码（`CN`/`DE`） | 有 | ✅ |
| MetaCubeX `meta-rules-dat` 的 `country.mmdb` | **分类标签**（`CLOUDFLARE`/`TOR`） | **无** | ❌ 全部 unknown |

实测：用 GeoLite2-Country 抽样 20000 个公网 IP，native 16189、broadcast 885、无地理数据 1381；用 MetaCubeX 分类库，三项结果为 0 / 0 / 18455，即完全无法判定。

因此：

- 默认下载源指向 GeoLite2-Country，可用 `RESIN_GEOIP_DB_URL` 覆盖；
- `iso_code` 若不是两位字母，一律视为未知，避免分类标签污染区域过滤器；
- 加载到不含地理数据的库时，启动日志会打印告警：

```
[geoip] warning: ...\country.mmdb carries no ISO country data (likely a routing
classification database); native/broadcast will stay unknown.
```

```bash
# 自定义下载源（必须是含 registered_country 的真实地理库）
RESIN_GEOIP_DB_URL=https://example.com/GeoLite2-Country.mmdb
# 可选完整性校验
RESIN_GEOIP_DB_DIGEST=sha256:<64位十六进制>
```

### 4.1 配置入口划分

| 配置项 | 位置 | 生效方式 |
| --- | --- | --- |
| 数据源 `ip_intel_provider` | 运行时配置 / WebUI | 立即生效，无需重启 |
| 查询超时 `ip_intel_timeout` | 运行时配置 / WebUI | 立即生效 |
| 缓存 TTL `ip_intel_cache_ttl` | 运行时配置 / WebUI | 立即生效 |
| API Key | **仅环境变量** | 改动需重启 |
| 原生/广播判定 | 本地 GeoIP 库 | 始终启用，无开关 |

运行时字段通过 `PATCH /api/v1/system/config` 或 WebUI「系统设置 → 出口 IP 情报」修改，落库到 `state.db`，重启后保持。切换数据源会重建 Provider 并清空该数据源的查询缓存，避免把 A 数据源的结论当成 B 的。

环境变量只作为**初始值**：数据库里没有持久化配置、或对应字段为空时才会采用。一旦在 UI 改过，以持久化值为准。

```bash
# API Key（唯一必须走环境变量的部分）
RESIN_IP_INTEL_API_KEY=your-key

# 也可按数据源分别配置，便于在 UI 里随时切换
RESIN_IP_INTEL_API_KEY_IPAPIIS=key-a
RESIN_IP_INTEL_API_KEY_PROXYCHECK=key-b

# 初始值（仅首次启动 / 字段为空时生效）
RESIN_IP_INTEL_PROVIDER=none
RESIN_IP_INTEL_TIMEOUT=8s
RESIN_IP_INTEL_CACHE_TTL=24h
```

可选值：`none`、`ipapiis`、`ipinfo`、`proxycheck`、`iplocation`。

UI 中的数据源下拉只允许选择「已配置 Key」或本身免 Key 的项；后端同样会校验，未配置 Key 时 `PATCH` 返回 `400` 并提示应设置的环境变量名。Key 缺失不会静默降级成「干净」，代理标注保持 `unknown`。

### 4.2 iplocation.net 抓取实现

`iplocation` 为**网页抓取**实现（非官方 API）：

- 抓取 `https://www.iplocation.net/ip-lookup?query=<ip>` 的服务端渲染摘要卡片；
- 解析 VPN / Proxy / TOR / Fraud Score / Network Type；
- 映射规则：VPN 或 TOR 命中即代理；Proxy 为 `Tor`/`VPN` 等即代理；`Data Center` 仅记为机房，不判代理；
- 无需 API Key，但站点可能限流、封禁或调整 HTML 结构，故默认关闭；
- 联调测试：`RESIN_LIVE_IPLOCATION_TEST=1 go test ./internal/ipintel/ -run TestIPLocationProvider_Live -v`。

前端在节点列表的出口 IP 与节点详情抽屉提供点击跳转（新标签页）到同一查询页，便于人工核对完整报告与多数据源对比。

### 4.3 节点字段

节点 API（`GET /api/v1/nodes`、`GET /api/v1/nodes/{hash}`）新增字段：

```json
{
  "egress_ip": "203.0.113.10",
  "region": "hk",
  "ip_type": "native",
  "ip_observed_region": "hk",
  "ip_registered_region": "hk",
  "is_proxy": true,
  "proxy_kind": "vpn",
  "proxy_source": "ipapiis",
  "risk_score": 82,
  "ip_profile_updated": "2026-11-04T04:00:00Z"
}
```

字段缺省（`omitempty`）表示未知：`is_proxy` 缺失等价于 `unknown`，前端不展示「干净」徽章。

## 5. 待确认事项

1. 生产环境选用哪个 Provider（推荐先用 `ipapiis` 或 `proxycheck` 小流量验证准确性）。
2. ~~是否需要把 Provider、Key、TTL 做成 WebUI 的运行时配置~~ → 已完成：数据源/TTL/超时已下沉到运行时配置（热生效），API Key 保留在环境变量，见 4.1。
3. 是否需要把 `ip_type` / `is_proxy` 纳入 Platform 过滤器（例如只允许原生、干净 IP 进入某平台）。
4. 大规模场景是否切换到离线 MMDB（MaxMind Anonymous Plus / IP2Proxy），以及授权预算。
