# 出口 IP 类型识别与代理标注

本文说明 Resin 对节点出口 IP 的两类识别能力、实现落点，以及「代理 IP 标注」可选的第三方数据源。**第三方数据源的最终选型待确认**，代码默认不启用任何外部查询。

## 1. 判定口径

### 1.1 网络类型（network type）

按 IP 的**实际用途**分类。这一口径取代了早期基于「注册国 vs 落地国」的原生/广播判定 —— 后者只能说明注册地是否一致，无法区分机房与家宽，对判断「这个出口 IP 好不好用」帮助有限。

数据来自 Provider 返回的 usage type（IP2Location 口径）。`iplocation` 抓取的 `Network Type` 字段形如 `(DCH) - Data Center`，Resin 解析出其中的三位代码并归一化：

| 值 | 含义 | 原始代码 |
| --- | --- | --- |
| `datacenter` | 机房 / 云主机 / 托管 | (DCH) |
| `cdn` | 内容分发网络 | (CDN) |
| `isp` | 固定线路运营商宽带 | (ISP) |
| `mobile` | 移动运营商网络 | (MOB) |
| `residential` | 住宅宽带 | (RES) |
| `commercial` | 商业用途网络 | (COM) |
| `organization` | 机构 / 非营利组织 | (ORG) |
| `education` | 高校 / 教育网 | (EDU) |
| `government` | 政府机构 | (GOV) |
| `military` | 军事网络 | (MIL) |
| `search-engine` | 搜索引擎爬虫网段 | (SES) |
| `corporate-proxy` | 企业出口代理 | (CPN) |
| `satellite` | 卫星接入 | (SAT) |
| 空字符串 | 未知：Provider 未启用，或该 IP 无此字段 | — |

解析规则：

- 优先匹配括号内的三位代码（大小写不敏感）；
- 无代码时按关键词回退，如 `Data Center/Web Hosting/Transit` → `datacenter`、`Content Delivery Network` → `cdn`、`University/College/School` → `education`；
- 两者都不命中则视为未知，不猜测。

要点：

- 该字段**完全依赖 Provider**。`ip_intel_provider=none` 时 `ip_type` 为空，不再由本地 GeoIP 推导。
- 本地 GeoIP 仍会提供 `ip_observed_region` / `ip_registered_region` 供区域展示与过滤，但**不参与**类型判定。

各 Provider 的类型来源：

| Provider | 字段 | 备注 |
| --- | --- | --- |
| `iplocation` | `Network Type`（`(DCH) - Data Center`） | 唯一直接给出 IP2Location usage type 的源 |
| `ipapiis` | `asn.type` → `company.type` | 取值 `hosting/isp/education/government/banking/business`；匿名响应不含该字段 |
| `ipinfo` | `company.type`；缺失时 `privacy.hosting` → `datacenter` | `company.type` 免费套餐即返回 |
| `proxycheck` | `type`（仅 `proxy=no` 时） | `proxy=yes` 时该字段表示代理类型（VPN/Tor），不作为网络类型 |

- 同一出口 IP 被多个节点共享，查询结果按 IP + TTL 缓存，避免重复计费。

### 1.2 代理 IP 标注

由外部 Provider 返回，统一抽象为三态：`yes / no / unknown`。`unknown` 与 `no` 严格区分：Provider 未配置、配额耗尽或响应缺少字段时保持 `unknown`，不会误报为「干净」。

## 2. 代码落点

| 位置 | 作用 |
| --- | --- |
| `internal/geoip/geoip.go` | 区域字段（`ip_observed_region` / `ip_registered_region`） |
| `internal/ipintel/` | 类型判定服务、Provider 接口（`Doer` 可注入请求路径 + `Service.ClassifyVia`）、四种内置适配器、按 IP 的判定缓存 |
| `internal/netutil/outbound_http.go` | `NewOutboundHTTPClient` / `NewOutboundTransport`：把 Provider 请求绑定到节点 outbound，使查询从该节点出口离开 |
| `internal/node/ipprofile.go` | 节点运行时 IP 画像（原子字段） |
| `internal/probe/manager.go` | 出口探测成功后调用 `IPLookup` 富化并写回节点（查询走节点自身出口，且仅在出口 IP 变化时触发） |
| `internal/topology/feedback.go` | `UpdateNodeIPProfile`；`applyFeedback` 在出口 IP 变化时清空旧画像，重新武装判定 |
| `internal/state/migrations/cache/000003_node_ip_profile.*` | `nodes_dynamic` 新增画像列 |
| `internal/service/control_plane_platform.go` | 节点 API 输出 `ip_type` / `is_proxy` / `proxy_*` 等字段 |
| `webui/src/features/nodes/` | 列表与详情展示网络类型徽章与「代理/干净」 |

数据流：`出口探测 → Cloudflare trace 得到 IP → 出口 IP 变化时才发起 Provider 查询（请求经该节点出口发出）→ 写节点 → 落 cache.db → API/UI`。区域字段仍由本地 mmdb 提供。

## 3. 可选数据源对比（待确认）

| 数据源 | 网络类型 | 代理/VPN/Tor | 机房判定 | 风险分 | 免费额度 | 认证 | 备注 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 本地 `country.mmdb` | ❌ 仅区域字段 | ❌ | ❌ | ❌ | 无限（离线） | 无 | 默认启用，零成本、无隐私外发 |
| **ipapi.is** | ✅ `asn.type` / `company.type`（已实现） | ✅ `is_proxy`/`is_vpn`/`is_tor` | ✅ `is_datacenter` | 仅 `abuser_score` 文本 | 1,000 次/天（需 key） | Query key | 字段最全、接入简单，适合作为首选试点 |
| **proxycheck.io** | ✅ `type`（仅 `proxy=no` 时，已实现） | ✅ `proxy` + `type` | ✅（type 含 Hosting） | ✅ 0–100 | 1,000 次/天（需 key）；无 key 100 次/天 | Query key | 免费额度友好，响应按 IP 键名组织 |
| **iplocation.net（实验性）** | ✅ `Network Type`（已实现） | ✅ VPN/Proxy/TOR 卡片 | ✅ `Network Type` / `Proxy=Data Center` | ✅ `Fraud Score` 0–100 | 无公开 API，网页抓取 | 无 | 已实现 `iplocation`，解析 SSR 摘要卡片；无 SLA、可能被限流或改版，默认关闭 |
| **ipinfo.io** | ✅ `company.type`（已实现）；privacy 仅 hosting | ✅ `privacy.proxy/vpn/tor/relay` | ✅ `privacy.hosting` | ❌ | Lite 免费但**不含** privacy | Bearer/Token | 数据质量好；privacy 需 Core 及以上付费计划 |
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

默认 `none`：不查询网络类型，只保留代理标注为未知。区域字段仍由本地 GeoIP 提供。

### 4.0 GeoIP 库（仅影响区域字段）

类型判定已经改为 Provider 口径，本地 mmdb 现在只负责 `ip_observed_region` / `ip_registered_region`。仍然建议使用真实地理库，否则区域字段会被污染：

| 库 | `country.iso_code` | 效果 |
| --- | --- | --- |
| GeoLite2-Country | 真实国家码（`CN`/`DE`） | ✅ 正常 |
| MetaCubeX `meta-rules-dat` 的 `country.mmdb` | **分类标签**（`CLOUDFLARE`/`TOR`） | ❌ 区域字段被过滤为空 |

因此：

- 默认下载源指向 GeoLite2-Country，可用 `RESIN_GEOIP_DB_URL` 覆盖；
- `iso_code` 若不是两位字母，一律视为未知，避免分类标签污染区域过滤器；
- 加载到不含地理数据的库时，启动日志会打印告警。

```bash
# 自定义下载源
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
| 网络类型判定 | Provider（`none` 时不可用） | 随数据源启用/关闭 |

运行时字段通过 `PATCH /api/v1/system/config` 或 WebUI「系统设置 → 出口 IP 情报」修改，落库到 `state.db`，重启后保持。切换数据源会重建 Provider 并清空该数据源的查询缓存，避免把 A 数据源的结论当成 B 的。

### 4.1.1 查询路径与更新时机

- **查询走节点出口**：判定请求不再从 Resin 本机网络发出，而是通过与出口 IP 探测相同的路径——该节点自己的 outbound——发出。因此查询流量从节点出口离开，目标站点/数据源看到的是节点地址，而不是 Resin 服务器地址。
- **只在出口 IP 变化时查**：出口探测每次仍然执行（它负责发现地址变化与健康反馈），但判定查询只在「该节点没有当前出口 IP 的画像」或「出口 IP 变了」时发起。出口 IP 未变则直接复用已有画像，**没有周期性刷新**。
- **重复出口 IP 复用结果**：判定结果按出口 IP 在服务内全局缓存，不同节点出口 IP 相同时复用同一条结果，不会重复计费。
- **手动探测会重新判定**：`POST /api/v1/nodes/{hash}/actions/probe-egress`（WebUI 节点详情的「出口探测」）是显式运维动作，即使出口 IP 未变也会重新执行一次判定；若该 IP 的结果仍在缓存有效期内则直接复用（不重复计费）。切换数据源会清空缓存，因此切换后点一次该动作即可用新数据源刷新已有节点。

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
- `Network Type` 归一化为 `ip_type`（见 1.1）；
- 无需 API Key，但站点可能限流、封禁或调整 HTML 结构，故默认关闭；
- 联调测试：`RESIN_LIVE_IPLOCATION_TEST=1 go test ./internal/ipintel/ -run TestIPLocationProvider_Live -v`。

前端在节点列表的出口 IP 与节点详情抽屉提供点击跳转（新标签页）到同一查询页，便于人工核对完整报告与多数据源对比。

### 4.3 节点字段

节点 API（`GET /api/v1/nodes`、`GET /api/v1/nodes/{hash}`）新增字段：

```json
{
  "egress_ip": "203.0.113.10",
  "region": "hk",
  "ip_type": "datacenter",
  "ip_observed_region": "hk",
  "ip_registered_region": "hk",
  "is_proxy": true,
  "proxy_kind": "vpn",
  "proxy_source": "iplocation",
  "risk_score": 82,
  "ip_profile_updated": "2026-11-04T04:00:00Z"
}
```

字段缺省（`omitempty`）表示未知：`is_proxy` 缺失等价于 `unknown`，前端不展示「干净」徽章；`ip_type` 缺失表示未获取网络类型。

`ip_type` 取值见 1.1 表格。早期版本该字段为 `native`/`broadcast`，升级后会在下一次出口探测时被网络类型覆盖。

## 5. 实机验证（2026-11）

对某 v2board 机场（11 个 vless+reality 节点，AWS 出口）实测：

| 节点 | 出口 IP | `ip_type` | 代理标注 | 风险分 | 参考延迟 |
| --- | --- | --- | --- | --- | --- |
| 日本 B2 | 13.114.198.70 | `datacenter` | 否 | 0 | 113 ms |
| 美国 B1 | 35.85.231.146 | `datacenter` | 否 | 0 | 246 ms |
| 首尔 B1 | 52.78.165.105 | `datacenter` | 否 | 0 | 142 ms |
| 香港 B1 | 18.166.58.15 | `datacenter` | 否 | 3 | 121 ms |

结果符合预期：AWS 机房 IP 一律判为 `datacenter`，且 iplocation 未将其标记为代理（`is_proxy=false`）。

同批次 3 个节点未产出画像：2 个机场侧故障，1 个是机场用于下发公告的伪节点（`server=1.1.1.1`、`port=65535`），本身不可连接。

接入过程中的 UA、构建标签、超时与限流注意事项见 [订阅接入与排障](subscription-troubleshooting.zh-CN.md)。

## 6. 按代理标注与网络类型筛选

平台（Platform）在原有的节点名正则、地区规则之外，新增两个筛选条件，用于把「干净的家宽出口」「只走机房」这类诉求直接表达出来。

| 条件 | 字段 | 取值 |
| --- | --- | --- |
| 代理标注 | `proxy_filter` | `any`（默认）/ `proxy` / `clean` / `unknown` |
| 网络类型 | `ip_type_filters` | 13 种类型，支持 `!` 排除 |

**代理标注**

- `proxy`：仅 `is_proxy=true`（被数据源标记为代理）
- `clean`：仅 `is_proxy=false`（明确未被标记）
- `unknown`：仅未获取标注（未启用数据源，或数据源未返回该字段）

三态互斥，`clean` 不会匹配「未知」。

**网络类型**

- 普通项之间是「或」：`datacenter` + `cdn` 表示二者之一
- `!` 开头为排除，且排除优先：`datacenter` + `!cdn` 表示数据中心但不要 CDN
- 配置了正选项时，未获取类型的节点不会被选中（避免脏数据混入）

**执行顺序**（`Platform.evaluateNode`）

```
禁用 → 健康（outbound 就绪且未熔断） → 节点名正则 → 出口 IP 已知
     → 代理标注 → 网络类型 → 地区 → 至少一条延迟记录
```

**WebUI 入口**

- 平台详情 → 配置 → 「代理标注过滤」「IP 类型过滤规则」
- 节点池 → 筛选栏 → 「IP 类型」「代理标注」（仅影响列表展示，不改变路由）

**示例：只使用干净的家宽 / ISP 出口**

```yaml
proxy_filter: clean
ip_type_filters:
  - residential
  - isp
```

**示例：排除被标记为代理的节点，其余不限**

```yaml
proxy_filter: clean
ip_type_filters: []
```

注意：未启用数据源（`RESIN_IP_INTEL_PROVIDER=none`）时，所有节点都是 `unknown` 标注、空类型。此时 `proxy=clean` 与任何正选类型都会筛出空集合，属预期行为。

## 7. 待确认事项

1. 生产环境选用哪个 Provider（推荐先用 `ipapiis` 或 `proxycheck` 小流量验证准确性）。
2. ~~是否需要把 Provider、Key、TTL 做成 WebUI 的运行时配置~~ → 已完成：数据源/TTL/超时已下沉到运行时配置（热生效），API Key 保留在环境变量，见 4.1。
3. 是否需要把 `ip_type` / `is_proxy` 纳入 Platform 过滤器（例如只允许家宽 IP 进入某平台）。
4. 大规模场景是否切换到离线 MMDB（MaxMind Anonymous Plus / IP2Proxy），以及授权预算。
