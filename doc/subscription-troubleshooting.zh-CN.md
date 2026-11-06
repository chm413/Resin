# 订阅接入与排障

面向真实机场订阅的接入说明。文中数据来自 2026-11 对某 v2board 机场的实测。

## 1. 支持的格式

| 格式 | 识别方式 |
| --- | --- |
| Clash YAML | 含 `proxies:` 段（`text/yaml`） |
| Clash JSON | `{"proxies":[...]}` |
| sing-box JSON | `{"outbounds":[...]}` |
| URI 行 | `vmess://` `vless://` `trojan://` `ss://` `hysteria2://` … |
| Surge | `[Proxy]` 段 |
| 纯 IP 行 | `IP:PORT` / `IP:PORT:USER:PASS` |

支持协议：ss、vmess、vless（含 reality）、trojan、hysteria2、tuic、socks5、http(s)、wireguard、ssh。base64 包裹的内容会自动解码。

## 2. UA 决定服务端返回什么（最容易踩）

机场普遍按 `User-Agent` 下发不同配置。同一个订阅链接实测：

| UA | 返回大小 | proxies 数量 | Resin 解析出节点 |
| --- | --- | --- | --- |
| `clash.meta`（默认） | 16.4 KB | 17 | 11 |
| `ClashforWindows/0.20.39` | 10.7 KB | 4 | 1 |

差异不是解析问题，是服务端只给了精简版（部分机场对旧客户端只下发兼容性最差的节点）。

**结论：不要手动指定 UA，留空使用全局默认 `clash.meta`。** 只有在订阅明确要求时才覆盖，且改完必须核对节点数是否变少。

订阅编辑位置：WebUI → 订阅管理 → 编辑 → 自定义 UA。

## 3. vless + reality 需要 uTLS 构建标签

reality 依赖 uTLS。用默认参数 `go build` 编出来的二进制不支持，节点会全部失败：

```
outbound build: create outbound [vless]: uTLS, which is required by reality
is not included in this build, rebuild with -tags with_utls
```

正确构建命令（与 CI、Dockerfile 一致）：

```bash
go build -trimpath \
  -tags "with_quic with_wireguard with_grpc with_utls with_embedded_tor with_naive_outbound" \
  -o resin ./cmd/resin
```

官方 Release 二进制和 Docker 镜像均已带这些标签，直接使用即可。**只有本地自行编译时需要留意。**

## 4. 拉取超时

机场订阅接口普遍偏慢，16 KB 的 YAML 可能需要 10–30 秒。默认超时 30 秒，遇到 `context deadline exceeded` 或空响应时调大：

```bash
RESIN_RESOURCE_FETCH_TIMEOUT=60s
```

## 5. 频率限制

连续刷新会触发风控。实测连续 5 次请求后开始出现：

- 请求超时（无响应，40 秒以上）
- `SSL_read: Connection was reset`

冷却约 1 分钟后恢复。Resin 默认刷新间隔 12 小时，正常使用不会触发；**调试时不要反复点「刷新」**，两次之间至少间隔 1 分钟。

## 6. 假节点是正常的

机场常用「伪节点」下发账户信息，它们本身就是不可连接的配置：

```
剩余流量：1023.71 GB
距离下次重置剩余：25 天
套餐到期：2026-11-17
国内入口：xxx.com 固定入口：xxx.com 电报群组：xxx
```

典型特征是 `server: 1.1.1.1` + `port: 65535`。Resin 会把它们当作普通节点探测，结果必然是「熔断」，**属正常现象，不影响其他节点**。如需清理，在订阅里删除对应节点或在节点池中禁用。

## 7. 排障对照表

| 症状 | 原因 | 处理 |
| --- | --- | --- |
| 节点数远少于客户端 | UA 被服务端降级 | 清空自定义 UA，用 `clash.meta` |
| 全部节点 `has_outbound=false`，报 uTLS | 构建缺 `with_utls` | 按第 3 节重新编译，或用官方二进制 |
| 订阅刷新报超时 | 机场响应慢 / 被限流 | 调大 `RESIN_RESOURCE_FETCH_TIMEOUT`，冷却后再试 |
| 部分节点一直熔断 | 节点本身故障，或是伪节点 | 查看节点详情 `last_error`，伪节点直接禁用 |
| 出口 IP 有值但 `ip_type` 为空 | 未启用 IP 情报数据源 | 系统配置 → 出口 IP 情报 → 选 `iplocation` |
| `ip_type` 显示旧值 `native`/`broadcast` | 升级前写入的旧画像 | 等下次出口探测覆盖，或手动触发「出口探测」 |

## 8. 一次完整的接入检查

1. 创建订阅，UA 留空，保存
2. 点一次「刷新」，等 10–30 秒
3. 核对节点数是否与客户端一致（不一致先查 UA）
4. 打开节点池，确认 `has_outbound` 为 true、无 uTLS 报错
5. 等一轮出口探测（或手动触发），确认出口 IP 与区域有值
6. 启用 IP 情报数据源，确认「IP 类型」列出现数据中心/家宽/住宅等徽章
