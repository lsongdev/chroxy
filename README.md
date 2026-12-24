# Chroxy

Chroxy 是一个本机网络调试代理。它接收显式 HTTP、HTTPS CONNECT 和 SOCKS5 流量，可直连目标或经 SOCKS5 上游转发。Web 界面可查询历史，查看连接与 HTTP 交换的关系，以及接收实时事件。

## 运行

需要 Go 1.26.1 或更新版本。

```sh
go build -trimpath -o chroxy .
./chroxy
```

| 入口 | 默认地址 |
| --- | --- |
| HTTP 与 HTTPS CONNECT | `127.0.0.1:8888` |
| SOCKS5 | `127.0.0.1:1080` |
| 管理页面与 API | `http://127.0.0.1:8890/` |

在自有调试客户端手动填写相应代理地址，然后打开进程输出中的管理地址。

代理和管理 API 可离线运行。浏览器页面使用作者的 [scripts](https://github.com/lsongdev/scripts) 和 [stylesheets](https://github.com/lsongdev/stylesheets)，从 `cdn.jsdelivr.net` 加载固定 Git 提交中的原生 ESM 和 CSS。前端无需 npm 安装或构建。浏览器需要能访问该 CDN，并信任这些脚本在管理页面内运行。

只在明确获准的设备、服务和测试流量中使用。三个端口均限制为数字回环地址。本机进程可以发起代理请求并访问管理接口。仅在信任本机其他进程时启用管理端，也可用 `-web off` 关闭。

## 查看流量

Traffic 默认铺满窗口。点击一条记录才展开详情，关闭后恢复全宽。窄屏下用详情页的「Back to traffic」返回列表。HTTP 记录可切换 Request、Response、Connection 和 Timing，连接与隧道记录显示 Connection 和 Timing。正文预览需按需加载，可切换文本、JSON 和十六进制。

列表以独立内存中的最新 1024 条记录作为实时窗口（正文预览有单独 8 MiB 内存预算，超限时仅淘汰旧预览），支持按目标、应用协议、入口、状态、连接和时间筛选。更新时保留选中项和正在查看的行。磁盘归档独立，存储关闭或故障时实时窗口仍可用。导航栏右侧的 ▶︎／Ⅱ 启停采集，代理继续转发。暂停保留已保存的历史，将进行中的记录标记为采集已暂停，并丢弃其未保存的预览。恢复后开始记录新的交换。启停状态只作用于当前进程，重启后默认采集。底栏显示占用及写入情况，也提供清空历史与已启用实例的公开 CA 下载。

## 配置和留存

用 `./chroxy -d ./chroxy-data` 指定数据目录，启动读取目录内的 [config.yaml 示例](config.example.yaml)（可省略）。数据库、正文日志和自动生成的 CA 均保存在此目录，不会自动改写配置。macOS/Linux 数据目录应为 0700；含私钥的配置文件或密钥文件应为 0600。

```yaml
inbound:
  - name: http
    type: http
    listen: "127.0.0.1:8888"
  - name: socks
    type: socks5
    listen: "127.0.0.1:1080"
outbound:
  type: direct
  # type: socks5
  # url: "socks5://127.0.0.1:1081"
web:
  listen: "127.0.0.1:8890"
inspection:
  decrypt: []
storage:
  enabled: true
```

- `inbound` 是入口数组，所有入口统一使用单一 `outbound` 对象；可选择 direct 或 socks5（配置 URL）。HTTP、SOCKS5 与 Web 监听均限数字回环地址，`web.listen: off` 可关闭管理面板。删除某个入口即可禁用它。
- 旧版 `listeners` / 旧式 `outbound.tcp` / `https` 配置及 CLI 仍兼容，不强制改写已有文件；新配置不要混用旧入口参数。若使用旧的短期多出口数组，迁移为一个 `outbound: {type: direct}`（或 SOCKS5 URL）对象并删除各入口的 `outbound` 字段。共享的 `-d`（兼容 `-data`）、`-web`、预览及留存参数可覆盖 YAML。新出口以 YAML 为准，不依赖环境变量。
- 默认保存于操作系统用户配置目录下的 `chroxy`。
- 默认记录连接、目标、时间、HTTP 方法与状态、字节数和媒体类型。命中查验范围的 HTTP 交换另记录 URL 路径、普通查询参数和有界的请求/响应头部（明确显示重复头、截断以及敏感凭据的遮蔽）；未命中的流量不记录这些详情。透传的 HTTPS CONNECT 和 SOCKS5 TCP 记录连接或隧道元数据。
- 新版正文预览直接复用 `inspection.decrypt` 查验范围；`inspection.preview-bytes` 控制每方向留存上限（0 关闭正文），旧配置的 `-preview-hosts` 仅保留兼容。支持所有 HTTP 正文类型，包括二进制和压缩内容；每个方向最多 64 KiB。记录原始传输字节，文本/JSON 可读显示，二进制和压缩内容默认以 Hex 显示。正文留存只受查验范围和大小上限控制，不因认证头部或 HTTP 状态跳过。头部凭据仍以遮蔽形式显示；正文可能含敏感信息，仅为自己的授权测试流量开启，避免在生产或共享设备上开启全域查验。
- 可设置 `storage.enabled: false` 禁用归档，不创建数据库或 WAL。启用时默认保留 7 天，磁盘预算 512 MiB。SQLite 保存元数据，独立的 tidwall/wal 日志保存预览。空间不足时优先逐段淘汰预览，历史可继续显示记录。归档独立队列满时只丢归档事件，不阻塞实时视图或正常转发。管理页显示归档丢弃、预览跳过和写入故障。
- 状态栏的「Clear traffic」会清空内存窗口与可用归档中的历史和预览，并丢弃清空前已入队的观察。底层文件系统的快照、备份和存储介质数据恢复不在此操作范围内。

## 协议识别

Traffic 的协议来自已解析的交换，或 SOCKS5 TCP 和 CONNECT 的有界前缀观察，原入口独立显示在 Connection 详情和高级筛选中。可识别明文 HTTP、HTTP/2 前言、DNS TCP 帧和 TLS 握手。TLS 的 HTTP ALPN 仅由客户端提出时，显示 `TLS · HTTP offered`。只有观察到 TLS 1.2 ServerHello 选定 HTTP ALPN，或已显式启用 HTTPS 调试并解析了 HTTP 交换，才显示 HTTPS。

识别不读取额外网络字节，不解密透传流量，也不保存识别缓冲中的样本。无法判断的流量显示 TCP 或 UDP。旧历史根据已知入口和协议展示，已保存的数据不会重新解析。

## HTTPS 调试

HTTPS 默认透传。查验模块先匹配 `inspection.decrypt`，仅命中且客户端发出支持 HTTP/1.1 的 TLS ClientHello 时，才请求证书模块提供证书。无匹配证书且未开启自动签发时透传。入口与证书来源均不决定查验范围。

```yaml
certificate:
  ca:
    cert: ca.pem
    key: ca.key
  sites:
    - cert: fixture.pem
      key: fixture.key
      domains: ["fixture.invalid"]
  auto-generate: true
  upstream-ca: origin-root.pem
inspection:
  decrypt: ["localhost", "*.fixture.invalid"]
```

- `cert` / `key` 支持 PEM 多行字符串或相对于数据目录的文件路径。CA 证书没有私钥时只能提供公开信任材料，不能动态签发；已提供的站点证书和对应私钥不需要 CA 私钥。若 `certificate.auto-generate: true` 且未配置 CA，首次启动生成并保存本实例的独立 CA；已有 CA 但仅提供公钥证书时不能开启自动签发。
- 指定站点证书优先，且必须覆盖对应 DNS/IP SAN；未填写 `domains` 时使用证书 SAN。证书未命中时，仅当 `auto-generate: true` 才动态签发。查验范围支持精确域名/IP 和 `*.example.invalid`（只匹配一层子域，不含根域）。
- `inspection.decrypt` 中单独的 `"*"` 表示明确授权全域测试；仅用于明确获准的隔离测试客户端，不用于日常浏览或系统代理。默认空列表，不请求站点证书，也不解密。
- 调试客户端需主动信任对应 CA，管理页底栏仅下载公开根证书。上游证书域名、证书链与有效期仍严格验证，`upstream-ca` 可附加自有测试端点的信任根。根私钥不通过 Web 暴露。
- [实验配置示例](config.example.test.yaml) 内嵌一对刻意公开的本地测试 CA PEM，仅可用独立临时目录和合成的 localhost 流量验证。不能把它安装进系统或日常浏览器的信任库，也不能用于生产。普通示例不包含私钥，不会默认开启 HTTPS 调试。
- HTTP/1.1 调试；除显式启用下方的 `boringfail` 实验外，证书锁定、mTLS 或客户端不信任时握手可能失败，不尝试绕过。HTTP CONNECT 和 SOCKS5 TCP 共用相同的查验处理。对未能确认 HTTP/1.1 支持的 TLS（包括仅 h2 或无 ALPN）、SNI 与目标不符、首包非 TLS、探测超时、非 HTTP 应用及服务端先发送数据的连接保持透传。普通 SOCKS5 明文 HTTP 目前只被动识别。暂停采集期间已建立的连接继续转发，新 CONNECT 透传。正文预览复用查验范围，由 `inspection.preview-bytes` 控制体积；敏感头部防护保持。

### CVE-2026-114015 实验（boringfail）

用于在明确授权、隔离的测试设备上复现 CVE-2026-114015 的畸形叶子证书实验；默认关闭，不能与 `certificate.ca`、`certificate.sites` 或 `certificate.auto-generate` 同时启用。

```yaml
certificate:
  boringfail: true
  boringfail-mode: validity  # validity 或 tbs-only
  # upstream-ca: origin-root.pem  # 私有测试源站仍可使用
inspection:
  decrypt: ["fixture.invalid"]  # 必须显式配置，实验仅命中此范围
```

- `validity`（默认）：破坏叶证书 validity 时间字段，对应 mitmproxy PR #8731。
- `tbs-only`：外层 SEQUENCE 只保留 TBSCertificate，对应 MitmCat / 原始 fake.go。
- 服务端返回 `[畸形叶子] + [上游真实证书链]`，使用每进程 ECDSA 攻击者密钥完成握手。存在漏洞的 Apple 客户端会跳过被 Security.framework 拒绝的畸形叶子，并校验索引 1 的真实证书。
- 上游真实链通过配置的 `outbound` 按 `host:port` 抓取并缓存（正缓存 6 小时、负缓存 30 秒、最多 256 项、并发合并），抓取失败时保持透传。
- 非漏洞客户端或证书锁定客户端会拒绝畸形叶子，不再能完成 MITM，此时按 `host:port` 自动 bypass 一段时间并透传；需要重新尝试时等待 bypass 过期或重启实例。
- 启用后启动日志会输出警告。`certificate.upstream-ca` 仍独立用于校验上游源站；实验抓链本身不依赖它。仅用于有授权的自有或实验室设备，禁止用于未授权流量。

旧 `-https-debug-targets` 和 `-https-lab` 作为迁移兼容入口保留，新版数组配置不需要特殊的 HTTPS 端口类型。上一版具名配置请将 `certificate.sign-domains` 迁移至 `inspection.decrypt`，按需要明确配置 `certificate.auto-generate`；将 `capture` 内容合并到 `inspection`，`retention` 改为 `storage`，删除 `inspection.preview-hosts`（正文按查验范围采集；必要时设 `preview-bytes: 0`）。程序不自动改写旧配置。

## SOCKS5 UDP 和 DNS

```sh
./chroxy -udp-targets 127.0.0.1:53535 -dns-targets 127.0.0.1:53535
```

在新版 YAML 中通过所选直连出口的 `udp-targets` 及 `inspection.dns-targets` 配置。UDP 默认关闭。启用后使用 SOCKS5 UDP ASSOCIATE，直连转发至显式列出的数字 IP 和端口。使用 TCP SOCKS5 上游时，UDP 配置会报错。每个 SOCKS5 入口最多 32 个关联，每个数据报正文最多 4096 字节，控制 TCP 断开或 30 秒无有效转发时回收。当前支持 IPv4 和 IPv6 地址帧，无分片重组或域名地址帧。

DNS 解码仅用于 `-dns-targets` 明确选定的 UDP 目标，它们必须同时在 `-udp-targets` 中。记录消息方向、事务 ID、操作、查询类型和响应码，查询名称、应答资源记录及原始载荷不落盘。未启用解码的允许目标照常转发。

## 验证

```sh
go test ./...
go test -race ./...
go vet ./...
```

自动化测试使用本机自建 HTTP、TLS、SOCKS5 端点，覆盖大响应完整转发、TLS 证书由客户端正常验证、认证 SOCKS5 上游、管理接口来源检查、采集启停、实时事件、预览上限、留存、清空和重启恢复。

HTTP/2 入站调试、WebSocket 流量解码、上游 SOCKS5 UDP 及系统网络配置留待后续。关于 SOCKS5 库边界、计量与超时见 [设计文档](docs/design.md)。
