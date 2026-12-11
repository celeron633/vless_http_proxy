# Python VLESS Vision HTTP Proxy

Python 3.11+ 实现的本地 HTTP/HTTPS 代理，基于原 `trojan_http_proxy` 项目的 HTTP、分流、PAC、日志、主备和后台管理代码改造。

**VLESS、Vision 填充/解填充、内层 TLS 识别和双向 DIRECT 切换全部由 Python 实现。运行时只有 Python 标准库，不调用 Xray、sing-box、Go 程序或第三方协议库。** `interop/vendor` 中的 Xray 仅作测试服务端，部署客户端时整个 `interop` 和 `tests` 目录都可以不带。

## 配置与启动

当前 `config.json` 是可编辑的示例，里面没有真实节点。修改以下字段后启动；JSON 结构与原 Trojan 项目一致，认证字段从 `password` 改为 `uuid`：

```json
{
  "listen": {"host": "127.0.0.1", "port": 8099},
  "server": {
    "name": "美国 | BWG | 01 | Vless",
    "host": "你的服务器地址",
    "port": 443,
    "uuid": "你的真实UUID",
    "vision": true,
    "tls": {
      "server_name": "证书对应的域名",
      "ca_file": null,
      "alpn": []
    },
    "client_fingerprint": "chrome",
    "udp": true
  },
  "routing_file": "routing.json",
  "timeouts": {"connect": 15, "headers": 15, "idle": 300},
  "limits": {"header_bytes": 65536, "max_connections": 2048},
  "log_level": "INFO"
}
```

`host` 是连接地址，`tls.server_name` 是 SNI/证书校验名；二者可以不同。自签证书可通过 `tls.ca_file` 指定受信任 CA 文件（相对路径相对于配置文件）。开启 TLS 时验证证书链与主机名；Vision 强制外层 TLS 1.3。

### Vision 开关与原始 VLESS

每个 `server` / `servers[]` 节点可以独立设置 `vision`，关闭 Vision 不会自动关闭 TLS：

| 配置 | 协议行为 | 示例文件 |
| --- | --- | --- |
| `"vision": true`，保留 `tls` 对象 | VLESS + Vision + TLS 1.3，带填充与 DIRECT 切换 | `config.example.json` |
| `"vision": false`，保留 `tls` 对象 | 原始 VLESS + TLS，外层支持 TLS 1.2/1.3；不发送 Vision flow、填充帧或 DIRECT 指令 | `config.vless.example.json` |
| `"vision": false, "tls": false` | 原始 VLESS + 裸 TCP | `config.vless-tcp.example.json` |

可以将 `tls` 对象中的 `"enabled": false` 作为 `"tls": false` 的等价写法；该字段省略时默认开启 TLS。裸 TCP 不加密 VLESS UUID、目标地址及隧道数据；目标本身的 HTTPS 加密仍由应用提供。Vision 与 `tls: false` 不能组合使用，配置检查会报错。

旧配置继续支持 `"flow": "xtls-rprx-vision"`（开启）与 `"flow": ""`（关闭）。建议新配置只使用 `vision`；若同时提供 `vision` 和 `flow`，二者必须一致，否则拒绝启动。两者都省略时保持此前的默认行为：开启 Vision。

服务端必须使用匹配的模式。关闭 Vision 不会让要求 `xtls-rprx-vision` 的服务端自动接受原始 VLESS；连接失败不会自动降级或关闭 TLS。Clash 导入会将源节点的 `flow` 转换为显式 `vision`，没有 flow 的节点导入为原始 VLESS。

支持 `uuid_env` 代替 `uuid`，从环境变量读取 UUID，二者只能设置一个。主备使用 `servers` 数组，参考 `config.failover.example.json`，不能同时设置 `server` 与 `servers`。

```powershell
python run.py --check
python run.py --config config.json
```

后台操作与原项目相同：

| 文件 | 功能 |
| --- | --- |
| `start-proxy.cmd` | 后台启动，无常驻控制台 |
| `status-proxy.cmd` | 查询进程状态 |
| `stop-proxy.cmd` | 停止本目录管理的实例 |
| `open-chatgpt.cmd` | 用独立 Chrome profile 和本地 PAC 打开 ChatGPT |

也可执行 `python manage.py start`、`status`、`stop`，支持 `--config`、`--runtime-dir`、`--log-dir`。工作目录无需固定。启停使用实例标识、进程创建时间及文件锁，防止 PID 重用或并发操作误停其他进程。日志在 `logs/proxy-YYYY-MM-DD.log`，按 UTC+8 日期分文件。

默认端口延续原项目的 **8099**；如果 Trojan 已占用此端口，可以先停 Trojan，或修改本项目的 `listen.port`。本项目不会替你终止占用端口的进程。

### 并发容量

默认 `limits.max_connections` 为 **2048**，可配置范围为 1–10000；这是同时活动的客户端连接数，不是每秒请求数。Windows 使用默认的 IOCP/Proactor 事件循环，已移除原来 Selector 循环对应的 200 连接限制。监听队列随连接上限增大（最大 4096），连接数达到配置上限时新请求返回 HTTP 503，已有连接继续工作。

每条代理隧道需要客户端侧与上游侧至少两个 socket，内存、CPU、系统句柄/端口资源和远端服务容量仍会影响实际吞吐。修改 JSON 后重启生效。原来的“8 路”只是最初的功能测试规模，并非协议并发上限。

独立高并发测试使用实际 `manage.py` / `run.py` 后台进程与本地 Xray 服务端，先保持所有 TLS 1.3 隧道同时在线，再一起做多轮数据回显，并检查超过上限返回 503：

```powershell
python tools/benchmark_concurrency.py --connections 1024
python tools/benchmark_concurrency.py --connections 2048 --handshakes 64
```

`--handshakes` 只限制同时进行的握手数量，不限制已建立隧道总数；开始回显前会验证目标端确实同时持有 `--connections` 条连接。报告保存在 `interop/concurrency-连接数.json`。本地压测包含测试客户端、目标服务、代理和 Xray 的开销，不能当作公网带宽保证。

2026-12-10，Windows / Python 3.14.6 / Xray 26.11.9 实测：1024 与 2048 条同时在线均成功，握手并行度为 64；2048 路各传输 3 轮 16 KiB 并逐字节验证，双向合计 192 MiB，零失败，超额连接返回 503。另一次 256 并行握手的突发测试发生连接重置，尚不能承诺该突发握手规模稳定；2048 是已验证的同时在线连接容量。

浏览器 HTTP 与 HTTPS 代理地址均为 `127.0.0.1:8099`。PAC 地址是 `http://127.0.0.1:8099/chatgpt.pac`。普通代理测试：

```powershell
curl.exe --proxy http://127.0.0.1:8099 https://chatgpt.com/ -I
```

## 分流与主备

`routing.json` 已从原项目复制：内网、localhost 和原有公司域名直连，原有 ChatGPT / OpenAI / Cursor 等域名走代理，其余默认直连。按需编辑，重启代理后生效。代理和 PAC 共用这一份规则。

支持 `direct` / `proxy` / `block`，按规则顺序首次匹配；支持 `domains`、`domain_suffixes`、`cidrs`、`ports`。同规则的域名/后缀/CIDR 是“或”，`ports` 对它们额外限制。只有 `ports` 的规则也有效。

默认 `resolve_domains: false`，代理域名由远端解析。开启它可让 CIDR 匹配域名解析结果，命中后固定所选 IP，但浏览器 PAC 无法准确表示这类 DNS 分流规则，PAC 端点会明确拒绝生成。

多节点默认通过隧道向 `failover.health_check.host:port` 做完整 TLS 握手来验证认证和转发能力。失败节点进入冷却，后续连接切换备用节点。已经开始传输的流不会自动重放或迁移。单节点的 HTTP CONNECT 200 只表示外层连接已建立，不能视作远端认证成功；可用 `python tools/check_upstreams.py` 做实际连通检测。

## GeoSite / domain-list-community

已支持 [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) 发布的 **`dlc.dat` / GeoSite 数据库**。纯 Python 标准库直接解析 protobuf 线格式，不需要 Xray、Go 或 protobuf 包。官方编译文件已经展开源目录中的 `include:` 与 affiliation，保留域名属性。本项目读取编译结果，不直接解析仓库的 `data/*` 源文件。

当前 `routing.json` 使用以下 GeoSite 分类：

```json
{
  "default": "direct",
  "resolve_domains": false,
  "geosite_file": "rules/geosite.dat",
  "rules": [
    {"action": "direct", "domains": ["localhost"], "cidrs": ["127.0.0.0/8", "10.0.0.0/8"]},
    {"action": "proxy", "geosite": ["openai", "cursor", "xai", "intercom"]}
  ]
}
```

这是缩略示例。实际文件已把 OpenAI、Cursor、xAI/Grok、Intercom 的重复域名整合为上述四个分类；同时保留原有内网、公司域名，以及 WorkOS、验证码、Anysphere 下载等补充规则。不为一个验证码域名启用整个 Cloudflare 分类，以免扩大代理范围。`geosite_file` 相对于 `routing.json` 所在目录解析；如果使用内联 `routing`，则相对于 `config.json`。部署客户端时建议保留 `rules/` 目录，避免首次启动重新下载。

规则列表也可写成 `"geosite": ["geosite:openai"]`；支持 `openai@ads` 按属性筛选，`openai@!ads` 排除属性，多属性使用“且”。当前使用不带属性过滤的 `openai`，因此整个分类都走代理。其他分类可按同样方式添加。数据库文件不存在时自动获取最新发布版；分类拼错、筛选结果为空、下载失败或校验失败时会拒绝启动，避免规则缺失后默默走默认直连。

支持 GeoSite 的 Full（精确域名）、RootDomain（域名及子域）、Plain（关键词）、Regex。精确域名不自动覆盖子域；后缀匹配必须有点号边界。正则限定为 Python 与浏览器 PAC 共同支持的 ASCII 子集，支持当前 `openai` 中的 Azure 动态域名表达式；Go 专属语法、模式标志、回溯引用和带量词分组会明确报错，不宣称与任意 RE2 表达式完全兼容。

加载配置时，如果引用的 `geosite_file` 不存在，会自动从 GitHub 获取最新 release，并下载该版本的数据库与 SHA-256 校验文件。通过哈希及全部已配置分类的验证后，完整文件才保存到配置指定的路径，缺失目录自动创建。前台启动、后台启动和 `--check` 都适用。

已有文件直接使用，不联网检查版本；已有但损坏或无权限读取的文件会报错，不自动覆盖。首次下载需要能访问 GitHub。启动后将数据库展开为固定规则快照，HTTP 代理与 PAC 共用它，处理代理请求时不下载规则。手动更新已有数据库：

```powershell
python tools/update_geosite.py
# 如果增加了其他分类，可一起校验后再替换文件：
python tools/update_geosite.py --groups openai github
```

更新工具从同一个 GitHub release 下载 `dlc.dat` 与 SHA-256 校验值，校验并验证所选规则后原子替换文件。可使用 `--tag RELEASE_TAG` 固定版本。发布版本、哈希和更新时间记录在 `rules/geosite.dat.json`。**更新后重启代理，并让浏览器重新加载 PAC。** 没有配置定时更新。

当前已下载 `20261210040053` 版，`openai` 分类包含 29 条规则。覆盖 ChatGPT/OpenAI 主站、资源、文件上传、API、Sora、Azure 动态服务及分类内语音域名；现有辅助规则补充 [OpenAI 网络文档](https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps) 中的登录、验证码等域名。

“ChatGPT 走代理”适用于使用本 HTTP 代理/PAC 的 TCP 流量，包含 HTTPS 与 CONNECT 内的 WSS。域名规则无法识别某个进程的所有流量，也不会接管 UDP/WebRTC、QUIC 或自行绕过系统代理的应用；仍不能保证所有语音 UDP 都走此代理。社区列表也可能落后于产品域名变化。

### 启动预加载与匹配性能

**分流在 Python 代理内部执行，PAC 只是可选的浏览器入口。** Cursor 等应用直接使用本地 HTTP/HTTPS 代理即可由内部 Router 决定 direct/proxy/block，不要求支持 PAC。

每个代理进程启动时读取一次 GeoSite 文件，展开所选分类，并建立内存索引。配置校验生成的 Router 直接交给代理使用；不会在代理初始化时重复解析数据库。监听端口就绪后、接受客户端前，为各监听地址生成并缓存 PAC 字节内容。

- 精确域名使用哈希集合。
- 域名后缀使用反向标签 Trie，按域名层级查询，不逐个扫描整个 GeoSite 域名列表。
- 关键词使用 Aho–Corasick 多模式索引；正则在启动时编译，仍逐条匹配。
- 仍按配置规则顺序首次命中，端口约束、直连例外和域名边界保持不变；CIDR 列表仍按顺序匹配。
- 路由结果使用有限容量 LRU 缓存，按规范化域名/IP 与端口区分。`routing.json` 的 `route_cache_size` 默认 4096，范围 0–65536，设为 0 关闭结果缓存。规则索引仍保留。开启 `resolve_domains` 时，域名决策不进入这个结果缓存，避免绕过 DNS TTL 或使用过期 IP。
- 请求处理与 PAC 获取不读取 GeoSite/JSON 文件、不检查文件时间戳、不重建索引。修改规则或更新数据库后重启生效。

这是参考 [Xray 域名 Trie](https://github.com/XTLS/Xray-core/blob/main/common/geodata/strmatcher/matcherset_domain.go) 等匹配器设计的 Python 实现，并非移植 Xray 的 MPH 内核，也不声称性能与 Xray 相同。

可运行 `python tools/benchmark_routing.py` 复现纯查找基准。报告在 `interop/routing-benchmark.json`。本机 10000 条合成后缀、末尾命中/未命中交替、关闭结果缓存的测试中，旧线性扫描约 389 μs/次，Trie 约 10.6 μs/次（约 36.7 倍）；热 LRU 约 9.7 μs/次。此结果不代表公网吞吐或所有规则分布下的加速比。

## 可选：导入 Clash 节点

手工填写 JSON 无需安装任何包。仅 YAML 导入需要 PyYAML：

```powershell
python -m pip install -r requirements-import.txt
python tools/import_clash.py nodes.yaml --name "美国 | BWG | 01 | Vless" --force
```

接受完整 Clash `proxies`、节点列表或单个节点。`--force` 备份旧 JSON 并只替换节点，保留监听、分流、日志等其他配置。生成的配置采用上述原项目格式。

## 支持边界

- `client_fingerprint: "chrome"` 是兼容性提示，启动时会警告：Python `ssl`/OpenSSL 的 ClientHello **不是 Chrome/uTLS 指纹**。可用 `"python"` 明确选择实际实现。如果服务端额外强制校验 Chrome 指纹，该环境不保证连通。
- 当前支持原始 VLESS + TCP、原始 VLESS + TCP/TLS、VLESS Vision + TCP/TLS；不支持 REALITY、WebSocket、gRPC、VLESS 新式加密或 Mux/XUDP。
- `udp: true` 仅保存节点能力信息；本地入口与原 Trojan 项目一样是 HTTP/HTTPS TCP 代理，没有 SOCKS UDP、TUN 或 CONNECT-UDP 功能，也不会转发 QUIC。
- Vision DIRECT 去除外层 TLS 后转发的仍是内层 TLS 密文。使用 Python 的异步字节转发，没有内核 splice/零拷贝性能保证。
- HTTP 入口限制在 loopback，支持 CONNECT、普通 HTTP 请求、Content-Length/chunked 请求体和连接/空闲超时。

## 实现

`vless_proxy/vless.py` 编解码 VLESS v0 请求头与响应头，处理每方向独立的 Vision 状态；`vision.py` 处理 UUID 标记、5 字节填充头、随机填充长度与跨片内层 TLS 识别。

`tls_stream.py` 使用 `SSLObject` + `MemoryBIO`，按完整外层 TLS record 送入 OpenSSL，避免底层读超前的数据被错误解密。收到 DIRECT 后，先交付最后一帧及已解密数据，再从原始 TCP 流继续读取；关闭时不发送会污染内层 TLS 的外层 close_notify。上行同样在完整内层 application-data record 边界发出 DIRECT，然后切换原始 TCP。

代码采用 `asyncio.Runner`、`asyncio.TaskGroup`、`asyncio.timeout`、冻结/slots dataclass、类型标注和 `IntEnum`。Python 3.14.6 / Windows 上验证，最低语法版本为 Python 3.11。

协议参考：[Xray Vision 源码](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/proxy.go)、[VLESS 编码](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/vless/encoding/encoding.go)、[官方 Vision 配置](https://github.com/XTLS/Xray-examples/tree/main/VLESS-TCP-XTLS-Vision)。参考实现用于确定线格式，客户端未集成其运行内核。

## 测试

开发测试证书由 `cryptography` 临时生成，客户端运行不需要它：

```powershell
python -m pip install -r requirements-dev.txt
python tools/download_xray.py
python -m unittest discover -s tests -v
```

下载器固定 Xray **v26.11.9 Windows x64**，并校验发行包 SHA-256：
`1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d`。

Xray 只绑定随机本地端口，临时证书只用于测试，测试结束后停止子进程并清理临时目录。新版本 Xray 默认禁止代理访问私网，测试服务端专门为 loopback 配置 allow 规则，以便验证本地 HTTP/TLS 目标。日志输出到 `interop/artifacts/xray-server.log`。

没有测试二进制时，真实 Xray 集成测试会显示 skipped，其余 Python 单元测试仍可运行；也可设置 `XRAY_BINARY` 使用其他平台上的 Xray 测试服务端。部署客户端时不用执行下载和安装开发依赖。
