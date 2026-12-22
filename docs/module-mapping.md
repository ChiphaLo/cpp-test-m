# Go → C++ 模块对照

上游版本：`AirportR/miaospeed@73799a5`。左列是上游 Go 文件或目录，右列是本仓库中对应的 C++ 实现。

## 入口与命令行

| Go | C++ | 说明 |
| --- | --- | --- |
| `main.go`, `cli.go` | `src/cli/main.cpp` | 子命令分发、`-version`、帮助文字 |
| `cli_server.go` | `src/cli/main.cpp`（`run_server`） | server 参数、`-demo` 链接、`-connect` 校验 |
| `cli_script.go` | `src/cli/main.cpp`（`run_script`） | |
| `cli_misc.go`, `utils/archive.go` | `src/cli/main.cpp`（`run_misc`）, `src/core/tar.{hpp,cpp}` | GeoLite2 下载与解包 |
| Go `flag` 包 | `src/core/flags.{hpp,cpp}` | 同样的语法、报错与帮助格式 |

## 协议与公共工具

| Go | C++ | 说明 |
| --- | --- | --- |
| `interfaces/api_request.go` 等请求结构 | `src/protocol/request.{hpp,cpp}` | 解析、ApiVersion 0–3 的签名形状 |
| `interfaces/api_response.go`, `interfaces/matrix.go` | `src/protocol/response.{hpp,cpp}` | gorilla `WriteJSON` 兼容输出 |
| `utils/challenge.go` | `src/core/challenge.{hpp,cpp}` | `SignRequest`、`hashMiaoSpeed`、base64 |
| json-iterator / encoding/json | `src/core/json.{hpp,cpp}` | 两种方言（转义、浮点格式与 Go 一致） |
| `utils/config.go` | `src/core/config.{hpp,cpp}` | `GlobalConfig`、路径规范化、`-connect` 解析 |
| `utils/logger.go` | `src/core/log.{hpp,cpp}` | 相同的级别前缀与时间格式 |
| `utils/constants.go` | `CMakeLists.txt`（版本号、BUILDTOKEN）, `src/cli/main.cpp`（LOGO） | |
| `github.com/google/uuid` | `src/core/uuid.{hpp,cpp}` | |

## 网络

| Go | C++ | 说明 |
| --- | --- | --- |
| `utils/dialer.go`, `utils/network.go` | `src/net/stream.{hpp,cpp}` | 带截止时间的 TCP/UDP、`-interface` 绑定 |
| `crypto/tls` | `src/net/tls.{hpp,cpp}` | OpenSSL；系统根证书 + 内嵌 `ca-certificates.crt` |
| `net/http` 客户端 | `src/net/http.{hpp,cpp}` | 重定向、chunked、gzip 透明解压、cookie |
| `net/url` | `src/net/url.{hpp,cpp}` | |
| `utils/dns.go`, `utils/mihomo_dns.go` | `src/net/dns.{hpp,cpp}` | 自定义 DNS 服务器查询；`mihomo://<base64 YAML>` 按其中的 hosts/nameserver 解析并改写节点地址（见 `src/vendors/clash.cpp`） |

## Vendor 与代理

| Go | C++ | 说明 |
| --- | --- | --- |
| `vendors/vendors.go`, `vendors/commons.go` | `src/vendors/vendor.{hpp,cpp}`, `src/vendors/request.{hpp,cpp}` | |
| `vendors/local` | `src/vendors/vendor.cpp`（`LocalVendor`） | 额外支持 UDP |
| `vendors/invalid` | `src/vendors/vendor.cpp`（`InvalidVendor`） | |
| `vendors/clash` | `src/vendors/clash.{hpp,cpp}` | 解析单个 mihomo 节点 |
| mihomo `adapter/parser.go` | `src/proxy/registry.cpp`、`base.{hpp,cpp}` | 节点类型注册与公共选项 |
| mihomo `adapter/outbound` | `src/proxy/simple.cpp`、`shadowsocks.cpp` | SOCKS5、HTTP、Trojan、Shadowsocks |
| mihomo `adapter/outbound/{vmess,vless}.go`、`transport/vless`、sing-vmess `xudp.go`、`packetaddr` | `src/proxy/v2ray.{hpp,cpp}` | 传输选择、地址、VLESS v0、VMess 单目标 UDP、XUDP 与 packetaddr |
| mihomo `transport/vless/vision` | `src/proxy/vision.{hpp,cpp}`、`src/net/tls.cpp` | Vision 分帧、内层 TLS 识别、分方向切换直传和交付预读数据 |
| mihomo `component/tls`、uTLS REALITY | `src/proxy/tls.cpp`、`src/proxy/minitls.cpp` | REALITY X25519 握手、临时证书认证与 TLS 1.3 签名校验 |
| sing-vmess `client.go`、`protocol.go` | `src/proxy/vmess.cpp` | VMess AEAD 握手、响应认证、分块与 global-padding |
| quic-go、mihomo QUIC 传输 | `src/proxy/quic.{hpp,cpp}`、`src/net/tls_internal.hpp` | ngtcp2、TLS 1.3、单向流、双向流、DATAGRAM、拥塞控制和截止时间 |
| mihomo `adapter/outbound/hysteria2.go`、sing-quic `hysteria2` | `src/proxy/hysteria2.{hpp,cpp}`、`quic.cpp` | HTTP/3 认证、静态 QPACK、Salamander 与 Gecko、TCP、UDP 分片、端口跳跃与速率协商 |
| sing-quic `hysteria2/realm` 客户端 | `src/proxy/hysteria2_realm.{hpp,cpp}` | STUN、HTTP/1.1 与 HTTP/2 控制端请求、打洞与复用 UDP socket；不实现 Realm 服务端 |
| sing-quic `hysteria2/congestion` | `src/proxy/brutal.{h,c}` | Brutal 的丢包补偿、拥塞窗口与发送调度，使用锁定版 ngtcp2 的内部回调 |
| mihomo `adapter/outbound/tuic.go`、`transport/tuic/{v4,v5}` | `src/proxy/tuic.{hpp,cpp}` | v4 令牌、v5 TLS exporter、TCP、native / quic UDP 中继与 UoT |
| mihomo `adapter/outbound/mieru.go`、mieru `pkg/protocol`、`pkg/cipher`、`apis/trafficpattern` | `src/proxy/mieru.{hpp,cpp}` | 密钥与会话分帧、填充、低熵编码、流量模式推导及 TCP 控制帧分片、TCP 与 UDP 底层复用、UDP 会话独立重传及 UDP ASSOCIATE 专用载体 |
| mihomo `adapter/outbound/gost_relay.go`、`transport/gost` | `src/proxy/gost_relay.cpp` | TCP / 单目标 UDP、TLS、认证、forward、单流 smux |
| mihomo `adapter/outbound/x365.go`、`transport/x365` | `src/proxy/x365.cpp`、`xhttp.cpp` | X365 TCP 请求和响应头、XHTTP stream-one 及出站连接池 |
| mihomo `adapter/outbound/miu.go`、`transport/miu` | `src/proxy/miu.{hpp,cpp}` | PSK 令牌与认证头、设置帧、OPEN/DATA/END/RESET 帧、AnyTLS 格式的填充方案与按记录切分、服务端设置与填充更新、TCP 与 UoT v2 共用空闲通道池、后台预热与回收；声明 raw=0 |
| mihomo `adapter/outbound/openvpn.go`、`transport/openvpn` | `src/proxy/openvpn.{hpp,cpp}`、`lzo.{hpp,cpp}`、`netstack.{hpp,cpp}` | 配置校验、可靠控制通道（重传、确认、乱序缓冲）、tls-auth / tls-crypt / tls-crypt-v2、内存 BIO 上的 TLS、key method 2 与 TLS 1.0 PRF、PUSH_REPLY 与密码协商、AEAD 与 CBC+HMAC 数据通道、P_DATA_V1/V2、comp-lzo 分帧与 LZO1X 解压、保活、服务端重协商；不主动发起重协商 |
| mihomo `adapter/outbound/sudoku.go`、`transport/sudoku` | `src/proxy/sudoku*.{hpp,cpp}`、`go_rand.{hpp,cpp}` | 谜题编码、紧凑下行、KIP 握手、记录层换钥、HTTP mask、HTTP/1.1 keep-alive 池、断链后重开下行、显式 TCP 复用与 UoT；码表洗牌复刻 Go `math/rand` |
| mihomo `adapter/outbound/shadowquic.go`、`transport/shadowquic`、metacubex/jls-quic-go | `src/proxy/shadowquic.cpp`、`quic_jls.{hpp,cpp}`、`quic.cpp` | QUIC v1/v2、带认证约束的版本协商及 JLS 认证，TCP 和数据报 / 单向流 UDP 跨拨号复用，Brutal 扩展协商、收包窗口、单向流限额与路径 MTU 发现 |
| mihomo `adapter/outbound/masque.go`、`transport/masque`、metacubex/connect-ip-go | `src/proxy/masque.cpp`、`netstack.cpp`、`quic.cpp` | 固定 ECDSA 公钥的双向认证、HTTP/3 CONNECT-IP（数据报、路由通告、发送节奏）、HTTP/2 capsule 模式、h3-l4proxy 普通 CONNECT 与 QUIC 复用；隧道内 TCP/UDP 走 lwIP |
| mihomo `adapter/outbound/wireguard.go`、wireguard-go `device`、metacubex/amneziawg-go `device_v1` 与 `device` | `src/proxy/wireguard.cpp`、`netstack.{hpp,cpp}` | Noise IKpsk2 握手、cookie、换钥与保活、多对端按 allowed-ips 选路、reserved；AmneziaWG v1/v1.5/v2 的垃圾包、消息填充、类型范围与 i/j 特征包，v3 的头部保护、随机尾部、内容填充、v3 标签与计时项 |
| sing `common/uot` | `src/proxy/uot.hpp` | TUIC 与 Shadowsocks 共用的 UoT v1/v2 帧和多目标 UDP 关联 |
| mihomo `transport` | `src/proxy/transport.cpp`、`tls.cpp`、`mux.cpp` | WebSocket、HTTP、HTTP/2、gRPC、TLS 与复用 |
| mihomo `transport/xhttp` | `src/proxy/xhttp.{hpp,cpp}`、`xhttp_h3.{hpp,cpp}` | 三种模式与 auto、HTTP/1.1 / HTTP/2 / HTTP/3、padding 与 obfs、session / seq / 上行数据 placement、download-settings、reuse-settings 与 HTTP/2 / QUIC 保活 |
| mihomo `transport/mkcp` | `src/proxy/mkcp.{hpp,cpp}`、`transport.cpp` | VMess 的 mKCP 传输：段格式、简单认证 / AES-GCM、五种伪装头、发送 / 接收窗口、ACK 与快速重传、RTT/RTO、拥塞控制、关闭状态机 |
| mihomo `transport/tlsmirror` | `src/proxy/tlsmirror.{hpp,cpp}`、`plugins.cpp`、`minitls.cpp`（TLS 1.2）、`xhttp.cpp`（RoundTripper） | VMess 的 `tlsmirror-opts`：载体握手镜像、隐藏记录的 AES-GCM 加解密、TLS 1.2 显式随机数、填充、序列水印、延迟首写、连接登记、内嵌流量生成器 |
| mihomo `transport/mekya` | `src/proxy/mekya.{hpp,cpp}`、`mkcp.cpp`、`xhttp.cpp` | VMess 的 Mekya：带会话 ID 的 HTTP/1.1 或 HTTP/2 数据包轮询；mKCP 负责排序与重传 |
| mihomo `transport/kcptun`、metacubex/kcp-go、metacubex/smux、golang/snappy | `src/proxy/kcptun.cpp`、`twofish_tables.inc`、`mux.cpp` | KCP 流模式 ARQ 与四种模式预设、kcp-go 的 FEC 包头与 Reed-Solomon 编解码、14 种整包加密（CFB 固定 IV + CRC32、AES-GCM、Salsa20、XOR 表）、snappy 分帧、smux v1/v2 与保活；不做多会话复用 |
| mihomo `transport/vmess/tls.go`（`StreamTLSConn` 的 ShadowTLS / Restls / JLS 分支） | `src/proxy/plugins.cpp`（`parse_tls_security`、`tls_security_handshake`）、`tls.{hpp,cpp}` | Trojan、VMess、VLESS、AnyTLS 的 `shadow-tls-opts` / `restls-opts` / `jls-opts`：随 `TlsConfig` 进入所有走 TLS 的传输，拨号时取当时的 SNI 与 ALPN；安全模式互斥检查与 mihomo 文字一致 |
| mihomo `transport/restls`、metacubex/restls-client-go v0.1.9 | `src/proxy/restls.cpp`、`minitls.{hpp,cpp}`、`plugins.cpp` | TLS 1.3（经 minitls 的会话 ID、首条加密记录掩码与 Finished 记录钩子）与自带 TLS 1.2 ECDHE 客户端的握手认证、Restls 记录的 MAC / 长度掩码 / 命令、脚本解析与回复机制、TLS 1.2 GCM 计数器、证书指纹与 name-cert-verify；Shadowsocks / Snell 插件与 AnyTLS `restls-opts` |
| mihomo `transport/jls`、metacubex/jls-tls `jls.go` | `src/proxy/minitls.{hpp,cpp}`、`plugins.cpp` | JLS 伪随机数（AES-256-GCM、32 字节 nonce、避开降级标记与 HRR 后缀）、ServerHello 认证、认证后跳过伪装证书校验；Shadowsocks / Snell 插件与 AnyTLS `jls-opts` |
| mihomo `component/ech`、Go `crypto/tls` ECH 客户端 | `src/proxy/hpke.{hpp,cpp}`、`minitls.{hpp,cpp}`、`tls.cpp`、`quic.cpp`、`net/dns.cpp` | `ech-opts`、HTTPS 记录查询、HPKE 与接受确认；OpenSSL 4 提供 TCP / QUIC ECH，原生 TCP 支持 HelloRetryRequest；内置 TCP 实现不支持 HelloRetryRequest，两种 TCP 实现都不会自动应用 retry configs 重连 |
| mihomo `adapter/outbound/singmux.go`，metacubex/sing-mux | `src/proxy/singmux.{hpp,cpp}` | 包装任意出站；smux v1、yamux、h2mux、填充、UDP 与 Brutal 带宽交换；在兼容载体上支持会话池 |

## 测试宏与结果项

| Go | C++ |
| --- | --- |
| `service/macros/macros.go` | `src/macros/macro.{hpp,cpp}` |
| `service/macros/ping` | `src/macros/ping.cpp` |
| `service/macros/speed` | `src/macros/speed.cpp`（下载与上传） |
| `service/macros/udp` | `src/macros/udp.cpp`（STUN NAT 类型） |
| `service/macros/geo`, `utils/maxmind.go` | `src/macros/geo.cpp` |
| `service/macros/script`, `service/macros/hijack`, `sleep`, `invalid` | `src/macros/macro.cpp` |
| `service/matrices/*`（全部 18 个目录） | `src/matrices/matrix.{hpp,cpp}` |

## 脚本引擎

| Go | C++ | 说明 |
| --- | --- | --- |
| `engine/engine.go`, `engine/helpers` | `src/engine/vm.{hpp,cpp}` | goja → QuickJS-ng |
| `engine/factory/{print,fetch,netcat}.go` | `src/engine/vm.cpp` | 宿主函数 |
| `engine/embeded/*.js` | `resources/*.js` | 原样复制，编译时嵌入 |

## 服务层

| Go | C++ | 说明 |
| --- | --- | --- |
| `service/server.go` | `src/service/server.{hpp,cpp}`, `src/service/session.{hpp,cpp}` | 监听、路径校验、会话流程 |
| `service/taskpoll/{controller,item}.go` | `src/service/taskpoll.{hpp,cpp}` | |
| `service/testingpollitem.go`, `service/runner.go`, `service/task.go` | `src/service/session.{hpp,cpp}` | |
| `service/reverse.go`, `interfaces/reverse.go` | `src/service/reverse.{hpp,cpp}` | `msr-v1` |
| `utils/ipfliter`, `utils/structs/ipfliter.go` | `src/service/ipfilter.{hpp,cpp}` | |
| gorilla/websocket | `src/service/ws.{hpp,cpp}` | Boost.Beast |
| `preconfigs/certs.go`, `preconfigs/embeded.go` | `src/service/tls_server.{hpp,cpp}`, `cmake/EmbedResources*.cmake` | |

## 未移植

| Go | 原因 |
| --- | --- |
| `net/http/pprof`（`-pprof`） | Go 运行时专有；参数保留但不生效 |
| `android/`, `docker/`, `miaospeed.sh`, `Makefile` | 打包脚本，不属于程序本身 |
| mihomo 的 Direct、DNS、Reject、Rematch、Tailscale、ZeroTier、EasyTier | 不在上游 miaospeed 的 `interfaces.AllProxyTypes` 白名单；GostRelay、X365、TrustTunnel 等白名单类型均有原生出站，选项差异见 README |
