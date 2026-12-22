# miaospeed (C++20 port)

这是 [AirportR/miaospeed](https://github.com/AirportR/miaospeed) 的 C++20 重写版本，移植自上游提交
`73799a5`。目标是在**线协议上与 Go 版完全兼容**：同样的 WebSocket 请求/响应 JSON、同样的请求签名
（json-iterator 字节级一致）、同样的反向连接协议 `msr-v1`，以及同样的命令行参数和提示文字。
现有的 miaoko / koipy 等客户端无需修改即可连接。

> 本项目是上游 miaospeed 的衍生作品，按 **GNU AGPL-3.0** 发布（见 `LICENSE` 与 `NOTICE`）。
> 原作者与版权归属上游项目；本仓库的所有改动同样以 AGPL-3.0 提供。

## 构建

在 Linux 上构建，需要 CMake ≥ 3.20、支持 C++20 的编译器（如 GCC 13）、OpenSSL ≥ 3.5、zlib。
默认启用 QUIC，CMake 会下载并校验 ngtcp2 v1.26.0 的源码。使用 OpenSSL 3.0–3.4 时，可在配置阶段加上 `-DMIAOSPEED_WITH_QUIC=OFF`，此时不构建 Hysteria2 和 TUIC。
以下依赖优先使用系统包，找不到时由 CMake 自动下载：Boost（Asio + Beast，仅头文件）、yaml-cpp、
nghttp2、BLAKE3、GoogleTest。QuickJS-ng 通过 FetchContent 获取。libmaxminddb 为可选项（缺失时 `-mmdb` 不可用）。

```bash
# Debian 13 或提供 OpenSSL 3.5 以上版本的发行版
sudo apt install build-essential cmake ninja-build libssl-dev zlib1g-dev \
    libboost-dev libyaml-cpp-dev libmaxminddb-dev libnghttp2-dev libgtest-dev
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

常用 CMake 选项：

| 选项 | 说明 |
| --- | --- |
| `MIAOSPEED_VERSION_STRING` | 上报给客户端的版本号，默认 `4.6.X` |
| `MIAOSPEED_BUILD_TOKEN` | 编译期签名令牌（对应上游 `utils/embeded/BUILDTOKEN.key`），必须与客户端一致 |
| `MIAOSPEED_TLS_DIR` | 存放 `*.crt` / `*.key` 证书对的目录，编译时嵌入，供 `-mtls` 使用（对应上游 `preconfigs/embeded/tls`） |
| `MIAOSPEED_BUILD_TESTS` | 是否构建测试，默认 `ON` |
| `MIAOSPEED_WITH_QUIC` | 使用 ngtcp2 和 OpenSSL 的 QUIC TLS 回调构建 Hysteria2、TUIC，默认 `ON` |

## 使用

命令行与 Go 版一致：

```bash
./build/miaospeed -version
./build/miaospeed server -bind 0.0.0.0:8765 -token YOUR_TOKEN -path /secret -mtls
./build/miaospeed server -connect wss://panel.example.com/reverse -token YOUR_TOKEN   # 反向连接
./build/miaospeed server -demo
./build/miaospeed script -file test.js
./build/miaospeed misc -maxmind-update-license YOUR_LICENSE
```

C++ 扩展：`server -maxconnections 32` 限制入站 WebSocket 并发数（默认 32，含握手；0 不限）。达到上限时暂停接受新连接，等待系统监听队列中的连接可能超时。入站升级后首条请求限时 15 秒；反向连接池不受此限制。该选项不限制单批任务的节点数或测速线程数。

`-tasklimit`（默认 1000，0 不限）按批次限制测速和连通性队列中合计尚未完全分发的任务。队列满时返回 `task queue is full or stopped`。运行中的节点另受调度并发度限制。断开连接会释放入站名额并通知任务停止；取消是协作式的，第三方库内的阻塞操作未必立即退出。

WebSocket 接收队列达到 16 条或 32 MiB 后暂停读取，降到不超过 8 条且不超过 16 MiB 再恢复。32 MiB 是暂停阈值，不是硬上限；单条消息仍允许达到 256 MiB。暂停读取期间不发送保活 Ping，也不把未读的 Pong 判成心跳超时；恢复后重新计时。持续积压 60 秒仍未恢复则关闭连接。

资源预算（两个队列共享）：排队及在执行的批次累计最多 50,000 个节点、256 MiB 原始请求字节，直到最后一个工作线程完成结果回调才退还；这不是进程 RSS 或结果字节的硬上限。`-tasklimit 0` 只解除批次数限制。单批最多 10,000 节点、256 个脚本、256 个矩阵项，下载/上传线程上限分别为 256/64，单向测速时长最多 120 秒，Ping 次数最多 999。超出单批限制返回 `task exceeds backend resource limits`。

调度并发计入完成回调。断连和停止会通知 UDP 与脚本工作线程；媒体脚本按全局 `MIAOKO_SCRIPT_CONCURRENCY`（默认 32，范围 1–64）先取得许可再并发执行。媒体脚本未给执行时限时默认 30 秒，地理脚本 30 秒，矩阵解析和格式化脚本 5 秒。VM 中断检查不等同于强制终止宿主库调用。

### 高吞吐测速

默认保留上传每个 256 KiB 数据块前的 10 ms 等待。需要测上传吞吐上限时，给 `server` 同时传入 `-upload -unpaced-upload`。只传后者不会启用上传。该模式不改变 API、统计口径或协议验证，会显著增加带宽、CPU 和流量消耗；`-speedlimit` 仍仅针对下载。请只在授权且有流量预算的环境中开启。回滚时去掉 `-unpaced-upload` 并重启。

高吞吐路径复用固定的 HTTP 上传块、直接读取 HTTP 响应体，TCP 连接建立后直接在套接字上非阻塞读写，等待时保留截止时间、取消和中断逻辑。以约 130 Mbps 以上的速率读满 1 MiB 后，连接改为成批唤醒：每次最多多等 1 ms，速率降下来后自动退出。TLS 通过自定义 OpenSSL BIO 把密文直接读入 OpenSSL 的预读缓冲，每次只交付完整记录；Vision 仍用逐记录模式。Shadowsocks TCP 在调用方缓冲区放得下时直接解密到该缓冲区，认证失败会清除已写入的内容。Shadowsocks TCP 在单个连接的单向有序数据流内复用 OpenSSL 上下文，按记录更新 nonce 并校验认证标签；UDP 和通用接口不共用可变状态。

## 已实现

- **协议层**：请求解析与签名（含 ApiVersion 0–3 的不同签名形状）、响应 JSON（字段顺序、HTML 转义、
  `null` 与空数组的区分都与 Go 一致）。
- **服务层**：入站 WebSocket 服务（TCP / Unix socket，`-mtls` TLS，可选客户端证书校验）、IP 白名单、
  bot 白名单、`-nospeed` / `-upload` 开关、测速队列与连通性队列（并发度、暂停、加权轮转、退出语义与 Go 相同）、
  `msr-v1` 反向连接（连接池、心跳、空闲回收、控制链路扩缩容）。
- **测试项**：全部上游 matrix —— `TEST_PING_*`、`TEST_HTTP_CODE`、`SPEED_*` / `USPEED_*`、`UDP_TYPE`（STUN NAT 类型）、
  `GEOIP_INBOUND` / `GEOIP_OUTBOUND`（在线查询或本地 mmdb）、`TEST_HIJACK_DETECTION`、`TEST_SCRIPT`、`DEBUG_SLEEP`。
- **脚本引擎**：QuickJS-ng 运行上游的 `predefined.js`、默认 GeoIP / IP 脚本，提供 `print`、`console`、`fetch`、`netcat` 等宿主函数。
- **代理（Clash vendor）**：解析 mihomo 单节点 YAML，上游 miaospeed 白名单里的 23 种代理全部原生实现（Shadowsocks、ShadowsocksR、Snell、SOCKS5、HTTP、VMess、Trojan、VLESS、Hysteria、Hysteria2、TUIC、WireGuard、SSH、Mieru、AnyTLS、Sudoku、Masque、TrustTunnel、GostRelay、ShadowQuic、X365、Miu、OpenVPN），各自的选项与传输见下文；DNS 服务列表包含 `mihomo://<base64 YAML>` 时，按其中的 hosts/nameserver 解析并改写节点 `server`，同时保留原域名用于 SNI。
- **命令行**：`server` / `script` / `misc` / `-version`，参数解析行为与 Go `flag` 包一致。

## VMess 与 VLESS 的支持范围

两种协议共用 `network` 传输层，可配置 `tcp`、`ws`、`http`、`httpupgrade`、`h2`、`grpc`、`xhttp` 和 TLS。
VMess 另有 `network: mkcp`（或 `kcp`）：按 mihomo 的 `transport/mkcp` 实现 V2Ray mKCP，`mkcp-opts` 的 `mtu`、`tti`、`uplink-capacity`、`downlink-capacity`、`congestion`、`write-buffer`、`read-buffer` 决定窗口与重传，`seed` 为空时用 FNV-1a 简单认证、否则用 AES-128-GCM，`header` 支持 `srtp`、`utp`、`wechat-video`、`dtls`、`wireguard` 伪装头，可再叠加 TLS。关闭连接时直接向对端发送终止段，不等 mihomo 那样的慢关闭流程。

VMess 的 `network: mekya` 将原生 mKCP 数据包装入带会话 ID 的 HTTP POST，支持 h2c、TLS 上的 HTTP/2 和 HTTP/1.1。`mekya-opts.url` 决定 HTTP 请求 URL；实际仍连接节点的 `server:port`。支持 `h2-pool-size`、`max-write-delay`、`max-request-size`、`polling-interval-initial` 和嵌套的 `kcp`。客户端限制并发请求和缓冲；接收请求中断后，遗漏的包由 mKCP 重传。
`httpupgrade` 使用 HTTP/1.1 Upgrade 建立不带 WebSocket 分帧的双向字节流；可通过 `httpupgrade-opts.host`、`path` 和 `headers` 配置请求。
`xhttp` 由 `src/proxy/xhttp.cpp` 实现，支持 `stream-one`、`stream-up`、`packet-up` 和 `auto`，HTTP 版本随 `alpn` 选择：默认 HTTP/2（TLS 或明文 h2c），`[http/1.1]` 为 HTTP/1.1，`[h3]` 为 HTTP/3（需 TLS，QPACK 只用静态表）。支持浏览器默认头、Referer 或 obfs padding（header / query / cookie，`repeat-x` 与按 HPACK Huffman 长度调整的 `tokenish`）、session / seq / 上行数据的位置与分块、`session-table`、`session-length`、自定义上行方法和 `download-settings`。

`reuse-settings` 在三种 HTTP 版本上都可以跨拨号复用，支持 `max-concurrency`、`max-connections`、`c-max-reuse-times`、`h-max-request-times` 和 `h-max-reusable-secs`。和 mihomo 一样，按隧道借用次数而非每个 POST 计请求额度；独立下行使用自己的池，未覆盖的设置继承上行。连接达到寿命或次数上限后停止接收新拨号，不中断已有隧道。`h-keep-alive-period` 控制 HTTP/2 和 QUIC 的协议级保活（默认分别为 45 秒、10 秒，负值关闭）；HTTP/1.1 不为保活发送额外请求。
GostRelay 支持 TCP 与可选 UDP、用户名/密码认证、forward 模式和 TLS。UDP 在首次发送时解析目标并建立单目标关联；`mux: true` 按 mihomo 为每次拨号建立单流 smux 封装，不跨拨号复用。
X365 仅支持 TCP，使用 XHTTP `stream-one`，与 VMess/VLESS 一样支持 `reuse-settings`；服务端须理解 X365 请求和响应头。
TrustTunnel 默认走 TLS 上的 HTTP/2 CONNECT，`quic: true` 时走 HTTP/3 CONNECT（ALPN 须含 `h3`），`udp: true` 时 UDP 经魔术地址 `_udp2` 的隧道分帧传输。两种 HTTP 版本的 TCP 和 UDP CONNECT 都共享各自的出站连接池：优先复用活跃流最少的连接，默认最多 8 条连接、达到 5 条活跃流时可扩容；支持 `max-connections`、`min-streams`、`max-streams` 和 `health-check`（7 秒间隔的认证 `_check`）。不活跃的连接 30 秒后回收，达到对端流上限时等待。不使用 ICMP 隧道。
节点必须提供 `uuid`。自定义字符串 ID 按上游规则映射为 UUIDv5。
VMess、VLESS（`tls: true` 时）与 Trojan 可以用 `shadow-tls-opts`、`restls-opts` 或 `jls-opts` 代替普通 TLS，与 mihomo 的 `vmess.StreamTLSConn` 一样作用于 tcp、ws、http、h2、grpc、httpupgrade 和 xhttp（HTTP/3 除外），沿用节点的 `servername`/`sni`、ALPN 与证书选项；与 REALITY 互斥，VLESS Vision 不能叠加在这三种之上（与 mihomo 相同，拨号时报错）。

VMess 还可以用 `tlsmirror-opts`（mihomo 的 `transport/tlsmirror`）：先和服务端 `dest` 指向的真实网站完成一次普通 TLS 握手（载体），再把 VMess 数据加密成额外的 TLS 应用数据记录插在载体连接里；服务端把这些记录取出，其余记录照常转发给真实网站。支持 `primary-key`、`explicit-nonce-ciphersuites`（TLS 1.2 显式随机数套件）、`defer-instance-derived-write-time`、`transport-layer-padding`、`sequence-watermarking-enabled`、`connection-enrolment`（经本节点自身向控制主机登记连接）和 `embedded-traffic-generator`（在载体上按步骤发 HTTP/1.1 或 HTTP/2 请求，`connection-ready` 的步骤完成后才开始传数据）。设置了 `explicit-nonce-ciphersuites` 时，载体改用自带的 TLS 客户端：mihomo 要求 TLS 1.2 AES-GCM 的显式随机数像 Go 一样从 0 开始计数，OpenSSL 的起始值是随机的；同理，真实网站若是 OpenSSL 一类的 TLS 1.2 服务端，mihomo 自己也无法在这种载体上建立隐藏通道。

| 协议 | 配置 | 开启 `udp: true` 后 |
| --- | --- | --- |
| VMess AEAD | `alterId: 0`，`cipher` 可用 `auto`（默认）、`aes-128-gcm`、`chacha20-poly1305`、`none` 或 `zero` | 默认单目标，每包 1–15000 字节。多目标可用 XUDP 或 packetaddr |
| VLESS v0 | `flow` 留空或使用下述 Vision 配置，`encryption` 留空或设为 `none` | 默认使用 XUDP，可在同一连接上切换目标 |

STUN 映射测试需要切换目标地址。VMess 单目标模式下切换会报错，建议为支持 XUDP 的节点显式开启该模式。
VMess 加密数据流每个方向最多使用 65536 个分块，达到上限后停止收发该方向的数据，避免重用 nonce。
VMess 和 VLESS 都支持 `packet-encoding: packetaddr`（也可写作 `packet` 或设置 `packet-addr: true`）：同一个 UDP 关联可以收发多个 IP 目标，域名不能直接写入 packetaddr 帧。两者仍支持 XUDP。VMess 的 AES-GCM 和 ChaCha20-Poly1305 流支持 `global-padding`；旧版 VMess 和 `authenticated-length` 尚不支持。`smux` 见下文 sing-mux 一节。

### VLESS Vision 与 REALITY

以下是同时启用两项功能的单节点模板。请用服务端提供的地址、UUID、域名、公钥和 short-id 替换示例值。

```yaml
name: vless-vision
type: vless
server: 192.0.2.1
port: 443
uuid: "<UUID>"
network: tcp
udp: true
tls: true
servername: example.com
flow: xtls-rprx-vision
reality-opts:
  public-key: "<X25519 公钥>"
  short-id: "0123456789abcdef"
```

- 单用 Vision 时删除 `reality-opts` 整段，外层使用普通 TLS 1.3。Vision 要求 TCP 和 `tls: true`，也接受 `xtls-rprx-vision-udp443`。识别到受支持的内层 TLS 1.3 会话后，收发两个方向可分别切换到直传，其他数据仍经外层 TLS 传输。
- 单用 REALITY 时删除 `flow`。需要 `tls: true` 和域名形式的 SNI，使用 IP 连接时请填写 `servername`。公钥为不带填充的 Base64URL 编码的 32 字节 X25519 公钥。short-id 可省略或写成 0–8 字节的十六进制字符串，建议始终加引号以保留前导零。
- 即使配置 `skip-cert-verify: true`，REALITY 仍校验临时证书、TLS 握手签名和 Finished。当前不支持 REALITY 叠加 WebSocket、ECH、客户端证书或证书指纹固定，也不支持 X25519MLKEM768。`client-fingerprint` 可解析，但不会精确复现指定的 uTLS 指纹。

## ECH（Encrypted Client Hello）

TLS 客户端按上游实际发出的握手配置 OpenSSL：代理节点的 TLS 和 QUIC 与 mihomo 所用的 metacubex/tls 一致（密钥交换依次为 X25519MLKEM768、SecP256r1MLKEM768、SecP384r1MLKEM1024、X25519、P-256、P-384、P-521，前两种 X25519MLKEM768 与 X25519 预先发送密钥；链接的 OpenSSL 缺少的组会跳过，例如 3.0–3.4 没有 ML-KEM 混合方案，也不能指定多个预先发送的密钥，这时依次为 X25519、P-256、P-384、P-521，只为 X25519 预先发送密钥；签名算法、TLS 1.2 / 1.3 密码套件及其顺序与 Go 相同；请求 OCSP 与 SCT；不用会话票据和 encrypt-then-MAC）。miaospeed 自身的测速、DNS 与延迟请求按 Go 标准库的握手（没有两种 SecP*MLKEM 混合方案，不带 ALPN），SNI 为 IP 时不发送 server_name。证书校验所需的根证书在第一次校验时才加载。OpenSSL 无法改动的部分仍与 Go 不同：扩展的排列顺序、TLS 1.3 套件排在 1.2 之前、ec_point_formats 多列出两种压缩格式、带 psk_key_exchange_modes、不带 signature_algorithms_cert。

基于 TCP 的 TLS 节点（Trojan、VMess、VLESS、AnyTLS、TrustTunnel、GostRelay、X365、HTTP/SOCKS over TLS 等）支持 mihomo 的 `ech-opts`：

```yaml
ech-opts:
  enable: true
  config: "<base64 ECHConfigList>"   # 留空则查询 HTTPS DNS 记录
  query-server-name: ""              # 可选，改用该域名查询 HTTPS 记录
```

- TCP 上默认使用启用 ECH 的 OpenSSL 4，可处理 HelloRetryRequest；未链接原生 ECH 或显式配置浏览器指纹时使用内置 TLS 1.3 客户端（`src/proxy/minitls.cpp`）。真实 SNI 和 ALPN 放在加密的内层 ClientHello 里，外层 SNI 是 ECHConfig 的 public name。
- 内置客户端支持 DHKEM(X25519)，KDF 为 HKDF-SHA256/384/512，AEAD 为 AES-128-GCM、AES-256-GCM 或 ChaCha20-Poly1305；从 ECHConfigList 中取第一个可用的 `0xfe0d` 配置。
- 证书按真实 SNI 校验，`skip-cert-verify` 与 `fingerprint` 照常生效。服务端未接受 ECH 时握手直接失败，不会退化为明文 SNI，也不会自动使用服务端下发的 retry configs。
- `config` 留空时通过系统解析器查询 HTTPS 记录（类型 65）的 `ech` 参数，结果缓存一分钟；mihomo 使用自己的 DNS 设置查询。
- QUIC 在链接启用了 ECH 的 OpenSSL 4 时使用库中的 ECH 实现；OpenSSL 3.5 仍可构建 QUIC，但配置 ECH 会明确报错。已用 Hysteria2 和 TUIC v5 双向互操作验证，错误的 ECHConfig 不会回退为明文 SNI。QUIC 还支持 `certificate`、`private-key` 和 `name-cert-verify`。JLS 不与 QUIC ECH 或客户端证书叠加。
- TCP 上的 ECH 不与 REALITY 或客户端证书叠加。内置客户端不支持 HelloRetryRequest 或内层 ClientHello 扩展压缩（`ech_outer_extensions`）；两种实现均不会自动使用 ECH retry configs 新建连接。

## Hysteria2 与 TUIC

以下各是一份独立的节点模板。请替换服务器地址、端口、SNI 和凭据。两个协议默认验证服务端证书，支持用 `fingerprint` 指定叶证书的 SHA-256 十六进制指纹。配置指纹后，即便开启 `skip-cert-verify` 也必须匹配指纹。

```yaml
name: hy2
type: hysteria2
server: example.com
port: 443
sni: example.com
password: "<密码>"
# 按实际链路填写带宽。留空时使用自动拥塞控制。
# up: 30 Mbps
# down: 100 Mbps
# 多个 UDP 端口转发到同一服务端时，可用以下两行启用端口跳跃。
# ports: "443,20000-20100"
# hop-interval: "15-30"
# 服务端开启 Salamander 时启用以下两行
# obfs: salamander
# obfs-password: "<混淆密码>"
```

```yaml
name: tuic-v5
type: tuic
server: example.com
port: 443
sni: example.com
uuid: "<UUID>"
password: "<密码>"
udp-relay-mode: native
congestion-controller: cubic
# 服务端支持 sing UoT 时，可启用以下选项。
# udp-over-stream: true
# udp-over-stream-version: 2
```

- Hysteria2 使用 HTTP/3 认证、双向流转发 TCP 和 QUIC DATAGRAM 转发 UDP。支持 Salamander 和 Gecko（`obfs: gecko`；`obfs-min-packet-size` / `obfs-max-packet-size` 默认 512 / 1200 字节）。转发的 UDP 载荷支持分片与重组，单个载荷上限为 4096 字节。
- Hysteria2 的 `realm-opts` 支持 STUN 地址发现、Realm 控制端协商、UDP 打洞，并用打洞的同一个 socket 发起 QUIC。与端口跳跃互斥。控制面支持 HTTP/1.1 和 HTTPS 上的 HTTP/2，接受独立的 `name-cert-verify`。部署时建议用启用证书校验的 HTTPS，保护控制端的 Bearer 令牌。
- **Brutal** 使用 `down` 向服务端声明接收速率，`up` 指定上传目标，裸数字以 Mbps 计。认证成功后，若 `up` 大于零且服务端未要求自动探测，客户端按 `up` 与服务端非零接收上限的较小值启用 Brutal。控制器根据 RTT、确认包和丢包调整拥塞窗口及发包间隔，丢包补偿最多增加 25% 的发送速率。未指定上传速率或收到 `auto` 时使用 BBR。
- **端口跳跃** 启用后，`ports` 优先于 `port`，后者可省略。支持单端口、闭区间以及用逗号或斜线分隔的组合，最多 28 段。所有端口须转发至同一个 QUIC 服务。每次拨号随机选择起始端口，后续跳跃保留同一个本地套接字与 QUIC 会话，仍接收上一端口的在途数据。`hop-interval` 可以是固定秒数或随机范围，默认 30 秒，最短 5 秒。测速结果中的代理地址使用端口集合的最小值，便于识别节点。
- TUIC v4 将模板中的 `uuid` 和 `password` 两行改为 `token: "<令牌>"`。v4、v5 均支持 `udp-relay-mode: native`（QUIC DATAGRAM）和 `quic`（每包一个单向流）。v5 原生 UDP 支持分片，v4 原生 UDP 超过协商的单包容量会报错。拥塞控制可选 `cubic`、`new_reno` 或 `bbr`。
- **UDP over stream** 在 TUIC v4、v5 均可用。`udp-over-stream: true` 优先于 `udp-relay-mode`，同一 UDP 关联的多个目标共用一条可靠双向流。服务端需要支持 sing UoT。`udp-over-stream-version` 省略或设为 `0`、`1` 时使用 v1，设为 `2` 时发送 v2 首包请求。该模式不受原生 DATAGRAM 分片上限约束，丢包重传可能延迟后续数据包。
- 和 mihomo 一样，Hysteria、Hysteria2 和 TUIC 的 TCP 拨号（以及 TUIC 的 UDP over stream）共用同一节点的一条已认证 QUIC 连接，每次拨号开一个新流；连接出错后下一次拨号才重新握手。每个 UDP 关联仍单独建立一个 QUIC 会话，支持在同一关联内切换目标。不发送 0-RTT 数据。
- QUIC 参数按上游所用的 quic-go 设置：首包和握手期间按 1280 字节发包，握手后路径 MTU 探测（未设 `disable-mtu-discovery` 时）最多到 1452 字节；空闲超时 30 秒；流量窗口、DATAGRAM 帧上限、对端可开流数、保活间隔按 mihomo 对各协议的设置（Hysteria2 8 MiB / 20 MiB 固定窗口、10 秒保活；TUIC、Hysteria 为 1.5 / 6.4 MiB 起、自动增长到 15 / 64 MiB，或按 `recv-window-conn` / `recv-window` 固定）；传输参数按 quic-go 的顺序编码（含一个 GREASE 参数，不发 version_information），UDP 套接字收发缓冲尽量调到 8 MB。

## WireGuard

WireGuard 在进程内完成 Noise IK 握手和数据加解密，隧道里的 TCP 与 UDP 由内置的 lwIP 用户态协议栈承载，不需要 TUN 设备或 root 权限。支持单个对端或 `peers` 列表（按 `allowed-ips` 最长前缀选对端）、`pre-shared-key`、`reserved`（三个数字或 base64，用于 WARP）、`mtu`（默认 1408）、`persistent-keepalive`、`ip` 与 `ipv6`。设置 `remote-dns-resolve: true` 和 `dns` 时，域名经隧道内的 DNS 服务器解析，否则用本机解析。密钥轮换和 cookie 回应按协议处理。

### AmneziaWG

配置 `amnezia-wg-option` 时按 AmneziaWG 收发，此时 `reserved` 不再写入也不再剥离，与 mihomo 相同。`version` 为 3 时按 amneziawg-go 的 v3 设备实现，其他取值（含省略）按 v1.x/v2 设备实现。

- **v1、v1.5、v2**：握手前发 `jc` 个长度在 `jmin`～`jmax` 之间的随机包；`s1`～`s4` 是加在初始化、响应、cookie 和数据包前面的随机字节；`h1`～`h4` 是四种消息的类型值，可写单个数或 `最小-最大` 范围（发送时在范围内随机取值，接收时按范围识别，值不大于 4 时沿用 WireGuard 原值）。`i1`～`i5` 和 `j1`～`j3` 用标签拼出握手前的特征包，支持 `<b 0x..>`、`<c>`、`<t>`、`<r N>`、`<rc N>`、`<rd N>`、`<wt 毫秒>`；`i` 包首次握手必发，之后每隔 `itime` 秒才再发，其余握手改发 `j` 包。
- **v3**：`jc`/`jmin`/`jmax`、`s1`～`s4`、`h1`～`h4` 同上（类型范围不限于大于 4，四个范围不能重叠）。`header-protection-key`（base64 的 32 字节）开启头部保护：以每个包填充的前 12 字节为 nonce，用 ChaCha20 加密握手消息整体和数据包的 16 字节头部，此时 `s1`～`s4` 至少为 12。`random-trailers` 在握手包后追加随机尾部、在数据包加密内容里随机填充；`content-padding-addition` 指定数据包加密内容的额外填充范围。`i1`～`i5` 使用 v3 标签（`b`、`t`、`r`、`rc`、`rd`、`d`、`ds`、`dz`），每次握手都发。`rekey-after-time`、`rekey-timeout`、`reject-after-time`、`keepalive-timeout`、`max-handshake-attempts` 可改默认计时；`disable-cookies` 只影响服务端，客户端接受但不起作用。
- 配置检查与 amneziawg-go 一致：类型值重叠、v1 下四种消息加填充后长度相同、特征包编号不连续、标签写错、开启头部保护时填充不足 12 字节等都在加载时报错。v3 专用项出现在非 v3 配置里，或 `j1`～`j3`、`itime` 出现在 v3 配置里，同样报错（mihomo 会在第一次拨号时由 amneziawg-go 报错）。

## OpenVPN

OpenVPN 按 mihomo 的 `transport/openvpn` 实现，连接 `dev tun` 的服务端，`proto` 可为 `udp` 或 `tcp`。控制通道在进程内完成可靠传输、TLS 握手（校验服务端证书链到 `ca`，且证书须允许 serverAuth，不校验主机名）和 key method 2 密钥交换；隧道里的 TCP 与 UDP 同样由内置的 lwIP 协议栈承载，不需要 TUN 设备或 root 权限。

- **认证**：客户端证书（`cert` + `key`）、`username` / `password`，或两者同时使用。服务端下发的 `auth-token` 会用于之后的重协商。
- **控制通道保护**：`tls-auth`（配合 `key-direction`，HMAC 算法跟随 `auth`）、`tls-crypt`、`tls-crypt-v2`。
- **数据通道**：AES-128/192/256-GCM、CHACHA20-POLY1305，以及 AES-CBC 配 `auth` 的 HMAC（MD5、SHA1、SHA256、SHA384、SHA512）。`data-ciphers` 与 `data-ciphers-fallback` 参与协商，服务端下发 `peer-id` 时使用 P_DATA_V2。
- **comp-lzo**：`comp-lzo: yes` 时按其分帧发送不压缩的数据，能解压服务端发来的 LZO 数据。不支持 `compress` / LZ4。
- **保活与重协商**：`ping` 未设置时按服务端下发的 `ping` 发保活包，`ping-restart` 超时后断开，下次拨号重新握手。服务端发起的密钥重协商（`reneg-sec`）不中断传输，旧密钥在 `tran-window`（默认 60 秒）内继续用于接收。客户端不主动发起重协商，与 mihomo 相同。
- `remote-dns-resolve: true` 和 `dns` 时经隧道内的 DNS 解析域名。`ip-stack` 只校验取值，统一使用 lwIP。

注意 OpenVPN 服务端的 `auth` 默认是 SHA1，而这里（与 mihomo 一样）默认 SHA256；使用 `tls-auth` 或 CBC 时两边需写成同一个值。

## Sudoku

Sudoku 按 mihomo 的实现把字节编码成数独提示格，再在其上跑带纪元换钥的 AEAD 记录层和 X25519 握手，TCP 与 UDP（经流内 UoT）都可用。支持四种 `table-type`、`custom-table` / `custom-tables`、`aead-method`、`padding-min` / `padding-max` 和紧凑下行。`key` 可以是普通口令、服务端公钥或私钥。

HTTP mask 支持 `legacy`、`stream`、`poll`、`auto`、`ws`，接受平铺选项和嵌套的 `httpmask`。显式 `multiplex: on` 时多条 TCP 流共用载体，UDP 仍单独使用 UoT。HTTPS 控制面使用 HTTP/1.1；`multiplex: auto` 复用已完整读完响应的 HTTP/1.1 连接，不合并逻辑会话。`stream` 和 `poll` 下行意外断开时会使用原会话令牌重开请求，但协议没有续传偏移，不能保证重放部分交付时丢失的字节。尚不支持加密 KIP 首包搭载、主动预连接或 HTTP/2 控制面。

## Mieru

Mieru 按 mieru v3.38 实现，`transport: TCP` 与 `transport: UDP` 两种底层都可用。UDP 底层自带序号、确认、退避重传与拥塞窗口，丢包时仍能完成传输。会话内先发 SOCKS5 风格的请求，再转发数据；`udp: true` 时 UDP 经 UDP ASSOCIATE 在会话内分帧转发。支持 `port` 或 `port-range`、`handshake-mode` 和 `traffic-pattern`。CONNECT 会话在 TCP 和 UDP 两种底层都支持 `multiplexing`；UDP 底层上的会话各自维护重传。UDP ASSOCIATE 独占载体，因为固定版本的 mihomo 按载体源地址而非会话 ID 关联回包，复用会串包。`traffic-pattern` 的 TCP 分片与休眠仅作用于会话控制帧，与 mieru v3.38 一致。

## Miu

Miu 按 mihomo 的 `transport/miu` 实现。每条 TLS 1.3 通道先发 PSK 的 SHA-256 令牌、填充和设置帧；同一时刻只用 OPEN、DATA、END 帧承载一条流，上行的前几个包按填充方案切成指定长度的 TLS 记录，服务端推送的新方案会继续生效。`udp: true` 时走 UoT v2，与 TCP 共用连接池。支持 `sni` / `servername`、`alpn`、`skip-cert-verify`、`fingerprint` 和 `reality-opts`（需同时设置 `client-fingerprint`）。

TCP 和 UoT 在双方完成 END 交换后才复用通道；流提前关闭时先发 RESET，只在限定时间内收到 END 才回收。每个出站最多保留 32 条空闲通道并定时清理；`idle-session-timeout` 默认 30 秒，最近回收的 4 条保暖至少 120 秒，也受服务端公布的空闲时限约束。第二次拨号与前一次间隔不超过 10 秒时，后台开始按 `min-idle-session`（默认 2）补充空闲通道；C++ 版串行预建。客户端声明 `raw=0`，不在外层 TLS 之外直传 raw 数据。

## sing-mux（`smux`）

与 mihomo 的 `adapter/parser.go` 相同，任何类型的节点只要设置 `smux.enabled: true`，都会套上一层 sing-mux（metacubex/sing-mux v0.3.12）：经该节点连接 `sp.mux.sing-box.arpa:444`，先发会话头，再在其上用 `protocol` 指定的 `h2mux`（默认）、`smux` 或 `yamux` 分出流。每条流的首包带上目标地址，服务端回状态字节，失败时报 `remote error: …`。

- `padding: true` 发版本 1 的会话头，并对两个方向的前 16 次读写加长度头和 256–767 字节随机填充。服务端的 `mux-option.padding` 要求填充时，未开启填充的会话会被拒绝。
- UDP 默认也走复用会话：一条流就是一个 UDP 关联，每个包都带目标地址，可以切换目标，节点本身不需要 `udp: true`。`only-tcp: true` 时 UDP 交回节点自身的实现。
- `brutal-opts` 在每个新会话上先做一次带宽交换，把 `down` 告诉服务端；服务端未开启或开启失败时拨号报 `brutal exchange: remote error: …`。与 Go 版一样，本地套接字设置 TCP Brutal 拥塞控制失败不影响连接，C++ 版直接跳过这一步。
- 已验证可安全交错读写的载体（普通 TCP/TLS、Shadowsocks、VMess、VLESS、Trojan，以及使用兼容底层的 WebSocket / HTTPUpgrade）支持会话池。TCP 和 UDP 优先复用符合 `max-connections` / `min-streams` 或 `max-streams` 限额的最少活跃会话。其他载体仍按拨号建会话；不主动发空闲 PING，`statistic` 不起作用。

## ShadowQuic

ShadowQuic 按 mihomo 的 `transport/shadowquic` 实现：QUIC（`quic-versions` 是按优先顺序排列的 `v1` / `v2` 列表，默认 v1）上的 TLS 1.3 握手用 JLS 认证，不需要服务端证书。OpenSSL 不允许改写 ClientHello 的随机数，因此这里用一个只支持 TLS 1.3 的小型客户端（`src/proxy/quic_jls.cpp`）接到 ngtcp2 上；认证失败时服务端会把连接转给 `jls-upstream`，客户端握手失败。

- 仅在收到 ngtcp2 校验通过的 Version Negotiation 后，按允许列表重试一次；超时或 TLS 认证失败不会触发降级。固定版 mihomo 的 JLS 服务端将不支持的初始包转给 `jls-upstream`，且不提供 v2 重试所需的 RFC 9368 认证版本信息；连接该版本的仅 v2 服务端时应将 v2 放在首位。
- TCP 用命令 `0x01`；UDP 默认走 QUIC 数据报（`0x03`），`udp-over-stream: true` 时走单向流（`0x04`）。
- `up` / `down` 不为空时，与 mihomo 一样在后台协商 Brutal：服务端回复后按协商速率发送，未回复或回复 `auto` 时保持 `congestion-controller` 指定的算法（`cubic`、`new_reno`、`bbr`，默认 cubic）。
- `keep-alive-interval`（毫秒）、`max-datagram-frame-size`（默认 1400）、`alpn`（默认 `h3`）生效。
- 支持 `recv-window-conn`（流级）和 `recv-window`（连接级），自定义值最高 64 MiB。支持 `disable-mtu-discovery`；`max-open-streams` 限制对端发起的单向流（最高 4096），不会开放未使用的对端双向流。
- TCP 和两种 UDP 模式共享出站的 QUIC 连接；流关闭不影响同一连接上的其他会话，连接失效时下次拨号重建。`zero-rtt`、`cwnd`、`bbr-profile` 和持续自动调节 Brutal/BBR 尚未实现。mihomo 所用的 quic-go 在 QUIC v2 下换密钥时仍用 `quic ku` 标签（RFC 9369 规定为 `quicv2 ku`），这里与之保持一致。

## Masque

Masque 按 mihomo 的 `transport/masque` 实现 Cloudflare WARP 的 MASQUE 接入：客户端用 `private-key` 的 ECDSA 密钥出示一张自签名证书，服务端证书必须带 `public-key` 指定的公钥（不校验证书链，`skip-cert-verify: true` 时连公钥也不校验）。`sni` 默认为 `consumer-masque.cloudflareclient.com`，`uri` 默认为 `https://cloudflareaccess.com`。

- `network` 留空或为 `h3`：HTTP/3 扩展 CONNECT（`:protocol cf-connect-ip`），先通告全部路由，IP 包放在上下文 ID 为 0 的 HTTP 数据报里。
- `network: h2`：TCP 上 TLS 的 HTTP/2 CONNECT（`cf-connect-proto: cf-connect-ip`），IP 包放在类型 0 的 DATAGRAM capsule 里。
- `network: h3-l4proxy`：对 `consumer-masque-proxy.cloudflareclient.com` 发普通 HTTP/3 CONNECT，每次拨号单独开流、跨拨号共享一条 QUIC 连接；和 mihomo 一样不支持 UDP。
- 前两种模式下，隧道内的 TCP、UDP 由内置 lwIP 协议栈承载（`ip` / `ipv6` 为本端地址，`mtu` 默认 1280，并按 QUIC 数据报能装下的大小取小）；与 mihomo 一样一条隧道供所有拨号共用，断开后下次拨号重建。`remote-dns-resolve` 与 `dns` 生效。
- QUIC 数据报不重传，quic-go 服务端也只为应用排队 128 个，lwIP 又不做发送节奏控制，因此 HTTP/3 隧道每毫秒最多发 32 个包，避免突发丢包让 TCP 等待重传超时。
- `ip-stack` 只校验取值；`cwnd`、`bbr-profile` 只做解析，`congestion-controller` 取 `cubic`、`new_reno`、`bbr`。

mihomo 没有 MASQUE 服务端，互通测试用 `tests/interop/masqueserver`：它在 mihomo 所用的 connect-ip-go、quic-go 与 mipstack 上实现了这三种模式，也已用 mihomo 自己的 Masque 客户端验证过。

## kcptun

Shadowsocks 的 `kcptun` 插件按 mihomo 的 `transport/kcptun` 与 kcp-go 实现，Shadowsocks 本身以及 UDP over TCP 都跑在它上面。

- **KCP**：kcp-go 的流模式 ARQ，`mode` 为 `normal`、`fast`（默认）、`fast2`、`fast3` 时与 kcptun 一样覆盖 `nodelay`、`interval`、`resend`、`nc`；`sndwnd`、`rcvwnd`、`mtu`、`acknodelay` 照常生效。
- **FEC**：`datashard`/`parityshard`（默认 10/3）按 kcp-go 的包头和 klauspost/reedsolomon 的编码矩阵生成校验包，收到的校验包用于恢复丢失的数据包；两项设为负数时不加 FEC 包头。
- **加密**：`key` 经 PBKDF2 派生，`crypt` 支持 `aes`（默认）、`aes-128`、`aes-192`、`aes-128-gcm`、`salsa20`、`blowfish`、`twofish`、`cast5`、`3des`、`tea`、`xtea`、`xor`、`none`、`null`，与 kcp-go 一样整包 CFB 加密并带 CRC32 校验。Blowfish 与 CAST5 需要 OpenSSL 的 legacy provider。
- **压缩与复用**：未设 `nocomp` 时外层是 snappy 分帧流（本端以不压缩块发送，能解压对端的压缩块）；其上是 smux（`smuxver` 1 或 2、`framesize`、`streambuf`），并按 `keepalive` 发送保活帧。`ratelimit`（字节每秒）、`dscp`、`sockbuf` 生效。
- 每次拨号新建一条 KCP 会话、只开一个 smux 流，`conn`、`autoexpire`、`scavengettl`、`smuxbuf` 只解析不起作用，即不像 mihomo 那样在多次拨号间复用会话。

## Restls

Shadowsocks、Snell 的 `restls` 插件，以及 AnyTLS、Trojan、VMess、VLESS 的 `restls-opts` 按 restls-client-go v0.1.9（mihomo 的 `transport/restls`）实现，服务端是 mihomo 入站的 `res-tls`。

- **握手认证**：密钥为 `blake3.DeriveKey("restls-traffic-key", password)`。`version-hint: tls13` 时会话 ID 前 16 字节是对 ClientHello 各 key share 的带密钥 BLAKE3；`tls12` 时预先生成 X25519、P-256、P-384 三把 ECDHE 密钥，会话 ID 按 11/11/10 字节放三者的 MAC，ClientKeyExchange 使用服务端所选曲线那一把。服务端把对 server random 的 MAC 异或进第一条加密记录（TLS 1.3 的加密握手、TLS 1.2 的 Finished），客户端去掉掩码后才能解密；去掉掩码解不开而原样能解开，说明对端不是 Restls 服务端或密码不对，拨号报 `restls: server authentication failed`（restls-client-go 此时会退化成普通 TLS 继续）。
- **TLS 1.2**：自带一个 ECDHE 客户端，支持 AES-GCM 与 ChaCha20-Poly1305 套件、extended master secret、会话票据消息，校验 ServerKeyExchange 签名；`force-tls12` 只提供 TLS 1.2。TLS 1.2 下若服务端选了 TLS 1.3 会报错。
- **数据记录**：握手后不再用 TLS 密钥发数据，改发 Restls 记录：8 字节 MAC、掩码后的长度与命令、数据和随机填充；TLS 1.2 GCM 时带与 Go 相同的显式计数器。`restls-script`（默认 `250?100<1,350~100<1,600~100,300~200,300~100`）决定前几条记录的长度和要求对端回复的条数，等待回复期间数据先缓存；对端要求时发送空的回复记录。中途转发来的目标站点原始记录（如会话票据）用 TLS 密钥解开后丢弃。
- **证书**：`skip-cert-verify`、`fingerprint`（任一证书的 SHA-256；命中中间证书时以它为唯一信任根）与 `name-cert-verify` 与 mihomo 相同；AnyTLS 使用外层的 `sni`、`alpn`、`skip-cert-verify`、`fingerprint`。`version-hint`、脚本与指纹的错误在解析配置时报出，文字与 mihomo 一致。
- `client-fingerprint` 不区分浏览器，统一使用类 Chrome 的 ClientHello。

## 未实现与已知差异

运行时不需要外部 mihomo 进程；上游 miaospeed 的 `interfaces.AllProxyTypes` 所列 23 种代理均有原生出站。各出站的配置、复用及 TLS 能力并不全部等同于固定版 mihomo，已知差异见本节及各协议说明。mihomo 可解析但不在上游测速类型白名单中的 Direct、DNS、Reject、Rematch、Tailscale、ZeroTier、EasyTier 不算在这 23 种内。

插件方面，`restls` 已实现（见上文）。`jls`（Shadowsocks、Snell 的插件，AnyTLS、Trojan、VMess、VLESS 的 `jls-opts`）已支持：ClientHello 与 ServerHello 的随机数按 JLS 互相认证，认证通过后不校验服务端的伪装证书，未通过时报 `tls: jls authentication failed`。

传输层方面，XHTTP HTTP/3 不支持 REALITY（与 mihomo 相同）；各传输的连接池、主动保活和 ECH 支持范围见上文。

其他有意或暂时的差异：

- `-pprof` 参数被接受但不生效（C++ 版没有 Go 的 pprof）。
- `-mtls` 在没有嵌入证书、也没有 `-serverpublickey` 时，运行时生成一张自签名证书并给出警告（Go 版需要编译时嵌入）。
- Local vendor 额外支持 UDP（上游不支持），因此本地 `UDP_TYPE` 能得到结果。
- `DownloadDuration <= 0` 时安全地返回空结果，而 Go 版会 panic。
- 上行测速每个请求持续测速时长的一半，按毫秒计算（至少 500 ms）；Go 版按整秒计算，1 秒的上行测速每个请求立即结束，结果恒为 0。
- 在 glibc 上把 malloc arena 数限制为 2（可用环境变量 `MALLOC_ARENA_MAX` 覆盖），避免每个测试线程各占一个 arena 导致常驻内存只涨不降。
- `fetch` 按上游解析 `Set-Cookie`，包括 `SameSite`、`Quoted`、`Partitioned` 和 `Unparsed`。`Expires` 序列化为上游同格式的时间字符串，未设值时为 `0001-01-01T00:00:00Z`；脚本中它不是 JS Date，仅提供 `String`、`IsZero`、`Unix` 等常用方法，不完整模拟 Go `time.Time`。非标准时区缩写不查询本机时区。
- 宏的执行顺序固定（Go 遍历 map 时顺序随机）。
- 测速下载不发送 `Accept-Encoding: gzip`；ping 的耗时按首字节计算。
- WebSocket 101 响应带有 `Server: Boost.Beast` 头（gorilla 不带），客户端不检查此头。
- Unix socket 连接因无法解析来源 IP 会被 IP 过滤拒绝，这与 Go 版的行为一致（保留了这一怪异行为）。

## 内存检查

用 AddressSanitizer（含 LeakSanitizer）编译后跑全部测试，任何泄漏都会让对应测试失败：

```bash
cmake -S . -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_CXX_FLAGS="-fsanitize=address -fno-omit-frame-pointer -O1 -g" \
  -DCMAKE_C_FLAGS="-fsanitize=address -fno-omit-frame-pointer -O1 -g" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address"
cmake --build build-asan
ASAN_OPTIONS=detect_leaks=1 ctest --test-dir build-asan --output-on-failure
```

`miaospeed server` 收到退出信号后用 `std::_Exit` 退出（测试任务可能还阻塞在网络上），这会跳过 LeakSanitizer 的退出检查；ASan 构建会在 `_Exit` 前主动做一次泄漏检查，所以直接对 ASan 版服务端发 SIGINT 即可得到泄漏报告。ASan 构建 `src/service/ws.cpp` 一个文件约需 6.5 GB 内存，内存不大的机器请降低并行度。

长时间运行的上涨用 `scripts/soak_server.sh` 检查：它让同一个服务端进程反复处理签名测速会话，每轮记录常驻内存、线程数和文件句柄。

## 兼容性验证

运行真实代理互通测试还需要 Git 和 Go。测试在本机启动项目指定版本的 mihomo 作为服务端。
未设置 `MIAOSPEED_TEST_MIHOMO` 时，CTest 跳过这些测试及依赖 mihomo 的端到端用例。

```bash
scripts/build_mihomo.sh "$PWD/build/mihomo"
export MIAOSPEED_TEST_MIHOMO="$PWD/build/mihomo"
ctest --test-dir build --output-on-failure -R 'Vmess|Vless|V2Ray|Vision|Reality'
ctest --test-dir build --output-on-failure -R 'Hysteria2|Tuic'
ctest --test-dir build --output-on-failure -L interop
```

- `tests/interop/test_mihomo_vision.cpp` 在本机启动独立的 VLESS 和 HTTPS 监听进程，验证 Vision + TLS、REALITY、REALITY + gRPC 和 Vision + REALITY 的 TCP、XUDP 与内层 TLS 回显。Vision 用例检查内层 TLS 1.3 的双向直传和 TLS 1.2 的普通转发，REALITY 用例检查错误公钥或 short-id 是否被拒绝。端到端用例另用签名请求检查 Vision + REALITY 的 HTTP 状态码和下载测速结果。
- `tests/interop/test_mihomo_quic.cpp` 检查 Hysteria2 的 Brutal 限速与丢包恢复、Salamander、Gecko 和端口跳跃。TUIC v4/v5 覆盖 native、quic 和 UoT v1/v2。签名请求另验证 RTT、两次 HTTP 204、本机下载和 STUN。要对已启动的 C++ 程序执行这些签名测试，可在本机用测试令牌 `e2e-token` 和路径 `/miaospeed` 启动仅监听 `127.0.0.1` 的服务，设置 `MIAOSPEED_TEST_CPP_PORT` 后运行 `ctest --test-dir build --output-on-failure -R 'E2E.*AgainstMihomoServer'`。
- `tests/interop/test_mihomo_ech.cpp` 对配置了 `ech-key` 的 mihomo 监听器测试 Trojan、VLESS WebSocket、AnyTLS 及启用 OpenSSL 4 ECH 时的 Hysteria2、TUIC v5，并检查服务端不持有对应密钥时握手失败；`tests/unit/test_ech.cpp` 用 OpenSSL 的 HPKE 校验本项目的 HPKE 实现。
- `tests/interop/test_mihomo_xhttp.cpp` 对 mihomo VLESS 监听器测试 XHTTP 的 h2、h2c、HTTP/1.1 三种模式、各类 placement、obfs padding 和 download-settings；其中 HTTP/3 用例需要 `scripts/build_xhttph3server.sh` 编译的服务端（mihomo 监听器不提供 HTTP/3，服务端把 mihomo `transport/xhttp` 的处理器挂到 quic-go 的 http3 服务上，再转发给 mihomo VLESS 监听器），通过 `MIAOSPEED_TEST_XHTTPH3` 指定。
- `tests/interop/test_masque.cpp` 对 `scripts/build_masqueserver.sh` 编译的 MASQUE 服务端测试 HTTP/3 CONNECT-IP、HTTP/2、h3-l4proxy 三种模式与双向密钥校验，通过 `MIAOSPEED_TEST_MASQUE` 指定。
- `tests/interop/test_mihomo_kcptun.cpp` 对 mihomo 带 `kcp-tun` 的 Shadowsocks 监听器测试 kcptun 的默认配置、四种模式、14 种加密、FEC 开关、snappy 开关、smux v2、错误密钥，以及双向丢包时的重传与 FEC 恢复；`tests/unit/test_kcptun.cpp` 用 klauspost/reedsolomon 生成的向量校验 Reed-Solomon 编码。
- `tests/interop/test_mihomo_restls.cpp` 对 mihomo 带 `res-tls` 的 Shadowsocks、Snell、AnyTLS 监听器测试 Restls：TLS 1.3 与 TLS 1.2（GCM 计数器）两种握手、双方都要求回复的自定义脚本、证书指纹、错误密码与错误指纹，以及与 mihomo 一致的配置错误。
- `tests/interop/test_mihomo_tls_modes.cpp` 对 mihomo 带 `shadow-tls`、`res-tls`、`jls-config` 的 Trojan、VMess、VLESS 监听器测试三种 TLS 替换（tcp、ws、grpc），以及互斥检查与 Vision 的限制。
- `tests/interop/test_mihomo_mkcp.cpp` 对 mihomo 带 `mkcp-config` 的 VMess 监听器测试 mKCP：默认参数、seed 与六种伪装头、调参与拥塞控制、mKCP 上的 TLS，以及配置错误。
- `tests/interop/test_mihomo_tlsmirror.cpp` 对 mihomo 带 `tlsmirror-config` 的 VMess 监听器测试 TLSMirror：默认、填充、序列水印、延迟首写、连接登记、HTTP/1.1 与 HTTP/2 流量生成器、TLS 1.2 显式随机数（及叠加填充与水印），以及配置错误。载体网站在 TLS 1.3 用例里是测试进程内的 OpenSSL 服务；TLS 1.2 与 HTTP/2 用例需要 `scripts/build_tlsserver.sh` 编译的 Go HTTPS 服务，通过 `MIAOSPEED_TEST_TLSSERVER` 指定。
- `tests/interop/test_wireguard.cpp` 对 `scripts/build_wgserver.sh` 编译的服务端（wireguard-go 或 amneziawg-go 加 gVisor 用户态协议栈）测试 WireGuard 的 TCP、UDP、IPv6、PSK、reserved、小 MTU、隧道内 DNS 和多对端，以及 AmneziaWG v1、v1.5、v2、v3（含头部保护、随机尾部和内容填充），通过 `MIAOSPEED_TEST_WGSERVER` 指定。
- `tests/interop/test_miu.cpp` 需要 `scripts/build_miuserver.sh` 编译的 Miu 服务端（mihomo 没有 Miu 监听器，服务端直接使用 mihomo `transport/miu` 包的代码），通过 `MIAOSPEED_TEST_MIUSERVER` 指定，覆盖 TCP、UoT、服务端推送的填充方案、服务端先发数据、目标不可达、END / RESET 后复用同一 TLS 通道、空闲通道断开后重连和错误 PSK。
- `tests/interop/test_mihomo_singmux.cpp` 用 mihomo 的 Shadowsocks、VLESS、VMess 和 Trojan 监听器检查 sing-mux 的三种协议各自开关填充时的 TCP 与 UDP 回显，另覆盖 `only-tcp`、服务端要求填充时拒绝未填充会话、服务端未开启 Brutal 时的报错和并发拨号；`test_mihomo_quic.cpp` 另有 Hysteria2 上的 h2mux 加填充用例。
- `tests/data/sign_vectors.json` 由上游 Go 代码生成，单元测试逐字节比对签名载荷和签名结果。
- 端到端测试在本机启动真实的 ws / wss 服务与反向连接，运行签名请求并检查每个字段。
- `scripts/interop_go.sh <上游目录> <build目录>` 会编译上游 Go 版服务端，并用本项目的客户端代码对它发送同样的请求；
  开发时已实际运行，Go 服务端接受了 C++ 生成的签名，两边返回的 JSON 结构完全相同。

## 目录结构

```
src/core       JSON、签名、配置、日志、命令行参数、UUID、tar
src/net        TCP/TLS/HTTP 客户端、DNS、URL
src/vendors    Local / Clash vendor、节点解析
src/proxy      原生代理出站、传输层、加密与分帧
src/macros     ping、测速、上传、STUN、GeoIP、劫持检测、脚本、sleep
src/matrices   各测试项的结果提取与格式化
src/engine     QuickJS 脚本运行时
src/protocol   请求 / 响应结构与编解码
src/service    任务队列、WebSocket、会话、入站服务、反向连接、TLS
src/cli        命令行入口
tests/unit     单元测试          tests/e2e  端到端测试
tests/interop  使用真实 mihomo 服务端验证原生代理出站
docs/          Go → C++ 模块对照
```

更详细的 Go 文件与 C++ 文件对应关系见 [docs/module-mapping.md](docs/module-mapping.md)。
