# miaospeed (C++20 port)

这是 [AirportR/miaospeed](https://github.com/AirportR/miaospeed) 的 C++20 重写版本，移植自上游提交
`73799a5`。目标是在**线协议上与 Go 版完全兼容**：同样的 WebSocket 请求/响应 JSON、同样的请求签名
（json-iterator 字节级一致）、同样的反向连接协议 `msr-v1`，以及同样的命令行参数和提示文字。
现有的 miaoko / koipy 等客户端无需修改即可连接。

> 本项目是上游 miaospeed 的衍生作品，按 **GNU AGPL-3.0** 发布（见 `LICENSE` 与 `NOTICE`）。
> 原作者与版权归属上游项目；本仓库的所有改动同样以 AGPL-3.0 提供。

## 构建

依赖：CMake ≥ 3.20、支持 C++20 的编译器（GCC 13 / Clang 17 已验证）、OpenSSL ≥ 1.1.1、zlib。
以下依赖优先使用系统包，找不到时由 CMake 自动下载：Boost（Asio + Beast，仅头文件）、yaml-cpp、
GoogleTest；QuickJS-ng 总是通过 FetchContent 获取。libmaxminddb 为可选项（缺失时 `-mmdb` 不可用）。

```bash
# Debian / Ubuntu
sudo apt install build-essential cmake ninja-build libssl-dev zlib1g-dev \
    libboost-dev libyaml-cpp-dev libmaxminddb-dev libgtest-dev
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

C++ 版新增一个参数：`-mihomo /path/to/mihomo`，用于把本地尚未原生实现的代理协议交给外部 mihomo
进程处理（见下文）。

## 已实现

- **协议层**：请求解析与签名（含 ApiVersion 0–3 的不同签名形状）、响应 JSON（字段顺序、HTML 转义、
  `null` 与空数组的区分都与 Go 一致）。
- **服务层**：入站 WebSocket 服务（TCP / Unix socket，`-mtls` TLS，可选客户端证书校验）、IP 白名单、
  bot 白名单、`-nospeed` / `-upload` 开关、测速队列与连通性队列（并发度、暂停、加权轮转、退出语义与 Go 相同）、
  `msr-v1` 反向连接（连接池、心跳、空闲回收、控制链路扩缩容）。
- **测试项**：全部上游 matrix —— `TEST_PING_*`、`TEST_HTTP_CODE`、`SPEED_*` / `USPEED_*`、`UDP_TYPE`（STUN NAT 类型）、
  `GEOIP_INBOUND` / `GEOIP_OUTBOUND`（在线查询或本地 mmdb）、`TEST_HIJACK_DETECTION`、`TEST_SCRIPT`、`DEBUG_SLEEP`。
- **脚本引擎**：QuickJS-ng 运行上游的 `predefined.js`、默认 GeoIP / IP 脚本，提供 `print`、`console`、`fetch`、`netcat` 等宿主函数。
- **代理（Clash vendor）**：解析 mihomo 节点 YAML，原生实现 socks5（含 TLS、UDP）、http（CONNECT、TLS）、
  shadowsocks AEAD（aes-128/192/256-gcm、chacha20-ietf-poly1305，TCP+UDP）、trojan（TCP+UDP）。
- **命令行**：`server` / `script` / `misc` / `-version`，参数解析行为与 Go `flag` 包一致。

## 未实现与已知差异

完整的 Go 代理栈（mihomo）体量巨大，无法在一次重写中等价移植，因此采用分阶段方案：

1. **已完成**：上表四种常用协议原生实现。
2. **当前替代方案**：其他协议（vmess、vless、hysteria2、tuic、wireguard、snell 等）在传入 `-mihomo` 时
   为每个节点启动一个外部 mihomo 进程，通过本地 SOCKS5 转发（Go 版内部用的也是 mihomo）。端到端测试已用真实 mihomo 验证过 vmess 节点（设置 `MIAOSPEED_TEST_MIHOMO=/path/to/mihomo` 运行）；其余协议走同一条路径，但没有逐个验证。未传入时这类节点无法建立连接，测试结果为空（与 Go 版解析失败的节点表现相同）。
3. **后续可选**：按使用频率逐个原生实现 vmess / vless 等协议，替换 sidecar。

其他有意或暂时的差异：

- `-pprof` 参数被接受但不生效（C++ 版没有 Go 的 pprof）。
- `-mtls` 在没有嵌入证书、也没有 `-serverpublickey` 时，运行时生成一张自签名证书并给出警告（Go 版需要编译时嵌入）。
- Local vendor 额外支持 UDP（上游不支持），因此本地 `UDP_TYPE` 能得到结果。
- `DownloadDuration <= 0` 时安全地返回空结果，而 Go 版会 panic。
- `fetch` 返回的 cookie 中 `Expires` 为 `null`、`SameSite` 为 0、`Unparsed` 为 `null`。
- 宏的执行顺序固定（Go 遍历 map 时顺序随机）。
- 测速下载不发送 `Accept-Encoding: gzip`；ping 的耗时按首字节计算。
- Clash vendor 不支持 mihomo 特有的 `mihomo://` DNS 改写。
- WebSocket 101 响应带有 `Server: Boost.Beast` 头（gorilla 不带），客户端不检查此头。
- Unix socket 连接因无法解析来源 IP 会被 IP 过滤拒绝，这与 Go 版的行为一致（保留了这一怪异行为）。

## 兼容性验证

- `tests/data/sign_vectors.json` 由上游 Go 代码生成，单元测试逐字节比对签名载荷和签名结果。
- 端到端测试在本机启动真实的 ws / wss 服务与反向连接，运行签名请求并检查每个字段。
- `scripts/interop_go.sh <上游目录> <build目录>` 会编译上游 Go 版服务端，并用本项目的客户端代码对它发送同样的请求；
  开发时已实际运行，Go 服务端接受了 C++ 生成的签名，两边返回的 JSON 结构完全相同。

## 目录结构

```
src/core       JSON、签名、配置、日志、命令行参数、UUID、tar
src/net        TCP/TLS/HTTP 客户端、DNS、URL
src/vendors    Local / Clash vendor、原生代理出站、mihomo sidecar
src/macros     ping、测速、上传、STUN、GeoIP、劫持检测、脚本、sleep
src/matrices   各测试项的结果提取与格式化
src/engine     QuickJS 脚本运行时
src/protocol   请求 / 响应结构与编解码
src/service    任务队列、WebSocket、会话、入站服务、反向连接、TLS
src/cli        命令行入口
tests/unit     单元测试          tests/e2e  端到端测试
docs/          Go → C++ 模块对照
```

更详细的 Go 文件与 C++ 文件对应关系见 [docs/module-mapping.md](docs/module-mapping.md)。
