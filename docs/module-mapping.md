# Go → C++ 模块对照

上游版本：`AirportR/miaospeed@73799a5`。左列是上游 Go 文件或目录，右列是本仓库中对应的 C++ 实现。

## 入口与命令行

| Go | C++ | 说明 |
| --- | --- | --- |
| `main.go`, `cli.go` | `src/cli/main.cpp` | 子命令分发、`-version`、帮助文字 |
| `cli_server.go` | `src/cli/main.cpp`（`run_server`） | 全部 server 参数、`-demo` 链接、`-connect` 校验；新增 `-mihomo` |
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
| `utils/dns.go`, `utils/mihomo_dns.go` | `src/net/dns.{hpp,cpp}` | 自定义 DNS 服务器查询；`mihomo://` 改写未移植 |

## Vendor 与代理

| Go | C++ | 说明 |
| --- | --- | --- |
| `vendors/vendors.go`, `vendors/commons.go` | `src/vendors/vendor.{hpp,cpp}`, `src/vendors/request.{hpp,cpp}` | |
| `vendors/local` | `src/vendors/vendor.cpp`（`LocalVendor`） | 额外支持 UDP |
| `vendors/invalid` | `src/vendors/vendor.cpp`（`InvalidVendor`） | |
| `vendors/clash` | `src/vendors/clash.{hpp,cpp}` | 解析单个 mihomo 节点 |
| mihomo 适配器 | `src/vendors/outbound.{hpp,cpp}` | 原生：socks5、http、shadowsocks AEAD、trojan |
| （无） | `src/vendors/mihomo_sidecar.{hpp,cpp}` | 其他协议交给外部 mihomo 进程 |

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
| mihomo 中其余协议的原生实现 | 体量过大，先用 sidecar 替代，见 README |
