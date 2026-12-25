# apparch

一个 C++17 的分层应用骨架：底层是可复用的 `foundation`，其上是平台适配 `platform`、纯策略 `domain`、应用编排 `application`，最上层是视图 `ui`。层次依赖由 `scripts/check-layers.ps1` 守卫，不允许反向依赖。

```text
foundation  ->  platform / domain  ->  application  ->  ui
```

## 快速开始

需要 CMake 3.21+（使用 presets 时）和 Ninja。Windows MSVC 工具链需 VS2022 14.30+；VS2017 14.16 未验证通过：旧 CRT 定义了 `exception_info` 宏，且编译器对 UTF-8 中文字面量处理不可靠。

```bash
# Windows x64 / MinGW-w64
cmake --preset windows-x64-mingw
cmake --build --preset windows-x64-mingw
ctest --preset windows-x64-mingw

# Windows x64 / MSVC + Ninja（需先进入 MSVC 开发环境）
cmake --preset windows-x64-msvc-ninja
cmake --build --preset windows-x64-msvc-ninja
ctest --preset windows-x64-msvc-ninja

# Linux x64（WSL 或原生）
cmake --preset linux-x64
cmake --build --preset linux-x64
ctest --preset linux-x64
```

其他预设见 `CMakePresets.json`：`windows-x86-*`、`windows-arm64-*`、`linux-arm64`、`android-arm64`。Android 与 ARM64 MSVC 只做编译检查，不在 x64 runner 上执行测试。

产物默认落在 `build/<preset>/bin`，插件落在 `build/<preset>/plugins`。

## 命令行工具

| 程序 | 用法 | 说明 |
|---|---|---|
| `apparch_cli` | `apparch_cli` | 组合根示例：日志注入、配置驱动存储、Note 增删查。 |
| `apparch_files` | `apparch_files [目录]`；`apparch_files --list [目录]` | 文件管理器；Windows 开 GUI，其他平台用 `--list` 输出目录。 |
| `apparch_net` | `apparch_net`；`--selftest`；`--http URL`；`--protocol` | 网络控制台；GUI 在 Windows，自检与协议说明跨平台。 |
| `apparch_player` | `apparch_player [文件]`；`--info 文件` | 媒体播放器；Windows 开 GUI，`--info` 无界面打印媒体信息。 |
| `apparch_web` | `apparch_web [--port N] [--host 127.0.0.1] [--config file.ini] [--auth-token token \| --auth-users users.ini --session-hours N --session-file sessions.json] [--tls-cert cert.pem --tls-key key.pem \| --tls-pfx cert.p12]` | 浏览器版网络控制台；启动本地 HTTP/HTTPS 服务并打印 URL，页面通过 SSE `/api/events` 接收视图，并通过 `/api/action` 转发命令。非回环监听必须提供身份来源（`--auth-token` 或 `--auth-users`）和 TLS 证书。 |
| `apparch_plugin_info` | `apparch_plugin_info [目录]` | 列出插件元数据与拒绝加载的原因；默认扫描可执行文件目录。 |
| `apparch_crash_report` | `apparch_crash_report <dump.dmp> [--html 路径] [--no-html] [--json 路径] [--quiet]`；`--latest [目录]` | 把 minidump 转成文本/HTML/JSON 报告。 |

所有工具都通过 `foundation::command_line(argc, argv)` 取参数，避免 Windows 下窄字符 argv 被区域设置转换成错误路径。

## 功能地图

| 层 | 能力 |
|---|---|
| `foundation` | `Result/Error`、ScopeGuard、字节视图、格式化、字符串、hex/base64、glob、CRC32/FNV/SHA-256/AES-128、Unicode、正则、压缩、JSON；文件/路径/配置/进程/环境/时间/UUID/随机/线程池/mmap/文件监控；日志、metrics（含 counter/gauge/histogram/summary 与 Prometheus 文本 / OTLP JSON 导出）、Event、Stopwatch、轻量自测框架；动态库加载与插件 C ABI。 |
| `platform` | TCP/UDP/IPv6/DNS/命名管道/Unix socket、IoReactor、异步连接、本地网卡枚举与多播组加入；可选 TLS/mTLS 包装；STUN NAT 绑定发现、UDP 打洞保活、最小 TURN 中继客户端、最小 ICE 候选收集/优先级/定时检查状态机/连通检查/提名/relay 集成、UDP 服务发现与标准 mDNS/DNS-SD（PTR/SRV/TXT/A）、网络变更监听、网络媒体流封包/重排、RTP/RTCP 与网络播放器源、最小 SRTP/SRTCP（AES-128-CM + HMAC-SHA1-80 与 RFC 7714 AEAD_AES_128_GCM）与抖动缓冲；可选 OpenSSL DTLS 1.2 会话（基于 UdpSocket，含 RFC 5705 exporter 与 RFC 5764 use_srtp profile 协商）、最小 SDP 与 DTLS-SRTP offer/answer 指纹及套件协商、单 socket 的 WebRTC 端到端媒体会话（ICE 连通与提名→DTLS-SRTP→SRTP/SRTCP 与 BUNDLE 多 m= 线复用）；零依赖 QUIC v1 包保护（RFC 9001）与帧层/调用方驱动连接状态机（RFC 9000）、QPACK 静态表头压缩（RFC 9204）与 HTTP/3 帧层/调用方驱动会话（RFC 9114）；HTTP 远程文件存储客户端（列表/stat/Range 断点下载 + SHA-256 校验/流式 multipart 上传/删除）；HTTP/1.1 会话（重定向、Cookie、gzip/deflate、keep-alive、HTTP/SOCKS5/PAC 代理、IPv6、可选客户端证书、multipart/form-data 表单与文件上传）与条件请求/退避重试/多 Range 并行下载辅助；文件 KV 与可选 SQLite；崩溃捕获、注解、dump 轮转、分析与报告。 |
| `domain` | 网络消息协议与帧编码、UDP 分片/重组、指数退避、心跳/ RTT 判定；播放状态与同步策略。 |
| `application` | Note Workspace；文件浏览与增删改移动；网络控制台的传输、频道、认证、文件传输（流式落盘 + SHA-256 + 取消 + 断点续传）、HTTP 请求、配置持久化；播放器状态机、视图模型与会话令牌。 |
| `ui` | Windows 文件管理器、播放器、网络控制台视图；其他平台提供可构建的 stub。 |

更细的基础库契约见 `src/foundation/FOUNDATION.md`；播放器与插件的约定也集中在该文档。

## 可选后端与开关

| 开关 | 取值 | 说明 |
|---|---|---|
| `APPARCH_FORMAT_BACKEND` | `0`（内置）/ `1`（fmt） | 格式化后端，公共头不暴露 fmt。 |
| `APPARCH_LOG_BACKEND` | `0`（内置）/ `1`（spdlog） | 日志后端，支持命名 logger、多 sink、source location。 |
| `APPARCH_JSON_BACKEND` | `0`（内置）/ `1`（nlohmann/json） | JSON 后端。 |
| `APPARCH_COMPRESS_BACKEND` | `0`（无）/ `1`（zlib） | 压缩后端；为 0 时 `compress()` 返回 `kNotConfigured`。 |
| `APPARCH_TLS_BACKEND` | `auto` / `none`（或 `0`）/ `openssl`（或 `1`）/ `schannel` | TLS 后端：Windows `auto` 使用原生 SChannel，其他平台 `auto` 优先 OpenSSL；无后端时返回 `kNotConfigured`，不会降级明文。 |
| `APPARCH_WITH_SQLITE` | `ON` / `OFF` | 是否编译 SQLite KV 适配器。 |
| `APPARCH_ENABLE_CRASH` | `ON` / `OFF` | 崩溃捕获与分析库；关闭后普通程序不链 dbghelp/Crashpad/信号处理器。 |
| `APPARCH_CRASH_BACKEND` | `0`（内建）/ `1`（Crashpad） | 需通过 Conan 工具链提供 Crashpad 依赖。 |
| `APPARCH_ENABLE_HW_DECODE` | `0` / `1` | Windows DXVA 硬解；运行时仍可选强制软解或要求硬解。 |
| `APPARCH_ENABLE_SANITIZERS` | `ON` / `OFF` | 非 MSVC 构建启用 ASan + UBSan。 |

示例：

```bash
cmake -S . -B build/alternate -G Ninja \
  -DAPPARCH_FORMAT_BACKEND=1 -DAPPARCH_LOG_BACKEND=1 \
  -DAPPARCH_JSON_BACKEND=1 -DAPPARCH_COMPRESS_BACKEND=1 \
  -DAPPARCH_TLS_BACKEND=openssl -DAPPARCH_WITH_SQLITE=ON
```

## 测试与发布

```bash
cmake --build <build-dir> --target apparch_symbols
ctest --test-dir <build-dir> --output-on-failure
```

- `apparch_tests` 是主测试二进制，按模块拆成多个 translation unit。
- `tests/test_fuzz_stress.cpp` 提供确定性 fuzz smoke（随机/变异输入覆盖协议、HTTP URL/Cookie、multipart、PAC、媒体包、服务公告解析）和长连接压力测试（250 次 HTTP keep-alive 请求、1000 次 TCP 往返、4096 包乱序/重复媒体流）；不是 libFuzzer 目标，但每次 CI 都跑且可复现。
- `apparch_crash_tests` 单独验证真实崩溃转储与报告生成。
- 插件测试使用 `build/<preset>/plugins` 下的有效插件与错误 ABI 夹具。
- 符号归档写入 `build/<preset>/symbols/manifest.json`，CI 按平台/架构上传。
- CI 覆盖 MSVC x64/x86/arm64、MinGW、Linux gcc/clang-ASan、macOS、Android、no-crash、alternate backends 与 Crashpad 编译检查。

## 已知边界

- 原生 GUI 视图目前只有 Win32；跨平台的网页 UI 先覆盖网络控制台（`apparch_web`），文件管理和播放器仍用 CLI/headless 验证。网页服务默认只绑定 `127.0.0.1`，前端不持有业务判断；TLS 密码不通过 `/api/config` 回显。非回环监听必须提供 `--auth-token` 或 `--auth-users` 之一，以及 TLS 证书（OpenSSL 用 `--tls-cert/--tls-key`，SChannel 用 `--tls-pfx`），否则拒绝启动；回环监听可启用 TLS，也可保持明文并由反代/SSH 隧道终止 TLS。`/api/*` 请求需带 `X-AppArch-Token` header（共享令牌或登录得到的会话令牌）；页面只注入“是否需要鉴权”，token 由浏览器提示输入并保存在 `sessionStorage`，服务端不回显。收到 401/403 时页面清除本地 token、停止 SSE 重连并提示重新登录，重新登录后自动恢复事件流。页面通过 `GET /api/events` 的 SSE 流接收视图更新，流不可用时回退到轮询。注入 `MetricsRegistry` 后，`GET /api/metrics` 以 Prometheus 文本暴露指标（需 kView）。
- 媒体解码/输出仅 Windows（Media Foundation + WASAPI），无字幕、无播放列表；硬解仅 DXVA。`platform/net_media.hpp` 仍提供自有封包（序列号、微秒时间戳、CRC32、乱序重排）且 payload 不透明；`platform/rtp.hpp` 另提供 RFC 3550 RTP 编解码（固定头 + 可选 CSRC 列表、header extension（profile + 32 位字长数据，编码自动零补齐、解码保留）与 RTP padding）与 RTCP 编解码：单包 `encode_rtcp_sr`/`encode_rtcp_rr`/`decode_rtcp_sr`/`decode_rtcp_rr`，以及通用 `RtcpPacket` 的 `encode_rtcp_packet`/`encode_rtcp_compound`/`decode_rtcp_compound`（支持带 0..31 个报告块的 SR/RR、SDES 多 chunk 多 item（CNAME 等，END 终止与 4 字节对齐）、BYE（多 SSRC + 可选 reason）、RTPFB/PSFB（如 NACK fmt=1、PLI fmt=1、FIR fmt=4，通用 fmt + FCI）和 APP/其他类型的 `raw_body`，严格校验 version、length、RC、SDES 终止符、padding 仅末包）。`platform/net_player.hpp` 用它们传输 CRC 校验的已解码 `MediaSample`，`RtpMediaSource` 可作为 `MediaPlayer::open(source, name)` 的实时源接入播放器状态机；`RtpMediaOptions::srtp_suite` 可选择 `srtp_keys` 对应的 SRTP 套件（默认 AES-CM，也可选 `kAeadAes128Gcm`）。该通道不支持编解码器协商、H.264/Opus 等 RTP payload format、FEC、抖动自适应或码流 seek；`RtpMediaSender` 发的是已解码帧，只适合低带宽演示/远程渲染。RTCP 支持上述编解码与基础丢包/抖动统计，不做参与者管理或带宽自适应。
- `platform/srtp.hpp` 在 RTP 链路上提供最小 SRTP/SRTCP，支持两个套件（`SrtpSuite`）：默认 `kAes128CmSha1_80`（RFC 3711 AES-128 计数器模式加密 + HMAC-SHA1 截断 80 位认证标签）与 `kAeadAes128Gcm`（RFC 7714 AEAD_AES_128_GCM，profile `0x0007`，16 字节 AEAD tag、12 字节主盐/会话盐，复用 AES-CM KDF——12 字节主盐后补 2 个零字节放入 14 字节 PRF 盐槽，与 libsrtp 一致）。密钥派生用 AES-CM PRF（kdr=0）；RTP 用隐式 48 位 ROC||SEQ 索引与 RFC 附录 A 的回绕估计，SRTCP 用包内显式 31 位索引，各有 64 包滑动重放窗口（认证通过后才写入窗口）。GCM 的 RTP IV 为 `(00 00 || SSRC || ROC || SEQ) XOR salt12`，AAD 为完整 RTP 头（含 CSRC/extension），允许空明文；SRTCP IV 为 `(00 00 || SSRC || 00 00 || 0|index) XOR salt12`，E=1 时输出 `前8字节 || 密文 || 16B tag || ESRTCP`，也支持 `encrypt=false` 生成 E=0 仅认证包（`包体 || tag || ESRTCP(E=0)`，AAD 为包体+ESRTCP）。`SrtpContext` 由调用方驱动、无后台线程，可用 `from_session_keys()` 直接注入会话密钥；`RtpMediaOptions::srtp_keys` 非空时 `RtpMediaSender`/`RtpMediaSource` 用默认 AES-CM 套件自动保护/解保护 RTP 与 RTCP。AES-128 是 `foundation/text/aes.hpp` 的零依赖实现，GCM 复用 `quic_crypto` 的零依赖 AES-128-GCM（已按 RFC 3711 B.2/B.3、RFC 7714 §16/§17 与 OpenSSL KDF 向量校验）。`DtlsSession::export_keying_material(label, length)` 用 RFC 5705 exporter 导出密钥（OpenSSL 后端可用，无 DTLS 后端返回 `kNotConfigured`）；`srtp_keys_from_exporter(material, client, suite)` 按 RFC 5764 把 60 字节（CM）或 56 字节（GCM）输出拆成 client/server 的 key+salt。RTP 与 RTCP 共用一个 socket 和一份 SRTP 上下文（但密钥派生独立），不分离端口。无 MKI、无重定密钥、无 f8、无 MIKEY/SDES 信令，DTLS-SRTP 的 SDP offer/answer 指纹与 setup 协商由 `platform/dtls_srtp.hpp` 提供（见下），仍不做完整信令/ICE 交换。
- `platform/jitter_buffer.hpp` 提供调用方驱动的播放缓冲：`RtpMediaOptions::jitter_delay_ms` 非 0 时 `RtpMediaSource` 启用它，按媒体时间戳排序、首个样本延迟可配、迟到样本丢弃、超大间隔用重复上一视频帧或静音音频帧隐藏一次缺口，容量与帧间隔可配。缓冲不读墙钟、无后台线程——`next(now_ms)` 由调用方注入单调时钟，`RtpMediaSource` 用接收超时上限配合 `next_due_ms()` 在样本到期时唤醒。不做自适应抖动估计（NetEQ 级）、FEC 或码率自适应；`jitter_delay_ms=0` 时保持原有"解码即返回"行为。
- 文件监控在 macOS 上返回 `kUnsupported`。
- Windows 使用原生 SChannel（PFX/PKCS#12 证书 + 密码，`ca_file` 由系统信任库代替；`ca_certificate_pem` 可作为进程内信任根）；非 Windows 使用 OpenSSL（PEM 或 PEM 内存块）。两种后端都支持服务端请求客户端证书的 mTLS；SChannel 客户端证书必须是 PKCS#12，OpenSSL 使用 PEM。`TlsOptions` 支持叶证书 DER SHA-256 pin 与 DER SubjectPublicKeyInfo SHA-256 pin（在 `verify_peer=false` 时仍生效）；吊销策略为 `kOff`/`kBestEffort`/`kRequired`：SChannel 使用系统 CRL/OCSP 并区分是否忽略“无吊销信息/离线”，OpenSSL 只检查通过 `crl_file` 载入的本地 CRL 和 OCSP staple，不主动访问 CDP/OCSP 响应服务器。仍不支持证书自动选择策略与 TLS 重协商。ALPN 由 `TlsOptions::alpn_protocols`（按优先级排列的协议 ID）提供，OpenSSL 与 SChannel 双后端都在握手中发送列表，`tls_alpn_protocol()` 返回对端选中的协议；未提供列表时不发送 ALPN 扩展。会话恢复由 `tls_export_session` / `TlsOptions::resume_session` 驱动，OpenSSL 用共享上下文保存服务端 ticket key 并可在测试中断言复用；SChannel 的缓存由系统策略（如 `ServerCacheTime`）管理，`tls_session_resumed` 报告实际是否复用，短生命周期进程不保证命中。DTLS 会话另提供 `export_keying_material(label, length)`（RFC 5705，OpenSSL 后端）；SRTP 用 `EXTRACTOR-dtls_srtp` 标签导出 60 字节再按 RFC 5764 拆分，见 `platform/srtp.hpp` 段落。
- 对端关闭后继续写入是正常的 I/O 错误，不会终止进程：POSIX 发送使用 `MSG_NOSIGNAL`，Apple 平台另设 `SO_NOSIGPIPE`；调用方按 `kIo`/`kClosed` 处理即可。
- NAT 穿透提供 STUN Binding 公网映射发现（支持 MAPPED-ADDRESS / XOR-MAPPED-ADDRESS、IPv4/IPv6）和 UDP 打洞保活。`platform/discovery.hpp` 另提供最小 RFC 8656 TURN 客户端：客户端到服务器可选 UDP、TCP、TLS-over-TCP 或 DTLS-over-UDP（`TurnOptions::client_transport`，默认 UDP；TLS/DTLS 参数分别走 `TurnOptions::tls` / `TurnOptions::dtls`），服务器到 peer 的 relay 传输由 `TurnOptions::relay_transport` 选择（默认 UDP；`kTcp` 为 RFC 6062 TCP 分配，要求控制连接为 TCP/TLS）；long-term credential（MD5 派生密钥 + HMAC-SHA1 MESSAGE-INTEGRITY）、401 挑战、CreatePermission、ChannelBind、Send/Data Indication、ChannelData、Refresh 和 438 Stale Nonce 重试；TCP/TLS 上 STUN 消息由自身头部长度定界（无额外 2 字节前缀），ChannelData 按 RFC 8656 §12.5 补齐到 4 字节，TCP/TLS 连接保持打开直到会话销毁；DTLS 保持数据报边界，但受现有 1200 字节 DTLS MTU 限制；`bind_channel()` / `send_to()` 会自动安装 peer permission，`allow_peer()` 供主动接收场景使用。peer 地址支持 IPv4 与 IPv6 字面量（XOR-PEER-ADDRESS 按 RFC 8489 对 magic cookie/transaction id 异或）。`TurnOptions::auto_refresh_margin_seconds`（默认 60 秒）让 `allow_peer()` / `send_to()` / `receive()` 在分配快到期时 opportunistic 自动 Refresh（无后台线程），设为 0 恢复纯手动 `refresh()`；peer permission 本身仍有服务器侧有效期，长期通信应定期重新 `allow_peer()`。`TurnSession::connect_tcp()` / `accept_tcp()` 实现 RFC 6062 TCP relay：在控制连接上发 Connect（或等待 ConnectionAttempt indication），再开独立客户端数据连接做 ConnectionBind，成功后返回 `TurnTcpConnection`（`ByteChannel` 承载无封装的原始字节），入站连接需先对 peer IP 安装 CreatePermission；不做多连接并发自动分发（调用方按 connection id 自行分发）或 TCP keep-alive。仍不支持后台定时续租、分配过期自动重建和 UDP relay 与 TCP relay 混合分配；MESSAGE-INTEGRITY 校验已按 RFC 8489 正确处理服务器附带的 FINGERPRINT，但客户端不主动发送该属性。Send/Data Indication 本身不认证，应用 payload 需自行保护。仍不做对称 NAT 行为分类，也不承诺跨所有 NAT 类型可连通。`punch_udp_endpoint()` 只向已知对端端点发小包，端点交换由调用方或服务发现携带的属性完成。
- `platform/ice.hpp` 提供最小 RFC 8445 ICE：从 `local_interfaces()` / STUN / TURN 收集 host、server-reflexive、relay 候选，按 RFC 5.1.2.1 计算候选优先级、按 6.1.2.3 计算 pair 优先级；连通检查是带短期凭据的 STUN Binding Request（USERNAME=`remote:local`、PRIORITY、ICE-CONTROLLING/ICE-CONTROLLED、MESSAGE-INTEGRITY 用对端密码），487 角色冲突按 RFC 7.2.5.1 翻转。`ice_handle_binding_request()` 校验入站请求（USERNAME=`local:remote`、MESSAGE-INTEGRITY 用本端密码）并回带 XOR-MAPPED-ADDRESS 的响应或 487（同角色冲突按 RFC 7.3.1.1 以 tie-breaker 决定保角色/翻转），返回观察到的对端地址与 PRIORITY；`ice_relay_connectivity_check()` / `ice_handle_relay_binding_request()` 是经既有 `TurnSession` 收发 TurnData 的 relay 等价实现。`IceAgent` 由调用方驱动、无后台线程，可走两条路径：显式 `check_next()` / `nominate()`，或按 `next_due_ms()` 轮询 `step(now_ms)` 推进 RFC 8445 定时检查状态机（`IcePairState` 的 Frozen/Waiting/In-Progress/Succeeded/Failed、`IceScheduleOptions` 默认 Ta=50ms/RTO≥500ms/7 次重传、同事务同 transaction id 的 RTO 重传、触发检查队列优先、可选 aggressive nomination 在首个有效 pair 上自动提名）；487 翻转角色后重算 pair 优先级。支持 `add_remote_candidate()` 动态 trickle 与 `handle_inbound()` / `handle_relay_inbound()` 被动把入站请求源地址提升为 peer-reflexive 候选（RFC 7.3.1.4），把最高优先级匹配 pair 标为有效、其余标为触发检查。relay 候选可通过 `IceGatherOptions::turn_session_out` 交出 allocation，再用 `IceAgent::create_with_relay()` 挂接 `TurnSession` 主动检查/提名 relay pair（调用方持有并保持 allocation 用于中继媒体）；未挂接时 relay 候选仅用于信令描述。另提供不接触 socket 的报文级助手 `ice_is_stun()` / `ice_random_tie_breaker()` / `ice_build_binding_request_packet()` / `ice_classify_binding_response_packet()` / `ice_process_binding_datagram()`，供共享 socket 上自行解复用 ICE/DTLS/SRTP 的调用方使用；受控端在 `handle_inbound()` / `handle_relay_inbound()` 收到合法的 `USE-CANDIDATE` 请求时按 RFC 6.2.4.2.1 自动提名 pair 并写入 `selected()`，之后仍应答重传请求。不做 TCP 候选、不做后台调度线程。
- UDP 服务发现使用本地 UDP 套接字发送 JSON 公告（service/instance/host/port/ttl/attributes），支持单播目标列表与广播地址（`SO_BROADCAST` 已开启）。`ServiceDiscoverySecurity::shared_secret` 非空时启用 HMAC-SHA-256 签名（覆盖全部公告字段）、Unix 时间戳 skew 检查和随机 nonce 重放抑制；接收端配置密钥后会拒绝未签名、错密钥、过期和重复的公告。发现结果按 service+instance+endpoint 去重并按 TTL 过期，畸形公告直接忽略。签名提供认证和新鲜度，不提供保密性：payload 仍是明文，需要机密性时应放在可信 LAN/VPN 或加密 overlay 内。
- `platform/mdns.hpp` 在自定义广播发现之外提供标准 mDNS/DNS-SD：DNS 线格式编解码（名称压缩指针、PTR/SRV/TXT/A/AAAA、questions/answers/authorities/additionals），`MdnsDaemon` 可公告服务、发 PTR 查询并按 TTL 缓存发现结果；IPv4 默认多播组 224.0.0.251:5353，IPv6 可传 `ff02::fb`（`UdpSocket::join_multicast` / `set_multicast_ttl` 按地址族支持 IPv4/IPv6，IPv6 link-local 组用 `local` 传接口索引），`targets` 可改成单播或跨网段桥接。`MdnsRecord::cache_flush` 对应 RFC 6762 §10.2 class 高位：出站公告对唯一记录（SRV/TXT/A/AAAA）置位、共享 PTR 不置位；入站识别 TTL=0 goodbye（§10.1）删除缓存与 PTR cache-flush 清空未列出的同类型实例。`probe()` 实现 RFC 6762 §8.1 调用方驱动探测：先发 question ANY + authority 提议记录，`poll()` 按 250ms 推进 3 轮，期间收到同名不同 rdata 的响应/authority 冲突则重命名实例（`name (2)`…）重新探测，3 轮无冲突后发布并公告；`probe_status()` 报告状态，`set_clock()` 可注入时钟便于测试。不做 legacy unicast 查询、广域 DNS、随机探测延迟或同时探测 tie-break 完整实现；记录明文无认证，需要认证用带 shared_secret 的 `ServiceDiscovery`。
- `platform/network_watch.hpp` 通过定期采样 `local_interfaces()` 的地址集合检测网络变更（网卡上下线、DHCP、VPN、Wi-Fi 漫游），`NetworkWatcher` 在地址集合变化时回调（可去抖），调用方可据此重绑 socket、重新注册服务发现或重建 TURN 分配；采样函数可注入以便测试。基于轮询的实现跨平台一致，但看不到不改变地址的路由度量变化，也不检测链路速率/DNS 变化。
- 远程文件存储提供 HTTP 客户端 `RemoteFileStore` 和配套最小服务端 `RemoteStoreServer`：约定 `GET /list`、`GET /stat`、`GET /download`（支持 `bytes=N-` Range 续传）、`POST /upload`（multipart/form-data，`HttpFormFile::path` 流式上传）、`DELETE /file`；下载先写 `<local>.part`，校验服务端 stat 返回的 SHA-256 后再原子改名，校验失败删除 `.part`。服务端强制 Bearer token（常量时间比较），把路径限制在 root 内并检查现有符号链接，按 service/instance 之外的文件树列出条目；单次连接只处理一个请求，不内置 TLS， HTTPS 应在反代终止。上传先写 `.uploading` 再替换目标，但仍会在提交前删除旧文件，不是 Windows 上的原子替换。
- DTLS 1.2 会话（`platform/dtls.hpp`）仅在 OpenSSL TLS 后端构建中可用，复用调用方已有的 `UdpSocket`（自定义 BIO 收发数据报），支持服务端证书校验、可选客户端证书和 1200 字节 MTU 限制；SChannel / 无 TLS 构建返回 `kNotConfigured`，不会降级明文。`peer_certificate_fingerprint_sha256()` 读取对端证书 DER 的 SHA-256 指纹。`DtlsOptions::srtp_profiles` 非空时通过 RFC 5764 `use_srtp` 扩展按优先级声明 profile 名称列表（如 `"SRTP_AEAD_AES_128_GCM"`、`"SRTP_AES128_CM_SHA1_80"`），握手后 `selected_srtp_profile_id()`/`selected_srtp_profile()` 返回协商结果（未协商为 0/空串；OpenSSL 编译禁用 SRTP 时返回 `kNotConfigured`）。DTLS 仍是无连接数据报语义，不提供重传/拥塞控制，应用消息需自行分片或保持小于 MTU；OpenSSL 后端自定义 BIO 按 RFC 7983 首字节范围（20..63）过滤非 DTLS 数据报，共享 socket 上的 STUN/SRTP 包不会进入 OpenSSL，也不会被误记为 DTLS peer。
- `platform/sdp.hpp` 提供 SDP（RFC 4566）与 WebRTC 属性：解析/序列化 `v/o/s/c/t/m`、`a=mid`、`a=setup`（actpass/active/passive/holdconn）、`a=fingerprint`（SHA-256 32 字节、大小写归一化）、`a=ice-ufrag`/`a=ice-pwd`（会话与媒体级）、`a=group:BUNDLE`、`a=rtpmap`/`a=fmtp`/`a=rtcp-fb`（会话与媒体级）、`a=sendrecv/sendonly/recvonly/inactive`、`a=rtcp-mux`，以及 RFC 8839 `a=candidate`（`SdpIceCandidate`，支持 raddr/rport/tcptype）；拒绝畸形指纹/角色/候选/rtpmap，忽略未知属性与其他 group 语义。`sdp_negotiate_codec(local, remote)` 按本地 `m=` format 顺序匹配双方 rtpmap（encoding 大小写不敏感、clock/channels 归一，0 与 1 声道等价，静态 PT 0/8/9/18 可无 rtpmap），`sdp_bundle_mid()` 校验 BUNDLE 中每个 mid 都存在并返回首个 mid。`platform/dtls_srtp.hpp` 在其上提供 offer/answer 协商：`dtls_srtp_make_offer()` 生成 `setup:actpass` 与本地证书指纹，`dtls_srtp_make_answer()` 按 offer 的 setup 选择 active/passive 并回带指纹；`dtls_srtp_handshake()` 根据双方 setup 推导 DTLS 客户端/服务端角色、通过 `use_srtp` 按可选 `suites` 列表（默认仅 `kAes128CmSha1_80`）协商 SRTP 套件（无交集或协商结果不在本地列表时报错）、强制校验对端证书指纹，再用 `EXTRACTOR-dtls_srtp` 导出对应长度密钥材料（CM 60 / GCM 56 字节）并拆成方向性 `send_keys`/`receive_keys`，结果记录在 `DtlsSrtpSession::suite`（客户端密钥用于客户端→服务端，反向亦然）。服务端会强制请求客户端证书以便核对指纹；`verify_peer` 仍保留给额外 CA 校验。不做完整 SDP/ICE/信令栈、不做非 SHA-256 指纹；DTLS-SRTP 仍只选匹配 mid 的一条媒体线，多 m= 线/BUNDLE 仅做编解码与校验。
- `platform/webrtc.hpp` 把 ICE、DTLS-SRTP 与 SRTP/SRTCP 串成单 socket 的端到端 WebRTC 媒体会话：`webrtc_make_offer()` / `webrtc_make_answer()` 生成多 `m=` 线 SDP（含 `a=group:BUNDLE`、`a=mid`、`a=ice-ufrag`/`a=ice-pwd`、`a=candidate`、`a=setup`/`a=fingerprint`、`a=rtcp-mux`、`a=direction`、rtpmap/fmtp/rtcp-fb），按 mid 匹配并对无共同编码的 `m=` 线以 `port=0` 拒绝、把共同 format 按 offer 顺序排列使双方 `webrtc_negotiated_media()` 得出一致 PT；`webrtc_can_reuse_transport()` 校验 ICE 凭据与指纹以判定能否原地重协商。`WebRtcSession` 拥有绑定 UDP socket（BUNDLE 传输），由 `create()` / `create_offer()` / `create_answer()` / `set_remote_description()` / `connect()` 驱动：先在同一 socket 上跑 ICE 连通检查与提名（持续应答对端 Binding Request、处理 487 角色冲突与 `USE-CANDIDATE`），再在选中的 5 元组上完成 DTLS-SRTP `use_srtp` 套件协商与指纹校验、核对 DTLS peer 与选中 ICE 远端一致，再从 exporter 导出方向性密钥；RTP/SRTP 直接走该 UDP socket（不经 DTLS 记录封装），按 SSRC 独立 `SrtpContext` 维护 ROC/序列/重放状态，SRTCP 共享上下文收发复合 RTCP。BUNDLE 入站按 RFC 8285 单字节 MID 扩展（`rtp_set_mid_extension()` / `rtp_mid_extension()`，默认扩展 id=1）→已登记 SSRC（`set_remote_ssrc()`）→协商 PT 解复用；`send_rtp()` 自动写入协商 PT 与 MID 扩展、`send_rtcp()` 保护已编码的 plain RTCP、`receive()` 分类 RTP/RTCP 并继续应答 STUN；`renegotiate()` 在 ICE 凭据与指纹不变、DTLS 角色不变时原地更新媒体编解码/方向而不重跑握手。无 TLS/DTLS 后端（SChannel、无 TLS）时 `connect()` 返回 `kNotConfigured` 而不降级明文；媒体仅走绑定的 UDP socket（不接 TURN relay 腿），不做信令传输、TURN relay 媒体、DTLS 中途重协商、BUNDLE 跨连接复用或 SRTP MKI/rekey；共享 RTP/SRTCP 复用时避免使用 RTP PT 64..95（marker=1 会落入 RTCP 首字节范围 192..223）。
- 指标导出由 `foundation/diagnostics/metrics_export.hpp` 提供：`export_prometheus()` 输出 Prometheus 文本 exposition（`# HELP`/`# TYPE` 每个指标族各一次、样本按名称与标签排序、非法字符替换为 `_`、可选前缀，counter/gauge 由最后一次 increment/set 决定）；`export_otlp_json()` 输出 OTLP/HTTP JSON（resourceMetrics/scopeMetrics/metrics，int64 按 protobuf JSON 映射写成字符串，counter 为 cumulative monotonic sum，gauge 为 gauge）。`MetricsRegistry` 支持可选标签维度：`increment(name, labels, by)` / `set(name, labels, value)` 让每个 `(name, labels)` 成为独立序列，标签按 key 排序；导出时 Prometheus 写成 `{key="value",...}`（值做反斜杠/引号/换行转义），OTLP 写成 datapoint attributes。无标签重载与旧行为一致。网页控制台通过 `WebConsoleOptions::metrics` 注入 registry 后提供 `GET /api/metrics`（需 kView，Prometheus 文本）拉取端点。`MetricsRegistry` 另支持 histogram/summary：`define_buckets(name, labels, bounds)` 设定显式桶边界（默认 Prometheus 常用延迟桶），`observe(name, labels, value, summary=false)` 记录一次观测，内部按累积桶计数 + sum + count 存储，快照拷贝后无锁导出。Prometheus 输出 `name_bucket{le=...}` / `name_sum` / `name_count`（summary 输出固定 φ=0.5/0.9/0.99 的近似分位数），OTLP JSON 输出 `histogram`（bucketCounts 转为非累积）或 `summary`（quantileValues）；分位数用桶上界线性近似，不存储原始样本。counter/gauge 与无标签重载行为不变。仍不含 OTLP gRPC 推送、exemplars 或精确分位数（t-digest）。
- PFX 密码在 Windows 通过 DPAPI 加密后写入配置；没有系统密钥库的其他平台不持久化密码。旧配置中的明文密码会在下次保存时移除。
- HTTP 客户端是 HTTP/1.1 会话模型，支持 `multipart/form-data`（文本字段 + 二进制文件，自动生成 Boundary，也提供独立的编解码 API）、`Range` 请求与 206 响应，以及通过 `HttpFormFile::path` 从磁盘流式上传文件；独立编码函数 `encode_multipart_form` 仍是全内存语义。响应体可用 `HttpSession::open_stream()` 增量读取：`HttpResponseStream::read()` 逐块返回，支持 Content-Length / chunked / close-delimited，内存占用与单次读取缓冲相关而非响应总大小；流独占连接、析构时关闭且不归还池。流式请求会按 `max_redirects` 跟随 3xx，返回的 `final_url` / `redirect_chain` 记录最终地址与跳转链，`follow_redirects=false` 可让调用方自行处理。非流式 `request()` 会解压 gzip/deflate（deflate 兼容 zlib 与 raw 两种封装，输出受 `max_body_bytes` 限制），br 因仓库没有 Brotli 依赖而明确拒绝；流式读取仍拒绝任何 Content-Encoding，因为增量解压需要独立的流式解压器。正向代理支持 `HttpRequest::proxy_url`（`http://`：明文 HTTP 用绝对请求目标，HTTPS 用 CONNECT 隧道并在其中端到端握手，代理 URL 中的用户名密码走 Basic `Proxy-Authorization`）、`HttpRequest::socks5_proxy_url`（RFC 1928/1929，支持用户名密码，CONNECT 后可承载 HTTPS）和 PAC：`HttpRequest::pac_script` 传脚本文本，`pac_file` 读本地文件（也接受 `file://`），按 `FindProxyForURL` 的常见规则返回 `PROXY`/`SOCKS5`/`DIRECT`。PAC 有意不做 JavaScript 求值，只支持 `shExpMatch`、`dnsDomainIs`、`isInNet`、`isPlainHostName`、`localHostOrDomainIs`、`isResolvable` 以及 `url`/`host` 比较与 `&&`/`||`/`!` 组合；未知表达式按 false 处理，脚本应始终有普通 `return` 兜底。显式代理优先于 PAC，重定向会按新 URL 重新执行 PAC。默认仍是 HTTP/1.1；`HttpRequest::http2=true` 时切换到 HTTP/2：https 走 TLS ALPN 协商 `h2`（协商不到就失败，绝不静默降级），http 走 h2c prior knowledge，复用同一套代理/CONNECT/SOCKS5/重定向/Cookie/解压逻辑，但连接不与 HTTP/1.1 混用且 `open_stream()` 明确拒绝 HTTP/2。

- `platform/quic_crypto.hpp` 是零依赖 RFC 9001 QUIC v1 包保护：AES-128-ECB（header protection mask）、AES-128-GCM/GHASH（packet payload AEAD）、HKDF-Extract / HKDF-Expand-Label（TLS 1.3 `tls13 ` 前缀）、Initial salt 与 client/server Initial key 派生、packet number 编解码与截断重建、Long/Short header 的 `quic_protect_packet()` / `quic_unprotect_packet()`。密钥由调用方显式提供（可来自任意 TLS 1.3 栈或测试夹具），AES/GHASH/HKDF 均以官方向量校验（NIST SP 800-38D AES-128-GCM Test Case 2、RFC 9001 Appendix A.1/A.2/A.3）。不集成 TLS 1.3 握手。
- `platform/quic.hpp` 是 RFC 9000 帧层与调用方驱动的单加密级别连接状态机，构建在 `quic_crypto.hpp` 之上：variable-length integer（1/2/4/8 字节）、常见帧类型（PADDING/PING/ACK/ACK_ECN/CRYPTO/STREAM/MAX_DATA/MAX_STREAM_DATA/MAX_STREAMS/RESET_STREAM/STOP_SENDING/CONNECTION_CLOSE/HANDSHAKE_DONE/PATH_CHALLENGE 等）的编解码、Long/Short header 封装与 `quic_protect()` / `quic_unprotect()`；`QuicConnection::create()` 接收显式读写密钥，`send_stream()` 把数据按最大包载荷分片为受保护的 STREAM 包，`receive_packet()` 解密并解析帧、按 offset 重排流字节、确认包号并回补流控信用，`read_stream()` / `take_ack()` / `take_control()` / `retransmit(now_ms)` 由调用方驱动。无后台线程、socket、拥塞控制或复杂丢包恢复（仅简单 RTO 指数退避重传未确认 STREAM 帧）；不做 TLS 1.3/QUIC 握手集成、包合并、Retry/Version Negotiation、连接迁移、ECN、BBR/CUBIC、DATAGRAM 帧或多路径调度。
- `platform/qpack.hpp` 是零依赖 RFC 9204 QPACK 静态表字段段编解码：99 项静态表（Appendix A）、前缀整数与霍夫曼字符串字面量（复用 RFC 7541 原语，择短选用 Huffman/明文）、字段段前缀（Required Insert Count=0、Base=0）与 Indexed/Literal 字段行；显式拒绝动态表引用（非 0 的 Required Insert Count/Base、post-base 索引），不做动态表、encoder/decoder 流或阻塞解码，已用 RFC 9204 Appendix B.1 向量校验。
- `platform/http3.hpp` 是 RFC 9114 HTTP/3 帧层与调用方驱动的客户端会话：DATA/HEADERS/CANCEL_PUSH/SETTINGS/PUSH_PROMISE/GOAWAY/MAX_PUSH_ID 帧与 varint 帧头、SETTINGS 参数（含重复 ID 拒绝）、控制流流类型 0x00、请求/响应伪首部辅助；`Http3Session::create()` 在 client 单向控制流（id 2）发送 SETTINGS，`submit()` 在 client 双向流（0,4,8,…）发 QPACK HEADERS + DATA，`receive_packet()` 经 `QuicConnection` 解包并解析入站控制流与响应流，`take_response()` / `take_peer_settings()` / `drain()` 由调用方驱动（ACK、控制帧、RTO 重传）。基于静态表 QPACK，无需 QPACK encoder/decoder 流；不做动态表、server push、CONNECT/Extended CONNECT、Alt-Svc、GOAWAY 自动管理或空闲超时、TLS 1.3/QUIC 握手集成。
- `platform/http2_hpack.hpp` 是零依赖 RFC 7541 HPACK：静态表 61 项与 257 项霍夫曼码表由 RFC 附录 A/B 生成并校验（Kraft 和=1），支持整数编码、动态表与 size update、带/不带霍夫曼的字符串字面量、Indexed/Incremental/Without/Never Indexed 四类首部表示，编解码器跨 header block 保持动态表状态；已用 RFC 附录 C 的全部 12 组状态化向量验证。
- `platform/http2.hpp` 是 RFC 7540 帧层与调用方驱动的客户端/服务端会话：连接前言、SETTINGS/ACK、HEADERS/CONTINUATION/DATA/WINDOW_UPDATE/PING/GOAWAY/RST_STREAM/PRIORITY/PUSH_PROMISE，HPACK 头压缩、响应头与 body、双向流量控制、PING 响应与 body 上限。`Http2Session::create()` 完成前言与 SETTINGS 握手；`request()` 串行跑一个流（stream id 1,3,5,…），`submit()`/`poll()`/`response()` 则在单线程上交错多个在途流实现并发多路复用；`Http2Priority` / `Http2PriorityTree` 提供 §5.3 依赖权重树与 `ordered_streams()` 发送顺序，`send_priority()` 发 PRIORITY 帧；响应尾 HEADERS 分离到 `Http2Response::trailers`，`take_pushed()` 收集 server push（`PUSH_PROMISE` + 推送 HEADERS/DATA/trailer，`set_enable_push()` 控制 `ENABLE_PUSH`）。`http2_upgrade_headers()` / `http2_upgrade()` 完成 HTTP/1.1 `Upgrade: h2c` 切换（101 后多余字节经预读缓冲保留，h2c upgrade 禁用 push）。`Http2ServerSession::accept()`/`read_request()`/`send_response()`/`drain()` 提供单连接服务端：`read_request()` 返回完整请求（含 body 与 trailers），`send_response()` 写 HEADERS+DATA+尾 HEADERS 并遵守流控，`drain()` 在关闭前排空入站控制帧避免 TCP RST。不做 HPACK 动态表大小主动调整、自动 TLS/ALPN 管理、后台定时流控/keep-alive、推送流自动重试或跨连接的流调度。
- `platform/http_transfer.hpp` 把单 Range 续传补成完整下载器：`http_validators()` / `http_apply_validators()` 提取与回放 ETag / Last-Modified，`http_conditional_get()` 在 304 时复用缓存 body、在 200 时刷新校验器；`http_request_with_retry()` 对传输失败和 408/425/429/5xx 做指数退避重试（退避函数可注入，测试不真实休眠）；`http_download_ranges()` 按已知总大小分块并行 GET（每块校验 206 与 Content-Range），每个 worker 独占一个 `HttpSession`，用 per-host 门限限制并发请求数，最后按序拼回完整 body。条件请求与重试都复用现有 `HttpSession`，不引入新协议栈；仍不做 ETag 强弱比较语义、多 Range 合并成一次请求、断点续传落盘（仍由 `RemoteFileStore` 的 `.part` 负责）或 HTTP/2。
- 网络控制台的服务端传输可以并存：`listen_tcp()`、`listen_pipe()`、`bind_udp()` 各自保留监听器，`NetView::status_text` 会逐项列出仍在运行的监听；`stop_transport(kind)` 只停其中一个，停掉最后一个才回到 `kNone`。客户端传输（`connect_tcp()`/`connect_pipe()`）互斥，连接时会关闭全部监听器与既有对端。`NetView::transport` 只报告主传输（TCP 优先，其次管道、UDP），单一传输的用法保持不变。频道是一个去重列表：`set_channels()` 用逗号分隔的字符串填充（`set_channel()` 等价于单元素列表），发出的消息携带第一个频道，对端房间匹配任一频道即视为本频道成员；空列表回退到 `lobby`。协议本身每帧只带一个频道，所以多频道是本地视图的选择器，不是服务端的硬过滤。
- 网页控制台支持按用户授权：`--auth-users users.ini` 启用用户库，`POST /api/login` 用用户名密码换取内存会话令牌（默认 8 小时，`--session-hours` 可调，进程重启即失效）。用户库只存 `pbkdf2-sha256$迭代次数$盐$摘要`，每次加盐、不落明文；内置角色 `viewer`（只读）、`operator`（连接/收发/文件/HTTP/断开对端）、`admin`（全部），角色字段也可直接写逗号分隔的权限名。每个端点按权限检查：未认证 401、认证但权限不足 403，两种拒绝都记入审计。审计通过 `GET /api/audit` 查询（需 `kAudit`），`GET /api/users` 管理用户（需 `kAdmin`，不回显 hash），页面提供登录/注销与用户管理入口。旧的 `--auth-token` 仍然可用，视为 admin bearer；两者都没配置时回环控制台保持零配置的本地 admin。非回环绑定现在接受 `--auth-token` 或 `--auth-users` 任一身份来源，但 TLS 仍必需。会话与审计默认只在内存中；加 `--session-file sessions.json` 可让登录会话跨进程重启续接，令牌先用系统密钥库加密（Windows DPAPI）再写入文件、文件里没有可用的明文 bearer token，无系统密钥库的平台会拒绝该选项。前端在 401/403 时会清除本地令牌并停止重连。审计仍只在内存；没有内置的初始管理员创建命令，首个 admin 需通过用户库文件或 `AuthStore::add_user()` 建立。
- UDP 默认单报文上限 1200 字节，超长消息自动分片并按消息摘要重组（乱序、重复与畸形片段可安全处理）。应用消息默认启用 stop-and-wait ARQ：消息 id、接收端 ACK、超时重传和重复消息过滤；两端都支持 ARQ 才生效，旧端会忽略 `mid`/`udp_ack` 并可能重复收到重传。没有拥塞控制，超过最大重传次数后报错。可靠文件传输仍走 TCP 或命名管道，接收方可从已有 `.part` 前缀续传，最终仍以 SHA-256 校验。
