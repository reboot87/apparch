# foundation 分类蓝图

foundation 是分层架构的最底层（`foundation` → `platform`/`domain` → `application` → `ui`，
由 `scripts/check-layers.ps1` 守卫）。所有通用能力都放这里，业务层直接复用，不允许
各 `.cpp` 各写一遍（如 `hex()` / `read_file()` 的历史重复）。

## 分类原则

按**职责**分四类，物理目录与逻辑分类一致。第三方库（fmt/spdlog/nlohmann）只作为
可替换后端放进 `detail/`,公共头绝不暴露第三方类型。

### core — 核心类型与工具（无外部依赖,C++17 标准库）
| 文件 | 职责 |
|---|---|
| `core/result.hpp` | `Result<T>` / `Error` / `ErrorCode`,可组合的错误传播与机器可读的失败分类 |
| `core/scope.hpp` | `ScopeGuard` / `make_scope_guard`,RAII 清理 |
| `core/bytes.hpp` | `ByteSpan` / `BinaryReader`,字节视图与 little-endian 读取 |
| `core/assert.hpp` | 契约检查 `contract_failure` |
| `core/noncopyable.hpp` | `Noncopyable` 基类 |
| `core/bit_flags.hpp` | 类型安全的位标志 |

### text — 文本、格式化与序列化
| 文件 | 职责 |
|---|---|
| `text/string.hpp` | 字符串算法(trim/split/join/replace/utf8/url 编码等) |
| `text/format.hpp` | 类型擦除格式化 API(后端编译进库) |
| `text/format_arg.hpp` | `FormatArg` 类型擦除参数 |
| `text/hex.hpp` | `hex` / `hex_padded` / `hex_bytes` |
| `text/base64.hpp` | `base64_encode` / `base64_decode`，纯头文件 |
| `text/glob.hpp` | `glob_match` / `glob_is_literal`：`*` `?` `**` `[a-z]` `[!abc]`，`*` 不跨分隔符、`**` 可跨，`src/**/x` 可匹配 `src/x` |
| `text/checksum.hpp` | `crc32`（IEEE，支持分块）、`fnv1a64`、`sha256` / `sha256_hex`（自带实现，无第三方依赖） |
| `text/unicode.hpp` | `utf8_to_utf16` / `utf16_to_utf8` / `utf8_to_utf32` / `utf32_to_utf8` / `utf8_next` / `utf8_append`；严格校验 overlong、代理对、越界，失败 `kFormat` 带字节偏移 |
| `text/regex.hpp` | `Regex`：`compile` / `matches` / `search` / `capture` / `replace_all`；默认 std::regex（ECMAScript），`APPARCH_REGEX_BACKEND` 预留 RE2 切换；非法模式 `kFormat` |
| `text/compress.hpp` | `compress` / `decompress` / `compression_available`，支持 zlib/gzip/raw deflate；`APPARCH_COMPRESS_BACKEND` 0=无（`kNotConfigured`）1=zlib；解压带输出上限防内存炸弹 |
| `text/decompress_stream.hpp` | `DecompressStream`：增量解压 zlib/gzip/raw deflate/brotli，`create/push/finish/finished` |
| `text/deflate_stream.hpp` | `DeflateStream`：有状态 raw deflate 上下文（Z_SYNC_FLUSH、尾标剥离/补齐、`reset_context`），供 RFC 7692 permessage-deflate 跨消息复用滑动窗口 |
| `text/humanize.hpp` | `format_size`：字节数转 "1.5 MB"，纯头文件 |
| `text/json.hpp` | `JsonValue`,pimpl,可换 nlohmann 后端 |
| `text/detail/format_builtin.hpp` | 内置格式化后端 |
| `text/detail/format_fmt.hpp` | fmt 后端适配器(保留兼容) |
| `text/detail/json_tree.hpp` | 内置 JSON 树实现 |

### system — 系统、文件、时间与并发
| 文件 | 职责 |
|---|---|
| `system/file.hpp` | 全部返回 `Result`：`read_file` / `write_file` / `atomic_write` + copy/move/remove/`file_size`/`file_exists` + `list_directory`（`DirEntry`：名字/大小/是否目录/修改时间）+ `walk_directory`（递归遍历，`WalkOptions` 控制深度/符号链接/是否含目录，子目录失败进 `errors` 不中断）。不存在返回 `kNotFound`，类型不对返回 `kInvalidArgument`，其余失败返回 `kIo` 并带平台码文本 |
| `system/error_text.hpp` | `system_error_text` / `last_system_error` / `platform_error`：平台错误码与 UTF-8 文本 |
| `system/path.hpp` | `ensure_dir` / `absolute_lexical` / `executable_dir` 返回 `Result`；`home_dir` 返回 `optional`（HOME 可能不存在，属"结果可能不存在"而非失败）+ expand_home / `data_dir` |
| `system/command_line.hpp` | `command_line(argc, argv)` → `CommandLine{text, paths}`：两个视图按索引对齐。Windows 从 `GetCommandLineW`/`CommandLineToArgvW` 读取，POSIX 直接用 argv；所有工具的入口必须用 `paths[i]` 构造路径 |
| `system/env.hpp` | `get_env`：跨平台环境变量读取（MSVC 用 `_dupenv_s` 避开 C4996） |
| `system/process.hpp` | `process_id` / `hardware_concurrency` 返回 `optional`；`executable_path` / `process_name` 返回 `Result`（失败带平台码文本）；`run_process` 启动子进程并捕获 stdout/stderr/退出码，支持工作目录与输出上限（POSIX 下 exec 失败表现为退出码 127） |
| `system/mmap.hpp` | `MappedFile`：只读整文件内存映射（Windows `CreateFileMapping` / POSIX `mmap`），移动语义，空文件合法，缺失 `kNotFound` |
| `system/file_watch.hpp` | `FileWatcher`：目录变更监控，`poll()` 非阻塞返回 `FileEvent`（增/删/改/重命名），不建线程不回调；Windows `ReadDirectoryChangesW`、Linux inotify、macOS `kUnsupported` |
| `system/shared_library.hpp` | `SharedLibrary`:dlopen/LoadLibrary 的 RAII 包装 + `symbol<T>()` |
| `system/plugin_abi.h` | 插件 C ABI:描述符、特性表、入口符号(纯 C,跨编译器稳定) |
| `system/plugin.hpp` | `Plugin` / `PluginHost`：`create`/`create_handle` 返回 `Result`；`scan` 返回 `Result<ScanReport>`（loaded + errors）；`info()` 返回 `optional` |
| `system/thread.hpp` | `ThreadPool` + shutdown/submit |
| `system/time.hpp` | `unix_millis` / `iso8601` / `format_local_time`（返回 `optional<string>`，文件时间 → "YYYY-MM-DD HH:MM"，转换失败是"结果不存在"而非系统错误） |
| `system/config.hpp` | `Config`：通用 `key=value` 配置（`find`/`get`/`get_int`/`get_double`/`get_bool`/`set`/`erase`/`keys`/`save`），类型化读取失败返回 `kNotFound`/`kFormat`，`save` 走 `atomic_write` 且按 key 排序 |
| `system/id.hpp` | `new_uuid` |

### diagnostics — 日志、事件与自测
| 文件 | 职责 |
|---|---|
| `diagnostics/log.hpp` | 日志公共 API(Logger/SourceLocation) + `LoggerRegistry` 显式实例（create/get/default_logger） |
| `diagnostics/log_format.hpp` | 格式化日志糖(`logger.warn(...)`) |
| `diagnostics/log_builtin.cpp` | 内置日志后端 |
| `diagnostics/log_spdlog.cpp` | spdlog 后端适配器 |
| `diagnostics/event.hpp` | 线程安全 `Event` / `ScopedConnection` |
| `diagnostics/test.hpp` | 轻量自测框架(`APPARCH_TEST_CASE`)，内部全局注册表是 **test-only 例外** |
| `diagnostics/metrics.hpp` | `MetricsRegistry` 显式实例：increment/set/get/snapshot（Snapshot 带 counter/gauge 类型） |
| `diagnostics/metrics_export.hpp` | Prometheus 文本 exposition / OpenTelemetry OTLP JSON 导出 |
| `diagnostics/stopwatch.hpp` | RAII 计时器(新) |

## 约定
- 新增能力先判断归属类别；跨类依赖只能是高层类依赖低层类
  （`diagnostics` → `text`/`system` → `core`),不允许反向。
- 公共头不 include 第三方头；第三方只在 `*.cpp` 或 `detail/` 中出现。
- 每个新能力必须有对应测试，放在与子类别同名的文件里：
  `tests/test_foundation_core.cpp`、`test_foundation_text.cpp`、
  `test_foundation_system.cpp` 或 `test_foundation_diagnostics.cpp`。
  共享夹具放 `tests/support/`，不要复制到各个测试文件。

## 错误模型

`Error` 只有两个对外字段：

| 字段 | 类型 | 规则 |
|---|---|---|
| `code` | `std::uint32_t` | 对外**统一**的错误码，由内部 `ErrorCode` 经 `error_code()` 转出；不暴露枚举、不暴露平台类型 |
| `message` | `std::string` | UTF-8，格式为 `<函数名>: <上下文>: <平台文本> (code=<平台码>)` |

**验收标准：看到 `code` 和 `message`，要能准确说出是哪个函数失败的。** 因此：

- `ErrorCode` 枚举是**内部错误码**，只用来分类和生成对外 uint；公共 ABI 不依赖枚举值，
  将来加值不会改变 `Error` 的类型。构造时只能传 `ErrorCode`，调用方无法手写裸数字。
- `message` 必须以 `__func__` 开头（用 `std::string(__func__) + ": " + ...`），再写具体
  出错对象（路径、键名、插件名）。只写"复制失败"这种没有出处的话是不合格的。
- 平台调用给出了错误码时，平台自己的码和字符串**都进 `message`**：
  `platform_error(ErrorCode::kIo, std::string(__func__) + ": cannot open ...", ec)`
  会生成 `open: cannot open '...': 找不到指定的模块。 (code=126)`。POSIX 的 `dlerror()`
  只有字符串没有码，写进 `message` 即可。
- **不要用 `error_code::message()` 生成 UTF-8 文本**：MinGW 上它走 ANSI 代码页，
  中文系统会返回 GBK 字节，日志/窗口/崩溃报告里就是乱码。统一走
  `system_error_text()`（Windows 用 `FormatMessageW` 转 UTF-8）。
- **路径进文本一律用 `u8string()`，不要用 `string()`**：MSVC 的 `path::string()`
  走活动代码页，中文路径到日志/UI/JSON/崩溃报告里就是乱码甚至抛异常；POSIX 上
  两者等价。反过来，**文本要变回路径时不能用 `u8string()` 拼**（MSVC 会把 UTF-8
  当 ANSI 解码），用 `path /=` / `path +=` 在路径空间拼接，见 `file.cpp` 的临时文件
  和 `log_builtin.cpp` 的日志轮转。
- **命令行参数不直接进 `std::filesystem::path`**：Windows 的 `argv` 是活动代码页
  字节，而 MinGW 的窄字符集是 UTF-8，中文文件名会在构造 path 时抛
  `filesystem_error`。入口统一用 `foundation::command_line(argc, argv).paths[i]`。
- `system_error_text()` 只处理 `system_category()`；第三方自己的 category 假定文本
  本来就是 UTF-8，直接返回。
- `to_string(ErrorCode)` 返回稳定英文 token（`"io"` / `"not_found"`），供日志、
  崩溃报告和工具使用，**不做本地化**；面向用户的中文文案由 UI/报告层决定。
- 转发下层错误时 `message` 必须带上内层文本；`code` 若外层有更准确的分类就用外层的
  （如"这个文件不是插件"用 `kFormat`），否则原样保留内层 `code`。
- 同一失败在不同平台/后端必须给同一个 `code`，即使 `message` 的措辞不同。
- `Result::value()` 在错误态是契约违反，调用前必须 `ok()` 判断。

## 返回值语义

| 情形 | 返回类型 | 禁止做法 |
|---|---|---|
| 可预期失败（打开/读写/网络/解析等） | `Result<T>` / `Result<void>` | `bool` + 输出参数、`0`/`-1`/`nullptr` 哨兵、空对象 |
| 结果可能不存在（HOME 目录、进程 id 为 0 平台、时间格式化失败等），失败不是"错误" | `std::optional<T>` | 空字符串、空路径、静态空对象 |
| 只会因契约违反而失败（纯函数、内存充足前提下的操作） | 直接返回 `T` | 任何错误通道 |

- 禁止用空对象、`0`、`-1`、`nullptr` 隐式表达"失败了"——调用方无法与合法值区分。
- 失败必须带上下文：`message` 以 `__func__` 开头，平台调用失败时平台码与文本进 `message`。
- `bool` 返回只允许用在语义本来就是"是/否查询"且查询本身不会失败的场合。


## 插件系统（按需携带动态库）

目标：某个功能需要时才随程序分发对应的动态库，把库放进插件目录即可运行，
不需要重新编译主程序。

三层职责：

1. **`SharedLibrary`（原语）** — `dlopen`/`LoadLibrary` 的 RAII 包装。公共头
   不暴露 `windows.h`/`dlfcn.h`；`symbol<T>()` 用 `memcpy` 搬运函数指针，
   避开数据指针与函数指针互转的可移植性问题。
2. **`plugin_abi.h`（契约）** — 纯 C 结构，跨编译器/标准库稳定：
   - `abi_version` 必须与宿主一致；`struct_size` 允许新插件比宿主大，
     宿主只读自己认识的字段（纯追加字段不需要升 `abi_version`）。
   - `name` / `version` / `description` 元数据。
   - `on_load` 返回非 0 中止加载；`on_unload` 在卸载前调用。
   - `features[]` 的 `create` / `destroy` 都在插件内执行，宿主只传不透明指针，
     绝不自己分配或释放插件对象。
3. **`Plugin` / `PluginHost`（宿主）** — `scan(dir)` 返回 `Result<ScanReport>`，
   只接受平台命名约定的库（`.dll` / `.so` / `.dylib`）；ABI 不符、缺入口符号、
   重复插件名的库被跳过并写入 `ScanReport::errors`，不会中断启动。
   `create(feature)` / `create_handle(feature)` 返回 `Result`，未知特性是
   `kNotFound`。`FeatureHandle` 是实例的 RAII 持有者，析构时回调插件自己的
   `destroy()`，优先于裸 `create()`/`destroy()` 配对。

写一个插件（完整示例见 `tests/test_plugin.cpp`）：

```cpp
#include "foundation/system/plugin_abi.h"

extern "C" APPARCH_PLUGIN_EXPORT const apparch_plugin_descriptor*
apparch_plugin_entry(void) {
  static const apparch_plugin_descriptor kDescriptor = /* ... */;
  return &kDescriptor;
}
```

插件与宿主的**边界**只由这个 C 头定义：入口符号、描述符、以及"对象在插件里创建就在
插件里销毁"的所有权规则。它约束的是跨越边界的那一次调用，不是插件能用的能力范围——
插件是本仓库自己写的，不需要为了 ABI 干净把自己变哑巴。

基础能力的取用分两档：

1. **纯头文件能力，直接 include，零链接**：`core/bytes.hpp`（`BinaryReader` 小端读取）、
   `core/result.hpp`、`core/scope.hpp`、`core/bit_flags.hpp`、`text/hex.hpp`、
   `text/base64.hpp`。这一档是默认选择，绝大多数插件只需要它。
2. **需要 `.cpp` 的能力**（`text/format`、`text/string`、`text/json`、`system/file`、
   `system/path`）：`target_link_libraries(<plugin> PRIVATE apparch_foundation)`。
   该库已开 `POSITION_INDEPENDENT_CODE`，可以直接链进 MODULE；静态链接只拉取被引用的
   目标文件，不会把整个库塞进插件。

日志与计数器都是**显式实例**，不再是进程级全局注册表：

- `LoggerRegistry`：宿主创建一个实例，`create("name")` 建命名 logger，
  `default_logger()` 提供缺省。组件构造时注入 `LoggerPtr`，不自己找全局。
- `MetricsRegistry`：显式实例，`increment/set/get/snapshot`。

插件**不得**静态链接引用这两个注册表实例的翻译单元：静态链接会让插件拿到属于它
自己的一份注册表副本，日志进不了宿主的 sink、计数器宿主也读不到。插件出错应该
返回错误码，由宿主带着上下文（文件路径、插件名）记录日志——`error_text()` 这类
回调就是为此存在的。

部署形态：

- 插件目录默认取 `executable_dir()`（二进制同目录），也可由调用方显式指定。
- `apparch_plugin_info [dir]` 打印已加载插件的元数据/特性，以及被拒库的原因。

约束：

- `create()` 得到的实例必须在插件卸载前 `destroy()`（用 `FeatureHandle` 自动完成），
  因为对象的代码在库里，卸载后再销毁会跳到已释放的内存。
- `abi_version` 只在删除、重排或改变字段语义时递增。

### 写一个新插件

1. 在 `plugins/<名字>/` 下实现 `apparch_plugin_entry`，只 include `plugin_abi.h`
   和你要实现的能力契约头（能力契约放在 `platform/`，纯 C，自带独立版本号）。
2. 在根 `CMakeLists.txt` 里 `add_library(<target> MODULE ...)`，并把 target 加入
   `foreach(plugin_target ...)`，输出目录会自动指向 `<build>/plugins`。
3. 宿主侧用 `PluginHost::scan(dir)` 加载，按特性名 `find_feature`/`create_handle`
   取实例；不认识的能力契约版本在 `from_handle` 里校验并拒绝。

插件目录默认取二进制所在目录，`apparch_plugin_info [dir]` 可以列出已加载插件的
元数据和被拒库的原因。

## 不在 foundation 的能力

有些通用能力刻意留在上层，避免 foundation 依赖网络、TLS 或第三方大件：

| 能力 | 位置 | 说明 |
|---|---|---|
| TLS 通道 | `src/platform/tls.hpp` | 端口式 API，公共头不暴露 OpenSSL/SChannel 类型；`APPARCH_TLS_BACKEND` 切换后端。支持 mTLS、会话恢复、证书/公钥 SHA-256 pin、CRL/OCSP 吊销策略；SChannel 使用 PFX 与系统吊销缓存，OpenSSL 使用 PEM、`crl_file` 与 OCSP staple，不主动访问 CDP/OCSP 服务器 |
| HTTP 客户端 | `src/platform/http.hpp` | HTTP/1.1 会话：重定向、Cookie、gzip/deflate、keep-alive、代理、可选 HTTPS 与 mTLS 客户端证书；`multipart/form-data` 表单字段与二进制文件（自动生成 Boundary，`encode_multipart_form` / `decode_multipart_form` 可独立使用）；`Range` 请求与 206 响应；`HttpFormFile::path` 通过 `HttpSession` 流式上传文件，独立编码函数仍是全内存语义。放在 platform 是因为它依赖 socket/DNS/TLS；TLS 后端不可用时 `https://` 明确失败，不降级成明文 |
| 密钥保护 | `src/platform/secret_store.hpp` | Windows 用 DPAPI 保护小密钥并输出可写进 ini 的 base64；无系统密钥库的平台返回 `kUnsupported`，调用方不得落盘明文 |

## 媒体播放器

播放器刻意不放进 foundation：解码依赖系统多媒体框架，输出依赖音频设备，
都不属于零依赖基础库。

| 层 | 位置 | 说明 |
|---|---|---|
| 公共数据 | `src/platform/media_types.hpp` | `MediaFrame` / `AudioFrame` / `MediaInfo` / `MediaSample` / `SampleKind` / `MediaSourceOptions` / `VideoDecoderBackend`：纯数据、零平台句柄，解码、编排、界面三层共用。任何层都可以 include，不会带进 `MediaSource` / `AudioOutput` 端口 |
| 解码 | `src/platform/media_source.hpp` | `MediaSource` 端口，Windows 用 Media Foundation Source Reader 异步回调输出 RGB32 视频和 PCM s16 音频，读取超时返回 `kTimeout`，避免坏文件阻塞线程；其他平台 `kUnsupported`。无第三方依赖。默认走 DXVA 硬件解码，失败自动回退软解 |
| 音频输出 | `src/platform/audio_output.hpp` | `AudioOutput`，Windows 用 WASAPI 共享模式 + `AUTOCONVERTPCM`，`position_ms()` 作为视频主时钟，`ISimpleAudioVolume` 控制音量；其他平台 `kUnsupported` |
| 同步策略 | `src/domain/playback.hpp` | `PlaybackState`、`SyncPolicy`、`decide_frame()`：纯函数，无时钟、无队列、无 IO。丢帧与等待规则可以穷举测试，不依赖解码器；`application::PlaybackState` 是它的别名 |
| 播放状态机 | `src/application/media_player.hpp` | `MediaPlayer`：打开/播放/暂停/停止/seek/音量/进度，解码线程按音频时钟（含设备缓冲补偿）调度视频帧，落后超过容差且已有更新帧时跳帧，可注入 fake 源做单元测试 |
| 视图模型 | 同上，`PlayerView` | 播放器推给界面的全部渲染数据：状态、位置、时长、`duration_known` / `seekable`、音量、`session` 令牌、媒体名、解码后端文本、`mm:ss` 文本。界面只把这些字段赋给控件 |
| 界面 | `src/ui/win32/media_player_win32.cpp` | 纯渲染 + 动作转发：视频区、按钮、进度、时间、音量；空格播放暂停、左右键 ±5 秒、Ctrl+O 打开。只调用 open/play/pause/stop/seek/set_volume 与 `session()`，不调用 `state()` / `position_ms()` / `duration_ms()` |

界面职责约定：不得出现 `if (player->state() == ...)` 这类业务判断，需要状态时读最近一次
`PlayerView`；`session` 由播放器在 open/seek/stop 时递增，界面只比较不生成，用来丢弃
seek 前已入队的旧帧。时间格式化、媒体名拼接也由播放器完成，界面只做字符串显示。

类型可见性约定：**数据可以上浮，端口不能上浮**。纯数据（`MediaFrame`）任何层都可以 include；
端口（`MediaSource` / `AudioOutput`）只出现在 platform 内部和 application 的实现文件里，公共头
用前向声明。判断标准是"拿到这个类型后能不能绕过编排层做事"：只能读像素就可以上浮，
能 `MediaSource::open()` 直接开媒体就不行。
| 入口 | `tools/media_player_main.cpp` | `apparch_player [文件]` 打开窗口；`apparch_player --info 文件` 无界面打印媒体信息 |

硬件解码约定：
- 编译期开关 `APPARCH_ENABLE_HW_DECODE`（默认 1）决定是否编译 DXVA 路径；设为 0 时
  只走软解，且显式请求 `kHardware` 会返回 `kNotConfigured`，不静默降级。
- 运行时 `MediaSourceOptions::video_backend`：`kAuto` 先试硬解再回退，`kSoftware`
  强制软解，`kHardware` 要求硬解且不回退。两者都不能在编译时关闭的路径上启用硬解。
- D3D11 设备、device manager、纹理全部锁在 `media_source.cpp` 内；硬件帧先由视频处理器
  转成 RGB32 GPU 纹理，再 stage copy 填回 `MediaFrame.pixels`。公共类型里只有
  `MediaInfo::hardware_decoding` 这个 bool，界面拿到的是播放器格式化好的中文文本。
- `ENABLE_VIDEO_PROCESSING` 与 `D3D_MANAGER` 互斥，硬件路径必须用
  `ENABLE_ADVANCED_VIDEO_PROCESSING`；解码设备的多线程保护必须显式打开。

已知边界：无字幕、无播放列表；跳帧只丢弃过期视频帧，
不重采样音频也不插值补帧；播放中 seek 由解码线程异步应用，不会卡住界面，
但如果文件本身在某时间段没有视频帧（例如时间戳存在大段空洞），该时间段只会
出声不显示画面；HTTPS/网络流不在解码层范围内，`https://` 由 HTTP 客户端明确
拒绝而不是静默降级。
