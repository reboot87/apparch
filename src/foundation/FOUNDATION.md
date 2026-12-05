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
| `core/result.hpp` | `Result<T>` / `Error`,可组合的错误传播 |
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
| `text/json.hpp` | `JsonValue`,pimpl,可换 nlohmann 后端 |
| `text/detail/format_builtin.hpp` | 内置格式化后端 |
| `text/detail/format_fmt.hpp` | fmt 后端适配器(保留兼容) |
| `text/detail/json_tree.hpp` | 内置 JSON 树实现 |

### system — 系统、文件、时间与并发
| 文件 | 职责 |
|---|---|
| `system/file.hpp` | `read_file` / `write_file` / `atomic_write` + copy/move/size/exists |
| `system/path.hpp` | `data_dir` / `ensure_dir` + expand_home / canonical / `executable_dir` |
| `system/env.hpp` | 跨平台环境变量读取 |
| `system/process.hpp` | `process_id` / `executable_path` / `process_name` / `hardware_concurrency` |
| `system/shared_library.hpp` | `SharedLibrary`:dlopen/LoadLibrary 的 RAII 包装 + `symbol<T>()` |
| `system/plugin_abi.h` | 插件 C ABI:描述符、特性表、入口符号(纯 C,跨编译器稳定) |
| `system/plugin.hpp` | `Plugin` / `PluginHost`:加载、ABI 校验、特性注册、目录扫描 |
| `system/thread.hpp` | `ThreadPool` + shutdown/submit |
| `system/time.hpp` | `unix_millis` / `iso8601` + 计时器 |
| `system/config.hpp` | `Config` 配置加载 |
| `system/id.hpp` | `new_uuid` |

### diagnostics — 日志、事件与自测
| 文件 | 职责 |
|---|---|
| `diagnostics/log.hpp` | 日志公共 API(Logger/SourceLocation/registry) |
| `diagnostics/log_format.hpp` | 格式化日志糖(`logger.warn(...)`) |
| `diagnostics/log_builtin.cpp` | 内置日志后端 |
| `diagnostics/log_spdlog.cpp` | spdlog 后端适配器 |
| `diagnostics/event.hpp` | 线程安全 `Event` / `ScopedConnection` |
| `diagnostics/test.hpp` | 轻量自测框架(`APPARCH_TEST_CASE`) |
| `diagnostics/metrics.hpp` | 计数器/计量器(新) |
| `diagnostics/stopwatch.hpp` | RAII 计时器(新) |

## 约定
- 新增能力先判断归属类别；跨类依赖只能是高层类依赖低层类
  （`diagnostics` → `text`/`system` → `core`),不允许反向。
- 公共头不 include 第三方头；第三方只在 `*.cpp` 或 `detail/` 中出现。
- 每个新能力必须有对应 `tests/test_core.cpp` 测试。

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
3. **`Plugin` / `PluginHost`（宿主）** — `scan(dir)` 只接受平台命名约定的库
   （`.dll` / `.so` / `.dylib`），ABI 不符、缺入口符号、重复插件名的库被跳过并
   写入 `errors()`，不会中断启动。`FeatureHandle` 是实例的 RAII 持有者，析构时
   回调插件自己的 `destroy()`，优先于裸 `create()`/`destroy()` 配对。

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

唯一禁止的是两个**有状态单例**：

- `get_logger()` / 命名 logger 注册表；
- `Metrics::*` 注册表。

静态链接会让插件拿到属于它自己的一份注册表，日志进不了宿主的 sink、计数器宿主也读不到。
插件出错应该返回错误码，由宿主带着上下文（文件路径、插件名）记录日志——`error_text()`
这类回调就是为此存在的。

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
