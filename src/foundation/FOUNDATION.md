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
| `system/path.hpp` | `data_dir` / `ensure_dir` + expand_home / canonical |
| `system/env.hpp` | 跨平台环境变量读取 |
| `system/process.hpp` | `process_id` / `process_name` / `hardware_concurrency` |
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
