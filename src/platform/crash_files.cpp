#include "crash_handler.hpp"

#include "detail/crash_state.hpp"

#include "foundation/env.hpp"
#include "foundation/json.hpp"
#include "foundation/time.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iterator>
#include <system_error>

namespace apparch::platform::detail {
namespace {

std::string compiled_build_id() {
#ifdef APPARCH_BUILD_ID
  return APPARCH_BUILD_ID;
#else
  return {};
#endif
}

std::string sanitize(std::string_view input, std::size_t max_length) {
  std::string out;
  out.reserve(input.size());
  for (const char ch : input) {
    if (out.size() >= max_length) {
      break;
    }
    const auto value = static_cast<unsigned char>(ch);
    if (std::isalnum(value) != 0 || ch == '-' || ch == '_' || ch == '.') {
      out.push_back(ch);
    } else {
      out.push_back('_');
    }
  }
  return out;
}

// "2026-12-02T10:11:12.345Z" -> "20261202T101112".
std::string timestamp_token() {
  const std::string iso = foundation::iso8601(foundation::unix_millis());
  std::string digits;
  for (const char ch : iso) {
    if (std::isdigit(static_cast<unsigned char>(ch)) != 0) {
      digits.push_back(ch);
      if (digits.size() == 14) {
        break;
      }
    }
  }
  if (digits.size() >= 9) {
    digits.insert(8, 1, 'T');
  }
  return digits.empty() ? std::string("unknown") : digits;
}

bool is_dump_file(const std::filesystem::path& path) {
  // The builtin backend writes crash_<app>_<time>_<pid>.dmp, Crashpad writes
  // <uuid>.dmp. The dump directory is dedicated, so any .dmp counts.
  return path.extension() == ".dmp";
}

}  // namespace

CrashState& state() {
  static CrashState instance;
  return instance;
}

AnnotationStore& annotations() {
  static AnnotationStore instance;
  return instance;
}

void rebuild_annotation_snapshot_locked() {
  AnnotationStore& store = annotations();
  std::string body;
  for (const auto& item : store.items) {
    if (!body.empty()) {
      body.push_back(',');
    }
    body += foundation::JsonValue(item.first).dump();
    body.push_back(':');
    body += foundation::JsonValue(item.second).dump();
  }
  if (body.size() >= kAnnotationSnapshotSize) {
    body.resize(kAnnotationSnapshotSize - 1U);
  }

  unsigned version = store.snapshot_version.load(std::memory_order_relaxed);
  store.snapshot_version.store(version + 1U, std::memory_order_release);
  for (std::size_t index = 0; index < body.size(); ++index) {
    store.snapshot[index] = body[index];
  }
  store.snapshot[body.size()] = '\0';
  store.snapshot_version.store(version + 2U, std::memory_order_release);
}

bool read_annotation_snapshot(char* output, std::size_t capacity,
                              std::size_t& used) noexcept {
  used = 0U;
  if (output == nullptr || capacity == 0U) {
    return false;
  }
  output[0] = '\0';

  AnnotationStore& store = annotations();
  for (int attempt = 0; attempt < 3; ++attempt) {
    const unsigned before = store.snapshot_version.load(std::memory_order_acquire);
    if ((before & 1U) != 0U) {
      continue;
    }

    std::size_t count = 0U;
    while (count + 1U < capacity) {
      const char ch = store.snapshot[count];
      if (ch == '\0') {
        break;
      }
      output[count] = ch;
      ++count;
    }
    output[count] = '\0';

    const unsigned after = store.snapshot_version.load(std::memory_order_acquire);
    if (before == after) {
      used = count;
      return true;
    }
  }
  output[0] = '\0';
  return false;
}

void apply_options(const CrashOptions& options) {
  CrashState& current = state();
  current.dump_dir = options.dump_dir;
  current.app_name = options.app_name.empty() ? "apparch" : options.app_name;
  current.app_version = options.app_version;
  current.process_role = options.process_role.empty()
                             ? foundation::get_env("APPARCH_PROCESS_ROLE")
                             : options.process_role;
  std::string build_id = options.build_id;
  if (build_id.empty()) {
    build_id = foundation::get_env("APPARCH_BUILD_ID");
  }
  if (build_id.empty()) {
    build_id = compiled_build_id();
  }
  current.build_id = build_id;
  current.max_dumps = options.max_dumps;
  current.full_memory = options.full_memory;
  current.synthetic_code = 0;
  current.synthetic_address = 0;
}

std::string make_dump_name(std::string_view app_name, unsigned long pid,
                           std::string_view reason) {
  std::string name = "crash_";
  name += sanitize(app_name.empty() ? std::string_view("apparch") : app_name, 40);
  name += '_';
  name += timestamp_token();
  name += '_';
  name += std::to_string(pid);
  if (!reason.empty()) {
    name += '_';
    name += sanitize(reason, 32);
  }
  name += ".dmp";
  return name;
}

std::string read_file(const std::filesystem::path& path) {
  std::ifstream stream(path, std::ios::binary);
  if (!stream) {
    return {};
  }
  return std::string(std::istreambuf_iterator<char>(stream),
                     std::istreambuf_iterator<char>());
}

bool write_sidecar(const std::filesystem::path& dump_path,
                   std::string_view reason) {
  const CrashState& current = state();

  foundation::JsonValue root = foundation::JsonValue::object();
  root.set("app_name", foundation::JsonValue(current.app_name));
  root.set("app_version", foundation::JsonValue(current.app_version));
  root.set("reason", foundation::JsonValue(std::string(reason)));
  root.set("dump", foundation::JsonValue(dump_path.filename().string()));
  root.set("created_at",
           foundation::JsonValue(foundation::iso8601(foundation::unix_millis())));
  root.set("backend",
           foundation::JsonValue(std::string(crash_backend_name())));
  root.set("process_role", foundation::JsonValue(current.process_role));
  root.set("build_id", foundation::JsonValue(current.build_id));
  if (current.synthetic_code != 0) {
    root.set("synthetic_code",
             foundation::JsonValue(static_cast<std::int64_t>(current.synthetic_code)));
    root.set("synthetic_address",
             foundation::JsonValue(static_cast<std::int64_t>(current.synthetic_address)));
  }

  foundation::JsonValue extra = foundation::JsonValue::object();
  {
    std::lock_guard<std::mutex> lock(annotations().mutex);
    for (const auto& item : annotations().items) {
      extra.set(item.first, foundation::JsonValue(item.second));
    }
  }
  root.set("annotations", std::move(extra));

  std::filesystem::path sidecar = dump_path;
  sidecar += ".json";

  std::ofstream stream(sidecar, std::ios::binary | std::ios::trunc);
  if (!stream) {
    return false;
  }
  stream << root.dump(2) << '\n';
  return stream.good();
}

void prune_dumps(const std::filesystem::path& dir, std::size_t keep) {
  if (keep == 0) {
    return;
  }
  std::error_code error;
  std::vector<std::filesystem::path> dumps;
  for (const auto& entry : std::filesystem::directory_iterator(dir, error)) {
    if (error) {
      return;
    }
    if (entry.is_regular_file(error) && is_dump_file(entry.path())) {
      dumps.push_back(entry.path());
    }
  }
  if (dumps.size() <= keep) {
    return;
  }

  const auto write_time = [](const std::filesystem::path& path) {
    std::error_code inner;
    const auto value = std::filesystem::last_write_time(path, inner);
    return inner ? std::filesystem::file_time_type::min() : value;
  };
  std::sort(dumps.begin(), dumps.end(),
            [&write_time](const std::filesystem::path& left,
                          const std::filesystem::path& right) {
              return write_time(left) > write_time(right);
            });

  for (std::size_t index = keep; index < dumps.size(); ++index) {
    std::error_code inner;
    std::filesystem::remove(dumps[index], inner);
    std::filesystem::path sidecar = dumps[index];
    sidecar += ".json";
    std::filesystem::remove(sidecar, inner);
  }
}

}  // namespace apparch::platform::detail

namespace apparch::platform {

std::filesystem::path crash_dump_dir() { return detail::state().dump_dir; }

void set_crash_annotation(std::string_view key, std::string_view value) {
  std::lock_guard<std::mutex> lock(detail::annotations().mutex);
  auto& items = detail::annotations().items;
  for (auto& item : items) {
    if (item.first == key) {
      item.second = std::string(value);
      detail::rebuild_annotation_snapshot_locked();
      return;
    }
  }
  items.emplace_back(std::string(key), std::string(value));
  detail::rebuild_annotation_snapshot_locked();
}

void clear_crash_annotations() {
  std::lock_guard<std::mutex> lock(detail::annotations().mutex);
  detail::annotations().items.clear();
  detail::rebuild_annotation_snapshot_locked();
}

std::vector<std::filesystem::path> list_crash_dumps(
    const std::filesystem::path& dir) {
  const std::filesystem::path target =
      dir.empty() ? crash_dump_dir() : dir;
  std::vector<std::filesystem::path> dumps;
  if (target.empty()) {
    return dumps;
  }

  std::error_code error;
  for (const auto& entry : std::filesystem::directory_iterator(target, error)) {
    if (error) {
      break;
    }
    if (entry.is_regular_file(error) && detail::is_dump_file(entry.path())) {
      dumps.push_back(entry.path());
    }
  }

  std::sort(dumps.begin(), dumps.end(),
            [](const std::filesystem::path& left,
               const std::filesystem::path& right) {
              std::error_code inner;
              return std::filesystem::last_write_time(left, inner) >
                     std::filesystem::last_write_time(right, inner);
            });
  return dumps;
}

foundation::Result<std::filesystem::path> latest_crash_dump(
    const std::filesystem::path& dir) {
  const auto dumps = list_crash_dumps(dir);
  if (dumps.empty()) {
    return foundation::Error{"no crash dump found"};
  }
  return dumps.front();
}

}  // namespace apparch::platform
