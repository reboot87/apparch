#include "store_factory.hpp"

#include "foundation/core/assert.hpp"
#include "foundation/diagnostics/log.hpp"
#include "foundation/diagnostics/log_format.hpp"

#if defined(APPARCH_HAS_SQLITE)
#include "sqlite_kv_store.hpp"
#endif

namespace apparch::platform {

foundation::Result<std::shared_ptr<KvStore>> make_store(
    foundation::LoggerPtr logger, const foundation::Config& config,
    const std::filesystem::path& root) {
  APPARCH_ASSERT_MSG(logger != nullptr, "make_store requires a logger");
  const std::string backend = config.get("storage.backend", "file");

  if (backend == "sqlite") {
#if defined(APPARCH_HAS_SQLITE)
    const auto path = (root / "apparch.db").u8string();
    auto store = make_sqlite_kv_store(path);
    if (!store) {
      return foundation::Error{foundation::ErrorCode::kIo, std::string(__func__) + ": " + "cannot open sqlite database: " + path};
    }
    return store;
#else
    logger->warn("sqlite backend requested but not compiled; using file backend",
                 APPARCH_HERE);
#endif
  }

  if (backend != "file") {
    logger->warn(APPARCH_HERE,
                 "unknown storage backend: {}; using file backend", backend);
  }

  return make_file_kv_store(root / "kv");
}

}  // namespace apparch::platform
