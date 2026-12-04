#pragma once

#include <filesystem>
#include <memory>

#include "foundation/system/config.hpp"
#include "foundation/diagnostics/log.hpp"
#include "kv_store.hpp"

namespace apparch::platform {

// The logger is an explicit dependency: callers decide where storage-layer
// diagnostics go instead of relying on the global default logger.
foundation::Result<std::shared_ptr<KvStore>> make_store(
    foundation::LoggerPtr logger, const foundation::Config& config,
    const std::filesystem::path& root);

}  // namespace apparch::platform
