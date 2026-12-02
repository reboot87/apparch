#pragma once

#include <memory>

#include "kv_store.hpp"

namespace apparch::platform {

// Defined in sqlite_kv_store.cpp only when APPARCH_WITH_SQLITE is ON.
// Until then the file-based store remains the default implementation.
std::shared_ptr<KvStore> make_sqlite_kv_store(const std::string& path);

}  // namespace apparch::platform
