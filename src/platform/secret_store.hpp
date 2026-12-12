#pragma once

// OS-backed protection for small secrets (for example a PFX password) that
// must survive a config save without appearing in clear text on disk.
//
// The protected value is base64 so it can live in the existing key=value
// config format. On platforms without a usable store, protect_secret()
// reports kUnsupported and callers must not persist the secret at all.

#include <string>
#include <string_view>

#include "foundation/core/result.hpp"

namespace apparch::platform {

bool secret_store_available() noexcept;

foundation::Result<std::string> protect_secret(std::string_view plaintext);

foundation::Result<std::string> unprotect_secret(
    std::string_view protected_value);

}  // namespace apparch::platform
