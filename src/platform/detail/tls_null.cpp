// Build with no TLS backend. The API still exists so applications compile
// unchanged; every attempt to use it fails with a clear error code.
#include "platform/tls.hpp"

namespace apparch::platform {

bool tls_available() noexcept { return false; }

const char* tls_backend_name() noexcept { return "none"; }

std::shared_ptr<void> tls_create_session_context() { return {}; }

foundation::Result<std::unique_ptr<TlsChannel>> tls_wrap(
    std::unique_ptr<ByteChannel>, TlsMode, const TlsOptions&) {
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "TLS backend is not compiled in");
}

}  // namespace apparch::platform
