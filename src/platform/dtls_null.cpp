// Explicit failure adapter for builds without OpenSSL DTLS support.
#include "platform/dtls.hpp"

namespace apparch::platform {

struct DtlsSession::Impl {};

namespace {
foundation::Error unsupported_error() {
  return foundation::Error(foundation::ErrorCode::kNotConfigured,
                           "DTLS backend is not configured (OpenSSL required)");
}
}  // namespace

bool dtls_available() noexcept { return false; }
const char* dtls_backend_name() noexcept { return "none"; }

DtlsSession::DtlsSession() = default;
DtlsSession::~DtlsSession() = default;
DtlsSession::DtlsSession(DtlsSession&&) noexcept = default;
DtlsSession& DtlsSession::operator=(DtlsSession&&) noexcept = default;

foundation::Result<void> DtlsSession::connect(UdpSocket&, const Endpoint&,
                                              const DtlsOptions&) {
  return unsupported_error();
}

foundation::Result<void> DtlsSession::accept(UdpSocket&, const DtlsOptions&) {
  return unsupported_error();
}

foundation::Result<void> DtlsSession::connect(
    const DtlsDatagramTransport&, const Endpoint&, const DtlsOptions&) {
  return unsupported_error();
}

foundation::Result<void> DtlsSession::accept(
    const DtlsDatagramTransport&, const DtlsOptions&) {
  return unsupported_error();
}

foundation::Result<void> DtlsSession::connect_impl(
    UdpSocket*, const DtlsDatagramTransport*, const Endpoint&,
    const DtlsOptions&) {
  return unsupported_error();
}

foundation::Result<void> DtlsSession::accept_impl(
    UdpSocket*, const DtlsDatagramTransport*, const DtlsOptions&) {
  return unsupported_error();
}

foundation::Result<void> DtlsSession::send(std::string_view) {
  return unsupported_error();
}

foundation::Result<std::optional<std::string>> DtlsSession::receive(int) {
  return unsupported_error();
}

foundation::Result<std::string> DtlsSession::export_keying_material(
    std::string_view, std::size_t) {
  return unsupported_error();
}

bool DtlsSession::peer_certificate_present() const noexcept { return false; }
foundation::Result<std::string>
DtlsSession::peer_certificate_fingerprint_sha256() const {
  return unsupported_error();
}
std::uint16_t DtlsSession::selected_srtp_profile_id() const noexcept {
  return 0U;
}
std::string DtlsSession::selected_srtp_profile() const { return ""; }
bool DtlsSession::open() const noexcept { return false; }
Endpoint DtlsSession::peer() const { return {}; }
void DtlsSession::close() {}

}  // namespace apparch::platform
