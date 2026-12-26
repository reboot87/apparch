// OpenSSL DTLS adapter over apparch::platform::UdpSocket. OpenSSL types stay
// private to this translation unit; callers use platform/dtls.hpp.
#include "platform/dtls.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#else
#include <sys/time.h>
#endif

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/srtp.h>
#include <openssl/opensslv.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

constexpr int kDtlsMtu = 1200;

Error invalid_error(const char* function, std::string text) {
  return Error(ErrorCode::kInvalidArgument,
               std::string(function) + ": " + std::move(text));
}

Error io_error(const char* function, std::string text) {
  return Error(ErrorCode::kIo, std::string(function) + ": " + std::move(text));
}

std::int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::string ssl_error_text() {
  const unsigned long code = ERR_get_error();
  if (code == 0U) return "SSL error (no OpenSSL error code)";
  char buffer[256] = {};
  ERR_error_string_n(code, buffer, sizeof(buffer));
  return std::string(buffer);
}

struct DtlsBioState {
  UdpSocket* socket = nullptr;
  DtlsDatagramTransport custom;
  Endpoint peer;
  bool has_peer = false;
  int read_timeout_ms = 100;
};

int bio_write(BIO* bio, const char* data, int size) {
  auto* state = static_cast<DtlsBioState*>(BIO_get_data(bio));
  if (state == nullptr || size <= 0) return -1;
  BIO_clear_retry_flags(bio);
  if (!state->has_peer) return -1;
  if (state->custom.send) {
    auto sent = state->custom.send(
        state->peer, std::string_view(data, static_cast<std::size_t>(size)));
    if (!sent) {
      BIO_set_retry_write(bio);
      return -1;
    }
    return size;
  }
  if (state->socket == nullptr) return -1;
  auto sent = state->socket->send_to(state->peer, data,
                                     static_cast<std::size_t>(size));
  if (!sent || sent.value() != static_cast<std::size_t>(size)) {
    BIO_set_retry_write(bio);
    return -1;
  }
  return size;
}

bool is_dtls_record(const char* data, std::size_t size) {
  // RFC 7983 section 5: DTLS records have content types 20..63, STUN uses
  // 0..3 and SRTP/SRTCP 128..191. Shared-socket callers (ICE + SRTP on one
  // socket) must not feed STUN or SRTP bytes into OpenSSL.
  if (data == nullptr || size < 13U) return false;
  const unsigned char type = static_cast<unsigned char>(data[0]);
  return type >= 20U && type <= 63U;
}

int bio_read(BIO* bio, char* data, int size) {
  auto* state = static_cast<DtlsBioState*>(BIO_get_data(bio));
  if (state == nullptr || size <= 0) return -1;
  if (state->socket == nullptr && !state->custom.receive) return -1;
  BIO_clear_retry_flags(bio);
  const int budget_ms = std::max(0, state->read_timeout_ms);
  const std::int64_t deadline = now_ms() + budget_ms;
  for (;;) {
    const int wait_ms =
        budget_ms == 0
            ? 0
            : static_cast<int>(std::max<std::int64_t>(
                  0, std::min<std::int64_t>(deadline - now_ms(), 60000)));
    if (state->custom.receive) {
      auto got = state->custom.receive(wait_ms);
      if (!got || !got.value().has_value()) break;
      const std::string& payload = got.value().value().first;
      if (payload.size() > static_cast<std::size_t>(size) ||
          !is_dtls_record(payload.data(), payload.size())) {
        if (budget_ms == 0 || now_ms() >= deadline) break;
        continue;
      }
      if (!state->has_peer) {
        state->peer = got.value().value().second;
        state->has_peer = true;
      }
      std::memcpy(data, payload.data(), payload.size());
      return static_cast<int>(payload.size());
    }
    Endpoint from;
    const IoResult result = state->socket->receive_from(
        data, static_cast<std::size_t>(size), wait_ms, &from);
    if (result.status == IoStatus::kTimeout || result.bytes == 0U) break;
    if (!is_dtls_record(data, result.bytes)) {
      // Leave the non-DTLS datagram consumed and drop it from DTLS's view;
      // WebRTC media loops handle STUN/SRTP outside the handshake.
      if (budget_ms == 0 || now_ms() >= deadline) break;
      continue;
    }
    if (!state->has_peer) {
      state->peer = from;
      state->has_peer = true;
    }
    return static_cast<int>(result.bytes);
  }
  BIO_set_retry_read(bio);
  return -1;
}

long bio_ctrl(BIO*, int command, long, void*) {
  switch (command) {
    case BIO_CTRL_FLUSH:
    case BIO_CTRL_DGRAM_SET_CONNECTED:
    case BIO_CTRL_DGRAM_SET_MTU:
    case BIO_CTRL_DGRAM_SET_PEER:
      return 1;
    case BIO_CTRL_DGRAM_QUERY_MTU:
    case BIO_CTRL_DGRAM_GET_MTU:
    case BIO_CTRL_DGRAM_GET_FALLBACK_MTU:
      return kDtlsMtu;
    case BIO_CTRL_DGRAM_MTU_DISCOVER:
    case BIO_CTRL_DGRAM_GET_PEER:
    default:
      return 0;
  }
}

int bio_create(BIO* bio) {
  BIO_set_init(bio, 1);
  BIO_set_data(bio, nullptr);
  BIO_set_flags(bio, 0);
  return 1;
}

int bio_destroy(BIO* bio) {
  delete static_cast<DtlsBioState*>(BIO_get_data(bio));
  BIO_set_data(bio, nullptr);
  return 1;
}

BIO_METHOD* dtls_bio_method() {
  static std::unique_ptr<BIO_METHOD, void (*)(BIO_METHOD*)> method(
      []() -> BIO_METHOD* {
        BIO_METHOD* created = BIO_meth_new(BIO_TYPE_DGRAM, "apparch-dtls-udp");
        if (created == nullptr) return nullptr;
        BIO_meth_set_write(created, bio_write);
        BIO_meth_set_read(created, bio_read);
        BIO_meth_set_ctrl(created, bio_ctrl);
        BIO_meth_set_create(created, bio_create);
        BIO_meth_set_destroy(created, bio_destroy);
        return created;
      }(),
      &BIO_meth_free);
  return method.get();
}

int accept_all_certificates(int, X509_STORE_CTX*) { return 1; }

X509* peer_certificate(SSL* ssl) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  return SSL_get1_peer_certificate(ssl);
#else
  return SSL_get_peer_certificate(ssl);
#endif
}

std::string format_fingerprint(const unsigned char* bytes, unsigned int size) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(size * 3U);
  for (unsigned int i = 0U; i < size; ++i) {
    if (i > 0U) out.push_back(':');
    out.push_back(kHex[(bytes[i] >> 4U) & 0x0FU]);
    out.push_back(kHex[bytes[i] & 0x0FU]);
  }
  return out;
}

bool add_pem_ca(SSL_CTX* context, const std::string& pem) {
  BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
  if (bio == nullptr) return false;
  X509* certificate = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (certificate == nullptr) return false;
  X509_STORE* store = SSL_CTX_get_cert_store(context);
  const int added = X509_STORE_add_cert(store, certificate);
  X509_free(certificate);
  if (added == 1) return true;
  ERR_clear_error();
  return true;  // Duplicate trust anchors are harmless.
}

bool configure_identity(SSL_CTX* context, const DtlsOptions& options,
                        std::string* error) {
  const bool has_certificate =
      !options.certificate_pem.empty() || !options.cert_file.empty();
  const bool has_key =
      !options.private_key_pem.empty() || !options.key_file.empty();
  if (!has_certificate && !has_key) return true;
  if (!has_certificate || !has_key) {
    *error = "both certificate and private key are required";
    return false;
  }
  if (!options.certificate_pem.empty()) {
    BIO* bio = BIO_new_mem_buf(options.certificate_pem.data(),
                               static_cast<int>(options.certificate_pem.size()));
    if (bio == nullptr) {
      *error = "cannot allocate certificate BIO";
      return false;
    }
    X509* certificate = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (certificate == nullptr) {
      *error = "cannot parse certificate PEM: " + ssl_error_text();
      return false;
    }
    const int used = SSL_CTX_use_certificate(context, certificate);
    X509_free(certificate);
    if (used != 1) {
      *error = "cannot install certificate: " + ssl_error_text();
      return false;
    }
  } else if (SSL_CTX_use_certificate_chain_file(
                 context, options.cert_file.c_str()) != 1) {
    *error = "cannot load certificate file: " + ssl_error_text();
    return false;
  }
  if (!options.private_key_pem.empty()) {
    BIO* bio = BIO_new_mem_buf(options.private_key_pem.data(),
                               static_cast<int>(options.private_key_pem.size()));
    if (bio == nullptr) {
      *error = "cannot allocate private-key BIO";
      return false;
    }
    EVP_PKEY* key =
        PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (key == nullptr) {
      *error = "cannot parse private key PEM: " + ssl_error_text();
      return false;
    }
    const int used = SSL_CTX_use_PrivateKey(context, key);
    EVP_PKEY_free(key);
    if (used != 1) {
      *error = "cannot install private key: " + ssl_error_text();
      return false;
    }
  } else if (SSL_CTX_use_PrivateKey_file(
                 context, options.key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
    *error = "cannot load private key file: " + ssl_error_text();
    return false;
  }
  if (SSL_CTX_check_private_key(context) != 1) {
    *error = "certificate and private key do not match: " + ssl_error_text();
    return false;
  }
  return true;
}

Result<void> configure_context(SSL_CTX** out, DtlsMode mode,
                               const DtlsOptions& options) {
  const SSL_METHOD* method =
      mode == DtlsMode::kClient ? DTLS_client_method() : DTLS_server_method();
  SSL_CTX* context = SSL_CTX_new(method);
  if (context == nullptr) {
    return io_error(__func__, "SSL_CTX_new failed: " + ssl_error_text());
  }
  SSL_CTX_set_min_proto_version(context, DTLS1_2_VERSION);
  if (options.verify_peer) {
    int verify_mode = SSL_VERIFY_PEER;
    if (mode == DtlsMode::kServer && options.request_client_cert) {
      verify_mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    }
    SSL_CTX_set_verify(context, verify_mode, nullptr);
    bool loaded = false;
    if (!options.ca_file.empty()) {
      if (SSL_CTX_load_verify_locations(context, options.ca_file.c_str(),
                                       nullptr) != 1) {
        const std::string message =
            "cannot load CA file: " + ssl_error_text();
        SSL_CTX_free(context);
        return io_error(__func__, message);
      }
      loaded = true;
    }
    if (!options.ca_certificate_pem.empty()) {
      if (!add_pem_ca(context, options.ca_certificate_pem)) {
        const std::string message =
            "cannot parse CA PEM: " + ssl_error_text();
        SSL_CTX_free(context);
        return io_error(__func__, message);
      }
      loaded = true;
    }
    if (!loaded) SSL_CTX_set_default_verify_paths(context);
  } else if (mode == DtlsMode::kServer && options.request_client_cert) {
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, accept_all_certificates);
  } else {
    SSL_CTX_set_verify(context, SSL_VERIFY_NONE, nullptr);
  }
  std::string identity_error;
  if (!configure_identity(context, options, &identity_error)) {
    SSL_CTX_free(context);
    return io_error(__func__, identity_error);
  }
  if (!options.srtp_profiles.empty()) {
#ifdef OPENSSL_NO_SRTP
    SSL_CTX_free(context);
    return Error(ErrorCode::kNotConfigured,
                 "OpenSSL was built without SRTP profile support");
#else
    std::string joined;
    for (const std::string& name : options.srtp_profiles) {
      if (name.empty()) continue;
      if (!joined.empty()) joined.push_back(':');
      joined.append(name);
    }
    // SSL_CTX_set_tlsext_use_srtp returns 0 on success and 1 on failure.
    if (joined.empty() ||
        SSL_CTX_set_tlsext_use_srtp(context, joined.c_str()) != 0) {
      const std::string message =
          "cannot configure DTLS-SRTP profiles: " + ssl_error_text();
      SSL_CTX_free(context);
      return invalid_error(__func__, message);
    }
#endif
  }
  *out = context;
  return {};
}

Result<void> configure_ssl(SSL_CTX* context, DtlsMode mode,
                           const DtlsOptions& options, SSL** out) {
  SSL* ssl = SSL_new(context);
  if (ssl == nullptr) {
    return io_error(__func__, "SSL_new failed: " + ssl_error_text());
  }
  SSL_set_mtu(ssl, kDtlsMtu);
  if (mode == DtlsMode::kClient) {
    SSL_set_connect_state(ssl);
    if (!options.server_name.empty()) {
      SSL_set_tlsext_host_name(ssl, options.server_name.c_str());
      if (options.verify_peer) {
        X509_VERIFY_PARAM* parameter = SSL_get0_param(ssl);
        if (X509_VERIFY_PARAM_set1_host(parameter, options.server_name.c_str(),
                                        0) != 1) {
          SSL_free(ssl);
          return io_error(__func__,
                          "cannot set DTLS host-name check: " +
                              ssl_error_text());
        }
      }
    }
  } else {
    SSL_set_accept_state(ssl);
  }
  *out = ssl;
  return {};
}

Result<void> run_handshake(SSL* ssl, DtlsBioState* state, DtlsMode mode,
                           int timeout_ms) {
  const std::int64_t deadline = now_ms() + std::max(1, timeout_ms);
  for (;;) {
    ERR_clear_error();
    const int result =
        mode == DtlsMode::kClient ? SSL_connect(ssl) : SSL_accept(ssl);
    if (result == 1) return {};
    const int error = SSL_get_error(ssl, result);
    if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
      return io_error(__func__, "handshake failed: " + ssl_error_text());
    }
    const std::int64_t remaining = deadline - now_ms();
    if (remaining <= 0) return io_error(__func__, "handshake timed out");
    std::int64_t wait_ms = std::min<std::int64_t>(remaining, 200);
    timeval timeout{};
    if (DTLSv1_get_timeout(ssl, &timeout) != 0) {
      const std::int64_t tv_ms =
          static_cast<std::int64_t>(timeout.tv_sec) * 1000 +
          static_cast<std::int64_t>(timeout.tv_usec) / 1000;
      wait_ms = std::min<std::int64_t>(remaining,
                                       std::max<std::int64_t>(1, tv_ms));
    }
    state->read_timeout_ms = static_cast<int>(
        std::max<std::int64_t>(1, std::min<std::int64_t>(wait_ms, 60000)));
    if (error == SSL_ERROR_WANT_WRITE) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    if (DTLSv1_handle_timeout(ssl) > 0) continue;
  }
}

}  // namespace

struct DtlsSession::Impl {
  SSL_CTX* context = nullptr;
  SSL* ssl = nullptr;
  DtlsBioState* bio_state = nullptr;
  bool open = false;
  bool peer_certificate_present = false;

  ~Impl() { close(); }

  void close() {
    open = false;
    if (ssl != nullptr) {
      SSL_free(ssl);  // frees the attached BIO and its DtlsBioState
      ssl = nullptr;
    }
    bio_state = nullptr;
    if (context != nullptr) {
      SSL_CTX_free(context);
      context = nullptr;
    }
  }
};

bool dtls_available() noexcept { return true; }
const char* dtls_backend_name() noexcept { return "openssl"; }

DtlsSession::DtlsSession() = default;
DtlsSession::~DtlsSession() = default;
DtlsSession::DtlsSession(DtlsSession&&) noexcept = default;
DtlsSession& DtlsSession::operator=(DtlsSession&&) noexcept = default;

foundation::Result<void> DtlsSession::connect(UdpSocket& socket,
                                              const Endpoint& peer,
                                              const DtlsOptions& options) {
  return connect_impl(&socket, nullptr, peer, options);
}

foundation::Result<void> DtlsSession::connect(
    const DtlsDatagramTransport& transport, const Endpoint& peer,
    const DtlsOptions& options) {
  if (!transport.send || !transport.receive) {
    return invalid_error(__func__, "custom DTLS transport is incomplete");
  }
  return connect_impl(nullptr, &transport, peer, options);
}

foundation::Result<void> DtlsSession::connect_impl(
    UdpSocket* socket, const DtlsDatagramTransport* custom,
    const Endpoint& peer, const DtlsOptions& options) {
  close();
  if (peer.host.empty() || peer.port == 0U) {
    return invalid_error(__func__, "invalid DTLS peer endpoint");
  }
  auto impl = std::make_unique<Impl>();
  auto context = configure_context(&impl->context, DtlsMode::kClient, options);
  if (!context) return context.error();
  auto ssl = configure_ssl(impl->context, DtlsMode::kClient, options,
                           &impl->ssl);
  if (!ssl) return ssl.error();
  BIO* bio = BIO_new(dtls_bio_method());
  if (bio == nullptr) {
    return io_error(__func__, "BIO_new failed: " + ssl_error_text());
  }
  auto* state = new DtlsBioState();
  state->socket = socket;
  if (custom != nullptr) state->custom = *custom;
  state->peer = peer;
  state->has_peer = true;
  state->read_timeout_ms = 100;
  BIO_set_data(bio, state);
  SSL_set_bio(impl->ssl, bio, bio);
  impl->bio_state = state;
  auto handshake = run_handshake(impl->ssl, state, DtlsMode::kClient,
                                 options.handshake_timeout_ms);
  if (!handshake) return handshake.error();
  X509* certificate = peer_certificate(impl->ssl);
  impl->peer_certificate_present = certificate != nullptr;
  if (certificate != nullptr) X509_free(certificate);
  impl->open = true;
  impl_ = std::move(impl);
  return {};
}

foundation::Result<void> DtlsSession::accept(UdpSocket& socket,
                                             const DtlsOptions& options) {
  return accept_impl(&socket, nullptr, options);
}

foundation::Result<void> DtlsSession::accept(
    const DtlsDatagramTransport& transport, const DtlsOptions& options) {
  if (!transport.send || !transport.receive) {
    return invalid_error(__func__, "custom DTLS transport is incomplete");
  }
  return accept_impl(nullptr, &transport, options);
}

foundation::Result<void> DtlsSession::accept_impl(
    UdpSocket* socket, const DtlsDatagramTransport* custom,
    const DtlsOptions& options) {
  close();
  auto impl = std::make_unique<Impl>();
  auto context = configure_context(&impl->context, DtlsMode::kServer, options);
  if (!context) return context.error();
  auto ssl = configure_ssl(impl->context, DtlsMode::kServer, options,
                           &impl->ssl);
  if (!ssl) return ssl.error();
  BIO* bio = BIO_new(dtls_bio_method());
  if (bio == nullptr) {
    return io_error(__func__, "BIO_new failed: " + ssl_error_text());
  }
  auto* state = new DtlsBioState();
  state->socket = socket;
  if (custom != nullptr) state->custom = *custom;
  state->has_peer = false;
  state->read_timeout_ms = 100;
  BIO_set_data(bio, state);
  SSL_set_bio(impl->ssl, bio, bio);
  impl->bio_state = state;
  auto handshake = run_handshake(impl->ssl, state, DtlsMode::kServer,
                                 options.handshake_timeout_ms);
  if (!handshake) return handshake.error();
  if (!state->has_peer) {
    return io_error(__func__, "DTLS handshake completed without a peer");
  }
  X509* certificate = peer_certificate(impl->ssl);
  impl->peer_certificate_present = certificate != nullptr;
  if (certificate != nullptr) X509_free(certificate);
  impl->open = true;
  impl_ = std::move(impl);
  return {};
}

foundation::Result<void> DtlsSession::send(std::string_view payload) {
  if (!impl_ || !impl_->open || impl_->ssl == nullptr) {
    return invalid_error(__func__, "DTLS session is not open");
  }
  if (payload.empty()) {
    return invalid_error(__func__, "empty DTLS payload is not supported");
  }
  if (payload.size() > static_cast<std::size_t>(kDtlsMtu)) {
    return invalid_error(__func__, "payload exceeds DTLS MTU");
  }
  for (int attempt = 0; attempt < 16; ++attempt) {
    ERR_clear_error();
    const int written = SSL_write(
        impl_->ssl, payload.data(), static_cast<int>(payload.size()));
    if (written > 0) {
      if (static_cast<std::size_t>(written) != payload.size()) {
        return io_error(__func__, "short DTLS write");
      }
      return {};
    }
    const int error = SSL_get_error(impl_->ssl, written);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
      continue;
    }
    return io_error(__func__, "DTLS write failed: " + ssl_error_text());
  }
  return io_error(__func__, "DTLS write did not make progress");
}

foundation::Result<std::optional<std::string>> DtlsSession::receive(
    int timeout_ms) {
  if (!impl_ || !impl_->open || impl_->ssl == nullptr) {
    return invalid_error(__func__, "DTLS session is not open");
  }
  if (impl_->bio_state != nullptr) {
    impl_->bio_state->read_timeout_ms = std::max(0, timeout_ms);
  }
  ERR_clear_error();
  std::array<char, 16384> buffer{};
  const int got = SSL_read(impl_->ssl, buffer.data(),
                           static_cast<int>(buffer.size()));
  if (got > 0) {
    return std::optional<std::string>(
        std::string(buffer.data(), static_cast<std::size_t>(got)));
  }
  const int error = SSL_get_error(impl_->ssl, got);
  if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
    return std::optional<std::string>{};
  }
  if (error == SSL_ERROR_ZERO_RETURN) {
    return std::optional<std::string>{};
  }
  return io_error(__func__, "DTLS read failed: " + ssl_error_text());
}

foundation::Result<std::string> DtlsSession::export_keying_material(
    std::string_view label, std::size_t length) {
  if (!impl_ || !impl_->open || impl_->ssl == nullptr) {
    return invalid_error(__func__, "DTLS session is not open");
  }
  if (label.empty() || length == 0U || length > 4096U) {
    return invalid_error(__func__, "invalid exporter label or length");
  }
  std::vector<unsigned char> buffer(length, 0U);
  ERR_clear_error();
  const int exported = SSL_export_keying_material(
      impl_->ssl, buffer.data(), length, label.data(), label.size(), nullptr,
      0U, 0);
  if (exported != 1) {
    return io_error(__func__,
                    "SSL_export_keying_material failed: " + ssl_error_text());
  }
  return std::string(reinterpret_cast<const char*>(buffer.data()), length);
}

bool DtlsSession::peer_certificate_present() const noexcept {
  return impl_ && impl_->peer_certificate_present;
}

foundation::Result<std::string>
DtlsSession::peer_certificate_fingerprint_sha256() const {
  if (!impl_ || !impl_->open || impl_->ssl == nullptr) {
    return invalid_error(__func__, "DTLS session is not open");
  }
  X509* certificate = peer_certificate(impl_->ssl);
  if (certificate == nullptr) {
    return io_error(__func__, "DTLS peer did not present a certificate");
  }
  unsigned char digest[EVP_MAX_MD_SIZE] = {};
  unsigned int length = 0U;
  const int ok = X509_digest(certificate, EVP_sha256(), digest, &length);
  X509_free(certificate);
  if (ok != 1 || length != 32U) {
    return io_error(__func__, "cannot compute peer certificate fingerprint");
  }
  return format_fingerprint(digest, length);
}

std::uint16_t DtlsSession::selected_srtp_profile_id() const noexcept {
#ifdef OPENSSL_NO_SRTP
  return 0U;
#else
  if (!impl_ || !impl_->open || impl_->ssl == nullptr) return 0U;
  const SRTP_PROTECTION_PROFILE* profile =
      SSL_get_selected_srtp_profile(impl_->ssl);
  return profile == nullptr ? 0U : static_cast<std::uint16_t>(profile->id);
#endif
}

std::string DtlsSession::selected_srtp_profile() const {
#ifdef OPENSSL_NO_SRTP
  return std::string();
#else
  if (!impl_ || !impl_->open || impl_->ssl == nullptr) return std::string();
  const SRTP_PROTECTION_PROFILE* profile =
      SSL_get_selected_srtp_profile(impl_->ssl);
  return (profile == nullptr || profile->name == nullptr)
             ? std::string()
             : std::string(profile->name);
#endif
}

bool DtlsSession::open() const noexcept { return impl_ && impl_->open; }

Endpoint DtlsSession::peer() const {
  if (!impl_ || impl_->bio_state == nullptr) return {};
  return impl_->bio_state->peer;
}

void DtlsSession::close() {
  if (impl_) {
    impl_->close();
    impl_.reset();
  }
}

}  // namespace apparch::platform
