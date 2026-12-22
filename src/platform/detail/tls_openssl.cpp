// OpenSSL adapter for platform/tls.hpp. Everything OpenSSL-specific stays in
// this file; callers keep using ByteChannel and IoDescriptor.
#include "platform/tls.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/opensslv.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "foundation/core/result.hpp"
#include "foundation/text/checksum.hpp"
#include "platform/detail/tls_policy.hpp"

namespace apparch::platform {
namespace {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

struct BioState {
  ByteChannel* channel = nullptr;
  int timeout_ms = 0;
  bool nonblocking = false;
};

// A caller-owned SSL_CTX. Sharing it keeps server session caches and TLS 1.3
// ticket keys across handshakes; the void shared_ptr in TlsOptions aliases
// this object so callers never see OpenSSL types.
struct SharedTlsContext {
  explicit SharedTlsContext(SSL_CTX* value) : context(value) {}
  ~SharedTlsContext() {
    if (context != nullptr) SSL_CTX_free(context);
  }
  SSL_CTX* context = nullptr;
};

int bio_write(BIO* bio, const char* data, int size) {
  auto* state = static_cast<BioState*>(BIO_get_data(bio));
  if (state == nullptr || state->channel == nullptr || size <= 0) return -1;
  if (state->nonblocking) {
    const IoResult result = state->channel->try_send(data, size);
    if (result.status == IoStatus::kOk && result.bytes > 0) {
      return static_cast<int>(result.bytes);
    }
    BIO_set_retry_write(bio);
    return -1;
  }
  auto result = state->channel->send(data, size);
  if (!result) return -1;
  return static_cast<int>(result.value());
}

int bio_read(BIO* bio, char* data, int size) {
  auto* state = static_cast<BioState*>(BIO_get_data(bio));
  if (state == nullptr || state->channel == nullptr || size <= 0) return -1;
  const IoResult result =
      state->channel->receive(data, static_cast<std::size_t>(size),
                              state->nonblocking ? 0 : state->timeout_ms);
  if (result.status == IoStatus::kOk && result.bytes > 0) {
    return static_cast<int>(result.bytes);
  }
  if (result.status == IoStatus::kTimeout || result.bytes == 0) {
    BIO_set_retry_read(bio);
  }
  return -1;
}

long bio_ctrl(BIO*, int command, long, void*) {
  switch (command) {
    case BIO_CTRL_FLUSH:
    case BIO_CTRL_RESET:
    case BIO_C_SET_FD:
      return 1;
    case BIO_CTRL_PENDING:
    case BIO_CTRL_WPENDING:
      return 0;
    default:
      return 0;
  }
}

int bio_destroy(BIO* bio) {
  delete static_cast<BioState*>(BIO_get_data(bio));
  BIO_set_data(bio, nullptr);
  return 1;
}

BIO_METHOD* make_bio_method() {
  BIO_METHOD* method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "apparch-channel");
  BIO_meth_set_write(method, bio_write);
  BIO_meth_set_read(method, bio_read);
  BIO_meth_set_ctrl(method, bio_ctrl);
  BIO_meth_set_destroy(method, bio_destroy);
  return method;
}

std::string ssl_error_text() {
  const unsigned long code = ERR_get_error();
  if (code == 0U) return "SSL error (no OpenSSL error code)";
  char buffer[256] = {};
  ERR_error_string_n(code, buffer, sizeof(buffer));
  return std::string(buffer);
}

// When a server asks for a client certificate but the chain check is disabled
// for a local fixture, OpenSSL still needs a callback that accepts the cert.
int accept_all_certificates(int, X509_STORE_CTX*) { return 1; }

int policy_ex_index() {
  static const int index =
      SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
  return index;
}

bool crl_unavailable(int error) {
  return error == X509_V_ERR_UNABLE_TO_GET_CRL ||
         error == X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER ||
         error == X509_V_ERR_CRL_HAS_EXPIRED ||
         error == X509_V_ERR_CRL_NOT_YET_VALID;
}

int revocation_verify_callback(int ok, X509_STORE_CTX* store) {
  if (ok != 0) return 1;
  const auto* ssl = static_cast<const SSL*>(X509_STORE_CTX_get_ex_data(
      store, SSL_get_ex_data_X509_STORE_CTX_idx()));
  auto* policy = static_cast<TlsRevocationPolicy*>(
      SSL_get_ex_data(ssl, policy_ex_index()));
  const int error = X509_STORE_CTX_get_error(store);
  if (policy != nullptr && *policy == TlsRevocationPolicy::kBestEffort &&
      crl_unavailable(error)) {
    X509_STORE_CTX_set_error(store, X509_V_OK);
    return 1;
  }
  return 0;
}

X509* peer_certificate(SSL* ssl) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  return SSL_get1_peer_certificate(ssl);
#else
  return SSL_get_peer_certificate(ssl);
#endif
}

bool stapled_ocsp_is_good(SSL* ssl, OCSP_RESPONSE* response) {
  if (OCSP_response_status(response) != OCSP_RESPONSE_STATUS_SUCCESSFUL) {
    return false;
  }
  OCSP_BASICRESP* basic = OCSP_response_get1_basic(response);
  if (basic == nullptr) return false;

  bool good = false;
  X509* certificate = peer_certificate(ssl);
  STACK_OF(X509)* chain = SSL_get_peer_cert_chain(ssl);
  X509* issuer = chain != nullptr && sk_X509_num(chain) > 0
                     ? sk_X509_value(chain, 0)
                     : certificate;
  OCSP_CERTID* id = certificate != nullptr && issuer != nullptr
                        ? OCSP_cert_to_id(nullptr, certificate, issuer)
                        : nullptr;
  if (id != nullptr &&
      OCSP_basic_verify(basic, chain,
                        SSL_CTX_get_cert_store(SSL_get_SSL_CTX(ssl)), 0) == 1) {
    int status = -1;
    int reason = -1;
    ASN1_TIME* this_update = nullptr;
    ASN1_TIME* next_update = nullptr;
    good = OCSP_resp_find_status(basic, id, &status, &reason, &this_update,
                                  &next_update, nullptr) == 1 &&
           status == V_OCSP_CERTSTATUS_GOOD;
  }
  if (id != nullptr) OCSP_CERTID_free(id);
  if (certificate != nullptr) X509_free(certificate);
  OCSP_BASICRESP_free(basic);
  return good;
}

int stapled_ocsp_callback(SSL* ssl, void*) {
  auto* policy =
      static_cast<TlsRevocationPolicy*>(SSL_get_ex_data(ssl, policy_ex_index()));
  if (policy == nullptr || *policy == TlsRevocationPolicy::kOff) return 1;
  const unsigned char* encoded = nullptr;
  const long size = SSL_get_tlsext_status_ocsp_resp(ssl, &encoded);
  if (size <= 0 || encoded == nullptr) {
    return *policy == TlsRevocationPolicy::kBestEffort ? 1 : 0;
  }
  const unsigned char* cursor = encoded;
  OCSP_RESPONSE* response = d2i_OCSP_RESPONSE(nullptr, &cursor, size);
  if (response == nullptr) return 0;
  const bool good = stapled_ocsp_is_good(ssl, response);
  OCSP_RESPONSE_free(response);
  return good ? 1 : 0;
}

Result<void> check_peer_pins(SSL* ssl, const TlsOptions& options) {
  if (options.pinned_certificate_sha256.empty() &&
      options.pinned_public_key_sha256.empty()) {
    return {};
  }
  X509* certificate = peer_certificate(ssl);
  if (certificate == nullptr) {
    return Error(ErrorCode::kExternal,
                 "TLS pin check failed: peer sent no certificate");
  }
  std::string hex;
  if (!options.pinned_certificate_sha256.empty()) {
    unsigned char* der = nullptr;
    const int size = i2d_X509(certificate, &der);
    if (size <= 0 || der == nullptr) {
      if (der != nullptr) OPENSSL_free(der);
      X509_free(certificate);
      return Error(ErrorCode::kExternal,
                   "TLS pin check failed: peer certificate encoding failed");
    }
    hex = foundation::sha256_hex(
        std::string_view(reinterpret_cast<const char*>(der),
                         static_cast<std::size_t>(size)));
    OPENSSL_free(der);
    if (!detail::pin_matches(hex, options.pinned_certificate_sha256)) {
      X509_free(certificate);
      return Error(ErrorCode::kExternal,
                   "TLS pin check failed: leaf certificate mismatch");
    }
  }
  if (!options.pinned_public_key_sha256.empty()) {
    EVP_PKEY* key = X509_get_pubkey(certificate);
    if (key == nullptr) {
      X509_free(certificate);
      return Error(ErrorCode::kExternal,
                   "TLS pin check failed: peer public key is unavailable");
    }
    unsigned char* der = nullptr;
    const int size = i2d_PUBKEY(key, &der);
    EVP_PKEY_free(key);
    if (size <= 0 || der == nullptr) {
      if (der != nullptr) OPENSSL_free(der);
      X509_free(certificate);
      return Error(ErrorCode::kExternal,
                   "TLS pin check failed: public key encoding failed");
    }
    hex = foundation::sha256_hex(
        std::string_view(reinterpret_cast<const char*>(der),
                         static_cast<std::size_t>(size)));
    OPENSSL_free(der);
    if (!detail::pin_matches(hex, options.pinned_public_key_sha256)) {
      X509_free(certificate);
      return Error(ErrorCode::kExternal,
                   "TLS pin check failed: public key mismatch");
    }
  }
  X509_free(certificate);
  return {};
}

bool load_certificate(SSL_CTX* context, const TlsOptions& options) {
  if (!options.cert_file.empty()) {
    return SSL_CTX_use_certificate_chain_file(context,
                                              options.cert_file.c_str()) == 1;
  }
  if (options.certificate_pem.empty()) return false;
  BIO* bio = BIO_new_mem_buf(options.certificate_pem.data(),
                             static_cast<int>(options.certificate_pem.size()));
  if (bio == nullptr) return false;
  X509* certificate = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (certificate == nullptr) return false;
  const int result = SSL_CTX_use_certificate(context, certificate);
  X509_free(certificate);
  return result == 1;
}

bool load_private_key(SSL_CTX* context, const TlsOptions& options) {
  if (!options.key_file.empty()) {
    return SSL_CTX_use_PrivateKey_file(context, options.key_file.c_str(),
                                       SSL_FILETYPE_PEM) == 1;
  }
  if (options.private_key_pem.empty()) return false;
  BIO* bio = BIO_new_mem_buf(options.private_key_pem.data(),
                             static_cast<int>(options.private_key_pem.size()));
  if (bio == nullptr) return false;
  EVP_PKEY* key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (key == nullptr) return false;
  const int result = SSL_CTX_use_PrivateKey(context, key);
  EVP_PKEY_free(key);
  return result == 1;
}

std::int64_t steady_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

// Encodes ALPN protocol IDs as the RFC 7301 wire list: one byte length per ID
// followed by the ID bytes, in preference order. Rejects empty or >255-byte IDs.
bool valid_alpn_protocols(const std::vector<std::string>& protocols) {
  for (const std::string& id : protocols) {
    if (id.empty() || id.size() > 255U) return false;
  }
  return true;
}

std::string encode_alpn_wire(const std::vector<std::string>& protocols) {
  std::string wire;
  for (const std::string& id : protocols) {
    wire.push_back(static_cast<char>(id.size()));
    wire.append(id);
  }
  return wire;
}

int alpn_ex_index() {
  static const int index = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr,
                                                nullptr);
  return index;
}

// Server side: pick the first protocol in our own preference order that also
// appears in the client's wire list. Returning SSL_TLSEXT_ERR_NOACK leaves ALPN
// unnegotiated so the caller can see an empty alpn_protocol(). The per-SSL
// ex_data keeps the argument correct even when a shared SSL_CTX is reused.
int alpn_select_callback(SSL* ssl, const unsigned char** out,
                         unsigned char* outlen, const unsigned char* in,
                         unsigned int inlen, void*) {
  const auto* server = static_cast<const std::vector<std::string>*>(
      SSL_get_ex_data(ssl, alpn_ex_index()));
  if (server == nullptr || server->empty()) return SSL_TLSEXT_ERR_NOACK;
  for (const std::string& candidate : *server) {
    unsigned int offset = 0;
    while (offset < inlen) {
      const unsigned int len = in[offset];
      ++offset;
      if (len == 0U || offset + len > inlen) break;
      if (candidate.size() == len &&
          std::memcmp(candidate.data(), in + offset, len) == 0) {
        *out = in + offset;
        *outlen = static_cast<unsigned char>(len);
        return SSL_TLSEXT_ERR_OK;
      }
      offset += len;
    }
  }
  return SSL_TLSEXT_ERR_NOACK;
}

class TlsChannelImpl final : public TlsChannel {
 public:
  TlsChannelImpl(std::unique_ptr<ByteChannel> transport, SSL_CTX* context,
                 SSL* ssl, BIO_METHOD* method, bool owns_context,
                 std::shared_ptr<void> context_keepalive)
      : transport_(std::move(transport)),
        context_(context),
        owns_context_(owns_context),
        context_keepalive_(std::move(context_keepalive)),
        ssl_(ssl),
        method_(method) {}

  ~TlsChannelImpl() override { close(); }

  Result<std::size_t> send(const void* data, std::size_t size) override {
    if (ssl_ == nullptr || size == 0U) return std::size_t{0};
    state_->nonblocking = false;
    state_->timeout_ms = 5000;
    const std::int64_t deadline = steady_ms() + 5000;
    std::size_t done = 0;
    const auto* bytes = static_cast<const unsigned char*>(data);
    while (done < size) {
      const int chunk = static_cast<int>(
          std::min<std::size_t>(size - done, 1U << 20));
      const int written = SSL_write(ssl_, bytes + done, chunk);
      if (written > 0) {
        done += static_cast<std::size_t>(written);
        continue;
      }
      if (steady_ms() >= deadline || !retryable()) break;
    }
    if (done == size) return done;
    return Error(ErrorCode::kIo, "TLS send failed: " + ssl_error_text());
  }

  IoResult try_send(const void* data, std::size_t size) override {
    if (ssl_ == nullptr) return {IoStatus::kClosed, 0};
    state_->nonblocking = true;
    std::size_t done = 0;
    const auto* bytes = static_cast<const unsigned char*>(data);
    while (done < size) {
      const int chunk = static_cast<int>(
          std::min<std::size_t>(size - done, 1U << 20));
      const int written = SSL_write(ssl_, bytes + done, chunk);
      if (written > 0) {
        done += static_cast<std::size_t>(written);
        continue;
      }
      if (retryable()) break;
      return {IoStatus::kClosed, done};
    }
    if (done == size) return {IoStatus::kOk, done};
    return {IoStatus::kTimeout, done};
  }

  IoResult receive(void* data, std::size_t capacity,
                   int timeout_ms) override {
    if (ssl_ == nullptr || capacity == 0U) return {IoStatus::kOk, 0};
    state_->nonblocking = timeout_ms == 0;
    state_->timeout_ms = timeout_ms;
    const std::int64_t deadline =
        timeout_ms < 0 ? INT64_MAX : steady_ms() + timeout_ms;
    for (;;) {
      const int read = SSL_read(
          ssl_, data, static_cast<int>(std::min<std::size_t>(capacity, 1U << 20)));
      if (read > 0) return {IoStatus::kOk, static_cast<std::size_t>(read)};
      const int reason = SSL_get_error(ssl_, read);
      if (reason == SSL_ERROR_ZERO_RETURN ||
          (reason == SSL_ERROR_SSL && transport_->closed())) {
        return {IoStatus::kClosed, 0};
      }
      if (reason == SSL_ERROR_WANT_READ || reason == SSL_ERROR_WANT_WRITE) {
        if (state_->nonblocking || steady_ms() >= deadline) {
          return {IoStatus::kTimeout, 0};
        }
        continue;
      }
      return {IoStatus::kClosed, 0};
    }
  }

  void close() override {
    if (ssl_ != nullptr) {
      state_->nonblocking = false;
      state_->timeout_ms = 200;
      SSL_shutdown(ssl_);
      // SSL_free also frees the custom BIO, whose destroy callback owns and
      // deletes the heap-allocated BioState.
      SSL_free(ssl_);
      ssl_ = nullptr;
      state_ = nullptr;
    } else {
      delete state_;
      state_ = nullptr;
    }
    if (method_ != nullptr) {
      BIO_meth_free(method_);
      method_ = nullptr;
    }
    if (owns_context_ && context_ != nullptr) {
      SSL_CTX_free(context_);
    }
    context_ = nullptr;
    context_keepalive_.reset();
    if (transport_ != nullptr) {
      transport_->close();
    }
  }

  bool closed() const override {
    return ssl_ == nullptr || transport_ == nullptr || transport_->closed();
  }

  bool peer_certificate_present() const noexcept override {
    if (ssl_ == nullptr) return false;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    X509* certificate = SSL_get1_peer_certificate(ssl_);
#else
    X509* certificate = SSL_get_peer_certificate(ssl_);
#endif
    if (certificate == nullptr) return false;
    X509_free(certificate);
    return true;
  }

  bool session_resumed() const noexcept override {
    return ssl_ != nullptr && SSL_session_reused(ssl_) == 1;
  }

  std::string alpn_protocol() const override {
    if (ssl_ == nullptr) return {};
    const unsigned char* selected = nullptr;
    unsigned int length = 0;
    SSL_get0_alpn_selected(ssl_, &selected, &length);
    if (selected == nullptr || length == 0U) return {};
    return std::string(reinterpret_cast<const char*>(selected), length);
  }

  Result<TlsSession> export_session() const override {
    if (ssl_ == nullptr) {
      return Error(ErrorCode::kInvalidArgument,
                   "TLS session export needs a completed handshake");
    }
    SSL_SESSION* session = SSL_get1_session(ssl_);
    if (session == nullptr) {
      return Error(ErrorCode::kNotConfigured,
                   "TLS handshake produced no resumable session");
    }
    unsigned char* encoded = nullptr;
    const int length = i2d_SSL_SESSION(session, &encoded);
    SSL_SESSION_free(session);
    if (length <= 0 || encoded == nullptr) {
      if (encoded != nullptr) OPENSSL_free(encoded);
      return Error(ErrorCode::kExternal, "TLS session encoding failed");
    }
    TlsSession result;
    result.backend = "openssl";
    result.ticket.assign(reinterpret_cast<const char*>(encoded),
                         static_cast<std::size_t>(length));
    OPENSSL_free(encoded);
    return result;
  }

  std::string peer_text() const override {
    return transport_ ? transport_->peer_text() : std::string();
  }

  IoDescriptor io_descriptor() const noexcept override {
    return transport_ ? transport_->io_descriptor() : IoDescriptor{};
  }

  bool handshake_done() const noexcept { return handshake_done_; }
  void mark_handshake_done() noexcept { handshake_done_ = true; }

  // Stable storage for the server-side ALPN selection callback argument.
  void set_alpn_server_protocols(std::vector<std::string> protocols) {
    alpn_server_protocols_ = std::move(protocols);
  }
  const std::vector<std::string>* alpn_server_protocols_ptr() const noexcept {
    return &alpn_server_protocols_;
  }

  BioState& state() noexcept { return *state_; }
  ByteChannel* transport_raw() noexcept { return transport_.get(); }
  TlsRevocationPolicy& revocation_policy() noexcept { return revocation_policy_; }

 private:
  bool retryable() const {
    const int reason = SSL_get_error(ssl_, -1);
    return reason == SSL_ERROR_WANT_READ || reason == SSL_ERROR_WANT_WRITE ||
           reason == SSL_ERROR_WANT_X509_LOOKUP;
  }

  std::unique_ptr<ByteChannel> transport_;
  SSL_CTX* context_ = nullptr;
  bool owns_context_ = true;
  std::shared_ptr<void> context_keepalive_;
  SSL* ssl_ = nullptr;
  BIO_METHOD* method_ = nullptr;
  // Heap-owned because OpenSSL's BIO destroy callback frees it.
  BioState* state_ = new BioState;
  bool handshake_done_ = false;
  std::vector<std::string> alpn_server_protocols_;
  TlsRevocationPolicy revocation_policy_ = TlsRevocationPolicy::kOff;
};

Result<std::unique_ptr<TlsChannel>> wrap_impl(
    std::unique_ptr<ByteChannel> transport, TlsMode mode,
    const TlsOptions& options) {
  if (!transport) {
    return Error(ErrorCode::kInvalidArgument, "tls_wrap: no transport");
  }
  if (!detail::valid_pins(options.pinned_certificate_sha256) ||
      !detail::valid_pins(options.pinned_public_key_sha256)) {
    return Error(ErrorCode::kInvalidArgument,
                 "tls_wrap: pin must be a 64-digit SHA-256 hex string");
  }
  if (!valid_alpn_protocols(options.alpn_protocols)) {
    return Error(ErrorCode::kInvalidArgument,
                 "tls_wrap: ALPN protocol ID must be 1..255 bytes");
  }
  const bool client = mode == TlsMode::kClient;
  if (options.revocation_policy == TlsRevocationPolicy::kRequired &&
      !options.verify_peer) {
    return Error(ErrorCode::kInvalidArgument,
                 "tls_wrap: revocation checking requires verify_peer");
  }
  if (options.revocation_policy != TlsRevocationPolicy::kOff && !client &&
      !options.request_client_cert) {
    return Error(ErrorCode::kInvalidArgument,
                 "tls_wrap: server revocation policy requires mTLS");
  }
  if (mode == TlsMode::kServer &&
      ((options.cert_file.empty() && options.certificate_pem.empty()) ||
       (options.key_file.empty() && options.private_key_pem.empty()))) {
    return Error(ErrorCode::kNotConfigured,
                 "tls_wrap: server mode needs cert_file and key_file");
  }

  SSL_CTX* context = nullptr;
  bool owns_context = true;
  std::shared_ptr<void> keepalive;
  if (options.session_context) {
    auto* holder =
        static_cast<SharedTlsContext*>(options.session_context.get());
    if (holder == nullptr || holder->context == nullptr) {
      return Error(ErrorCode::kInvalidArgument,
                   "tls_wrap: invalid shared TLS session context");
    }
    context = holder->context;
    owns_context = false;
    keepalive = options.session_context;
  } else {
    context = SSL_CTX_new(client ? TLS_client_method() : TLS_server_method());
  }
  if (context == nullptr) {
    return Error(ErrorCode::kExternal, "TLS_CTX_new failed: " +
                                           ssl_error_text());
  }
  auto release_context = [&]() {
    if (owns_context && context != nullptr) SSL_CTX_free(context);
    context = nullptr;
  };
  SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION);
  SSL_CTX_set_mode(context, SSL_MODE_ENABLE_PARTIAL_WRITE |
                                SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

  if (client) {
    // The caller owns the exported session, so a private context only needs
    // to make SSL_get1_session() available after the handshake.
    if (owns_context) {
      SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_CLIENT);
    }
    SSL_CTX_set_verify(context,
                       options.verify_peer ? SSL_VERIFY_PEER : SSL_VERIFY_NONE,
                       nullptr);
    if (!options.ca_file.empty() &&
        SSL_CTX_load_verify_locations(context, options.ca_file.c_str(),
                                      nullptr) != 1) {
      release_context();
      return Error(ErrorCode::kInvalidArgument,
                   "TLS CA file failed: " + ssl_error_text());
    }
    if (options.verify_peer && options.ca_file.empty() &&
        SSL_CTX_set_default_verify_paths(context) != 1) {
      release_context();
      return Error(ErrorCode::kExternal,
                   "TLS default trust store failed: " + ssl_error_text());
    }
    if (!options.ca_certificate_pem.empty()) {
      BIO* pem = BIO_new_mem_buf(options.ca_certificate_pem.data(),
                                 static_cast<int>(
                                     options.ca_certificate_pem.size()));
      X509* cert =
          pem == nullptr ? nullptr
                         : PEM_read_bio_X509(pem, nullptr, nullptr, nullptr);
      if (pem != nullptr) BIO_free(pem);
      if (cert == nullptr ||
          X509_STORE_add_cert(SSL_CTX_get_cert_store(context), cert) != 1) {
        if (cert != nullptr) X509_free(cert);
        release_context();
        return Error(ErrorCode::kInvalidArgument,
                     "TLS PEM trust anchor failed: " + ssl_error_text());
      }
      X509_free(cert);
    }
    const bool has_client_cert =
        !options.cert_file.empty() || !options.certificate_pem.empty();
    if (has_client_cert &&
        (!load_certificate(context, options) ||
         !load_private_key(context, options) ||
         SSL_CTX_check_private_key(context) != 1)) {
      release_context();
      return Error(ErrorCode::kInvalidArgument,
                   "TLS client certificate/key failed: " +
                       ssl_error_text());
    }
  } else {
    if (options.request_client_cert) {
      SSL_CTX_set_verify(
          context,
          SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
          options.verify_peer ? nullptr : accept_all_certificates);
    }
    if (!load_certificate(context, options) ||
        !load_private_key(context, options) ||
        SSL_CTX_check_private_key(context) != 1) {
      release_context();
      return Error(ErrorCode::kInvalidArgument,
                   "TLS certificate/key failed: " + ssl_error_text());
    }
  }

  BIO_METHOD* method = make_bio_method();
  BIO* bio = BIO_new(method);
  SSL* ssl = SSL_new(context);
  if (bio == nullptr || ssl == nullptr) {
    if (ssl != nullptr) SSL_free(ssl);
    if (bio != nullptr) BIO_free(bio);
    else BIO_meth_free(method);
    release_context();
    return Error(ErrorCode::kExternal, "TLS allocation failed: " +
                                           ssl_error_text());
  }

  auto channel = std::unique_ptr<TlsChannelImpl>(new TlsChannelImpl(
      std::move(transport), context, ssl, method, owns_context,
      std::move(keepalive)));
  channel->state().channel = channel->transport_raw();
  channel->state().timeout_ms = options.handshake_timeout_ms;
  BIO_set_data(bio, &channel->state());
  BIO_set_init(bio, 1);
  SSL_set_bio(ssl, bio, bio);

  if (client && !options.alpn_protocols.empty()) {
    const std::string wire = encode_alpn_wire(options.alpn_protocols);
    if (SSL_set_alpn_protos(
            ssl, reinterpret_cast<const unsigned char*>(wire.data()),
            static_cast<unsigned int>(wire.size())) != 0) {
      return Error(ErrorCode::kExternal,
                   "TLS ALPN offer setup failed: " + ssl_error_text());
    }
  } else if (!client && !options.alpn_protocols.empty()) {
    // The list lives on the channel; ex_data points to it for this SSL only,
    // so a shared SSL_CTX cannot cross-talk between concurrent handshakes.
    channel->set_alpn_server_protocols(options.alpn_protocols);
    SSL_set_ex_data(ssl, alpn_ex_index(),
                    const_cast<std::vector<std::string>*>(
                        channel->alpn_server_protocols_ptr()));
    SSL_CTX_set_alpn_select_cb(context, alpn_select_callback, nullptr);
  }

  channel->revocation_policy() = options.revocation_policy;
  if (options.revocation_policy != TlsRevocationPolicy::kOff) {
    SSL_set_ex_data(ssl, policy_ex_index(), &channel->revocation_policy());
    const int flags =
        options.revocation_policy == TlsRevocationPolicy::kRequired
            ? X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL
            : X509_V_FLAG_CRL_CHECK;
    X509_VERIFY_PARAM_set_flags(SSL_get0_param(ssl), flags);
    if (!options.crl_file.empty() &&
        X509_STORE_load_locations(SSL_CTX_get_cert_store(context),
                                  options.crl_file.c_str(), nullptr) != 1) {
      return Error(ErrorCode::kInvalidArgument,
                   "TLS CRL file failed: " + ssl_error_text());
    }
    if (options.verify_peer &&
        (client || options.request_client_cert)) {
      SSL_set_verify(
          ssl,
          client ? SSL_VERIFY_PEER
                 : SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
          revocation_verify_callback);
    }
    if (client) {
      SSL_set_tlsext_status_type(ssl, TLSEXT_STATUSTYPE_ocsp);
      SSL_CTX_set_tlsext_status_cb(context, stapled_ocsp_callback);
    }
  }

  if (client && !options.resume_session.empty()) {
    const unsigned char* encoded = reinterpret_cast<const unsigned char*>(
        options.resume_session.data());
    SSL_SESSION* session =
        d2i_SSL_SESSION(nullptr, &encoded,
                        static_cast<long>(options.resume_session.size()));
    if (session == nullptr) {
      return Error(ErrorCode::kInvalidArgument,
                   "TLS resume session is not a valid OpenSSL ticket: " +
                       ssl_error_text());
    }
    SSL_set_session(ssl, session);
    SSL_SESSION_free(session);
  }

  if (client) {
    const std::string host = options.server_name.empty()
                                 ? channel->peer_text()
                                 : options.server_name;
    if (!host.empty()) {
      // Host text from peer_text() can be "host:port"; OpenSSL wants a bare
      // host name. The caller should set TlsOptions::server_name for TLS.
      const std::string name = host.substr(0, host.find(':'));
      // SSL_set1_host() is deprecated from OpenSSL 4.0. The verify-param API
      // is the supported spelling and works on the older OpenSSL 1.1 line too.
      if (options.verify_peer &&
          X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), name.c_str(), 0) !=
              1) {
        return Error(ErrorCode::kExternal,
                     "TLS host check setup failed: " + ssl_error_text());
      }
      SSL_set_tlsext_host_name(ssl, name.c_str());
    }
  }

  const std::int64_t deadline = steady_ms() + options.handshake_timeout_ms;
  for (;;) {
    const int result = client ? SSL_connect(ssl) : SSL_accept(ssl);
    if (result == 1) break;
    const int reason = SSL_get_error(ssl, result);
    if ((reason == SSL_ERROR_WANT_READ || reason == SSL_ERROR_WANT_WRITE) &&
        steady_ms() < deadline) {
      continue;
    }
    return Error(ErrorCode::kExternal,
                 "TLS handshake failed: " + ssl_error_text());
  }
  auto pins = check_peer_pins(ssl, options);
  if (!pins) return pins.error();
  channel->mark_handshake_done();
  return std::unique_ptr<TlsChannel>(std::move(channel));
}

}  // namespace

bool tls_available() noexcept { return true; }

const char* tls_backend_name() noexcept { return "openssl"; }

std::shared_ptr<void> tls_create_session_context() {
  SSL_CTX* context = SSL_CTX_new(TLS_method());
  if (context == nullptr) return {};
  SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION);
  SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_BOTH);
  const auto holder =
      std::shared_ptr<SharedTlsContext>(new SharedTlsContext(context));
  return std::shared_ptr<void>(holder, holder.get());
}

Result<std::unique_ptr<TlsChannel>> tls_wrap(
    std::unique_ptr<ByteChannel> transport, TlsMode mode,
    const TlsOptions& options) {
  return wrap_impl(std::move(transport), mode, options);
}

}  // namespace apparch::platform
