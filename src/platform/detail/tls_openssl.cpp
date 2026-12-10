// OpenSSL adapter for platform/tls.hpp. Everything OpenSSL-specific stays in
// this file; callers keep using ByteChannel and IoDescriptor.
#include "platform/tls.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <utility>

#include "foundation/core/result.hpp"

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

class TlsChannelImpl final : public TlsChannel {
 public:
  TlsChannelImpl(std::unique_ptr<ByteChannel> transport, SSL_CTX* context,
                 SSL* ssl, BIO_METHOD* method)
      : transport_(std::move(transport)),
        context_(context),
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
    if (context_ != nullptr) {
      SSL_CTX_free(context_);
      context_ = nullptr;
    }
    if (transport_ != nullptr) {
      transport_->close();
    }
  }

  bool closed() const override {
    return ssl_ == nullptr || transport_ == nullptr || transport_->closed();
  }

  std::string peer_text() const override {
    return transport_ ? transport_->peer_text() : std::string();
  }

  IoDescriptor io_descriptor() const noexcept override {
    return transport_ ? transport_->io_descriptor() : IoDescriptor{};
  }

  bool handshake_done() const noexcept { return handshake_done_; }
  void mark_handshake_done() noexcept { handshake_done_ = true; }

  BioState& state() noexcept { return *state_; }
  ByteChannel* transport_raw() noexcept { return transport_.get(); }

 private:
  bool retryable() const {
    const int reason = SSL_get_error(ssl_, -1);
    return reason == SSL_ERROR_WANT_READ || reason == SSL_ERROR_WANT_WRITE ||
           reason == SSL_ERROR_WANT_X509_LOOKUP;
  }

  std::unique_ptr<ByteChannel> transport_;
  SSL_CTX* context_ = nullptr;
  SSL* ssl_ = nullptr;
  BIO_METHOD* method_ = nullptr;
  // Heap-owned because OpenSSL's BIO destroy callback frees it.
  BioState* state_ = new BioState;
  bool handshake_done_ = false;
};

Result<std::unique_ptr<TlsChannel>> wrap_impl(
    std::unique_ptr<ByteChannel> transport, TlsMode mode,
    const TlsOptions& options) {
  if (!transport) {
    return Error(ErrorCode::kInvalidArgument, "tls_wrap: no transport");
  }
  if (mode == TlsMode::kServer &&
      ((options.cert_file.empty() && options.certificate_pem.empty()) ||
       (options.key_file.empty() && options.private_key_pem.empty()))) {
    return Error(ErrorCode::kNotConfigured,
                 "tls_wrap: server mode needs cert_file and key_file");
  }

  const bool client = mode == TlsMode::kClient;
  SSL_CTX* context =
      SSL_CTX_new(client ? TLS_client_method() : TLS_server_method());
  if (context == nullptr) {
    return Error(ErrorCode::kExternal, "TLS_CTX_new failed: " +
                                           ssl_error_text());
  }
  SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION);
  SSL_CTX_set_mode(context, SSL_MODE_ENABLE_PARTIAL_WRITE |
                                SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

  if (client) {
    SSL_CTX_set_verify(context,
                       options.verify_peer ? SSL_VERIFY_PEER : SSL_VERIFY_NONE,
                       nullptr);
    if (!options.ca_file.empty() &&
        SSL_CTX_load_verify_locations(context, options.ca_file.c_str(),
                                      nullptr) != 1) {
      SSL_CTX_free(context);
      return Error(ErrorCode::kInvalidArgument,
                   "TLS CA file failed: " + ssl_error_text());
    }
    if (options.verify_peer && options.ca_file.empty() &&
        SSL_CTX_set_default_verify_paths(context) != 1) {
      SSL_CTX_free(context);
      return Error(ErrorCode::kExternal,
                   "TLS default trust store failed: " + ssl_error_text());
    }
  } else {
    if (!load_certificate(context, options) ||
        !load_private_key(context, options) ||
        SSL_CTX_check_private_key(context) != 1) {
      SSL_CTX_free(context);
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
    SSL_CTX_free(context);
    return Error(ErrorCode::kExternal, "TLS allocation failed: " +
                                           ssl_error_text());
  }

  auto channel = std::unique_ptr<TlsChannelImpl>(
      new TlsChannelImpl(std::move(transport), context, ssl, method));
  channel->state().channel = channel->transport_raw();
  channel->state().timeout_ms = options.handshake_timeout_ms;
  BIO_set_data(bio, &channel->state());
  BIO_set_init(bio, 1);
  SSL_set_bio(ssl, bio, bio);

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
  channel->mark_handshake_done();
  return std::unique_ptr<TlsChannel>(std::move(channel));
}

}  // namespace

bool tls_available() noexcept { return true; }

const char* tls_backend_name() noexcept { return "openssl"; }

Result<std::unique_ptr<TlsChannel>> tls_wrap(
    std::unique_ptr<ByteChannel> transport, TlsMode mode,
    const TlsOptions& options) {
  return wrap_impl(std::move(transport), mode, options);
}

}  // namespace apparch::platform
