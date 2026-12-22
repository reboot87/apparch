// SChannel adapter for platform/tls.hpp. Win32 SSPI types stay inside this
// file: callers keep using ByteChannel and never see a SECURITY_STATUS.
#include "platform/tls.hpp"

// SSPI headers require an explicit consumer class before windows.h.
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif

#include <windows.h>
#include <schannel.h>
#include <sspi.h>
#include <wincrypt.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iterator>
#include <limits>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "foundation/text/checksum.hpp"
#include "platform/detail/tls_policy.hpp"

namespace apparch::platform {
namespace {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

constexpr char kSchannelPackage[] =
    "Microsoft Unified Security Protocol Provider";

constexpr ULONG kClientRequest =
    ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY | ISC_REQ_REPLAY_DETECT |
    ISC_REQ_SEQUENCE_DETECT | ISC_REQ_STREAM | ISC_REQ_ALLOCATE_MEMORY;
constexpr ULONG kServerRequest =
    ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY | ASC_REQ_REPLAY_DETECT |
    ASC_REQ_SEQUENCE_DETECT | ASC_REQ_STREAM | ASC_REQ_ALLOCATE_MEMORY;

std::string sspi_error(SECURITY_STATUS status) {
  std::ostringstream text;
  text << "0x" << std::hex << static_cast<unsigned long>(status);
  return "SSPI status " + text.str();
}

std::int64_t steady_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::wstring utf8_to_wide(const std::string& text) {
  if (text.empty()) return {};
  const int units = ::MultiByteToWideChar(CP_UTF8, 0U, text.data(),
                                          static_cast<int>(text.size()),
                                          nullptr, 0);
  if (units <= 0) return {};
  std::wstring wide(static_cast<std::size_t>(units), L'\0');
  ::MultiByteToWideChar(CP_UTF8, 0U, text.data(),
                        static_cast<int>(text.size()), wide.data(), units);
  return wide;
}

Result<std::string> read_pfx(const TlsOptions& options) {
  if (!options.certificate_pfx.empty()) return options.certificate_pfx;
  if (options.certificate_pfx_file.empty()) {
    return Error(ErrorCode::kNotConfigured,
                 "tls_wrap: SChannel server needs a PKCS#12 certificate");
  }
  std::ifstream input(options.certificate_pfx_file, std::ios::binary);
  if (!input.is_open()) {
    return Error(ErrorCode::kNotFound,
                 "tls_wrap: cannot read PKCS#12 file " +
                     options.certificate_pfx_file);
  }
  return std::string(std::istreambuf_iterator<char>(input),
                     std::istreambuf_iterator<char>());
}

std::string target_name(const std::string& configured,
                        const std::string& peer) {
  if (!configured.empty()) return configured;
  if (peer.empty()) return {};
  // peer_text() is "host:port" for TCP and "[v6]:port" for IPv6. SChannel
  // wants the bare name for SNI and host validation.
  if (peer.front() == '[') {
    const std::size_t close = peer.find(']');
    if (close != std::string::npos) return peer.substr(1U, close - 1U);
  }
  const std::size_t colon = peer.rfind(':');
  if (colon == std::string::npos || colon + 1U >= peer.size()) return peer;
  bool numeric_port = true;
  for (std::size_t i = colon + 1U; i < peer.size(); ++i) {
    if (peer[i] < '0' || peer[i] > '9') {
      numeric_port = false;
      break;
    }
  }
  return numeric_port ? peer.substr(0U, colon) : peer;
}

// Builds the SEC_APPLICATION_PROTOCOLS blob expected in a SECBUFFER_APPLICATION_PROTOCOLS
// buffer. Layout is a 4-byte ProtocolListsSize followed by one
// SEC_APPLICATION_PROTOCOL_LIST (4-byte negotiation ext, 2-byte list size,
// 1-byte-length-prefixed protocol IDs) in our preference order.
std::vector<unsigned char> encode_schannel_alpn(
    const std::vector<std::string>& protocols) {
  std::vector<unsigned char> list;
  for (const std::string& id : protocols) {
    if (id.empty() || id.size() > 255U) continue;
    list.push_back(static_cast<unsigned char>(id.size()));
    list.insert(list.end(), id.begin(), id.end());
  }
  if (list.empty()) return {};
  const unsigned long lists_size =
      4UL + 2UL + static_cast<unsigned long>(list.size());
  std::vector<unsigned char> blob;
  blob.reserve(4U + lists_size);
  const unsigned long prefix = lists_size;
  const unsigned char* prefix_bytes =
      reinterpret_cast<const unsigned char*>(&prefix);
  blob.insert(blob.end(), prefix_bytes, prefix_bytes + 4U);
  const unsigned long ext =
      static_cast<unsigned long>(SecApplicationProtocolNegotiationExt_ALPN);
  const unsigned char* ext_bytes =
      reinterpret_cast<const unsigned char*>(&ext);
  blob.insert(blob.end(), ext_bytes, ext_bytes + 4U);
  const unsigned short list_size = static_cast<unsigned short>(list.size());
  const unsigned char* size_bytes =
      reinterpret_cast<const unsigned char*>(&list_size);
  blob.insert(blob.end(), size_bytes, size_bytes + 2U);
  blob.insert(blob.end(), list.begin(), list.end());
  return blob;
}

class TokenGuard {
 public:
  explicit TokenGuard(SecBuffer& buffer) : buffer_(buffer) {}
  ~TokenGuard() {
    if (buffer_.pvBuffer != nullptr) ::FreeContextBuffer(buffer_.pvBuffer);
  }
  TokenGuard(const TokenGuard&) = delete;
  TokenGuard& operator=(const TokenGuard&) = delete;

 private:
  SecBuffer& buffer_;
};

class TlsChannelImpl final : public TlsChannel {
 public:
  TlsChannelImpl(std::unique_ptr<ByteChannel> transport, bool client,
                 std::string server_name, int handshake_timeout_ms)
      : transport_(std::move(transport)),
        client_(client),
        server_name_(std::move(server_name)),
        handshake_timeout_ms_(handshake_timeout_ms) {}

  ~TlsChannelImpl() override { close(); }

  std::string alpn_protocol() const override { return alpn_protocol_; }

  Result<void> handshake(const TlsOptions& options) {
    for (const std::string& id : options.alpn_protocols) {
      if (id.empty() || id.size() > 255U) {
        return Error(ErrorCode::kInvalidArgument,
                     "tls_wrap: ALPN protocol ID must be 1..255 bytes");
      }
    }
    alpn_wire_ = encode_schannel_alpn(options.alpn_protocols);
    verify_peer_ = options.verify_peer;
    request_client_cert_ = options.request_client_cert;
    pinned_certificate_ = options.pinned_certificate_sha256;
    pinned_public_key_ = options.pinned_public_key_sha256;
    revocation_policy_ = options.revocation_policy;
    const bool has_client_pfx =
        !options.certificate_pfx.empty() ||
        !options.certificate_pfx_file.empty();
    auto credentials = acquire_credentials(options, !client_ || has_client_pfx);
    if (!credentials) return credentials.error();

    std::string input;
    const std::int64_t deadline = steady_ms() + handshake_timeout_ms_;
    if (!client_) {
      auto first_read = read_handshake_token(input, deadline);
      if (!first_read) return first_read.error();
    }

    bool first = true;
    for (;;) {
      SecBuffer out_buffers[1] = {};
      out_buffers[0].BufferType = SECBUFFER_TOKEN;
      SecBufferDesc out_desc{SECBUFFER_VERSION, 1, out_buffers};

      // On the client's first InitializeSecurityContext call, ALPN protocols
      // are offered as the sole input buffer (no SECBUFFER_TOKEN): Schannel
      // ignores an empty TOKEN buffer placed before the ALPN buffer and does
      // not emit an ALPN extension. Without ALPN, pInput must be null on the
      // first call. On the server's first AcceptSecurityContext call the
      // ClientHello token is followed by the server's ALPN list. Subsequent
      // calls carry TOKEN + EMPTY.
      SecBuffer in_buffers[3] = {};
      ULONG in_count = 0U;
      if (client_ && first) {
        if (!alpn_wire_.empty()) {
          in_buffers[0].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
          in_buffers[0].pvBuffer = alpn_wire_.data();
          in_buffers[0].cbBuffer = static_cast<ULONG>(alpn_wire_.size());
          in_count = 1U;
        }
      } else {
        in_buffers[0].BufferType = SECBUFFER_TOKEN;
        in_buffers[0].pvBuffer = input.empty() ? nullptr : input.data();
        in_buffers[0].cbBuffer = static_cast<ULONG>(input.size());
        in_buffers[1].BufferType = SECBUFFER_EMPTY;
        in_count = 2U;
        if (!client_ && first && !alpn_wire_.empty()) {
          in_buffers[1].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
          in_buffers[1].pvBuffer = alpn_wire_.data();
          in_buffers[1].cbBuffer = static_cast<ULONG>(alpn_wire_.size());
          in_buffers[2].BufferType = SECBUFFER_EMPTY;
          in_count = 3U;
        }
      }
      SecBufferDesc in_desc{SECBUFFER_VERSION, in_count, in_buffers};

      ULONG attributes = 0;
      TimeStamp expiry{};
      SECURITY_STATUS status;
      const ULONG request =
          client_ ? kClientRequest
                  : (kServerRequest | (request_client_cert_
                                           ? ASC_REQ_MUTUAL_AUTH
                                           : 0U));
      if (client_) {
        status = ::InitializeSecurityContextA(
            &credential_, first ? nullptr : &context_,
            server_name_.empty() ? nullptr
                                 : const_cast<char*>(server_name_.c_str()),
            request, 0U, SECURITY_NATIVE_DREP,
            in_count == 0U ? nullptr : &in_desc,
            0U, &context_, &out_desc, &attributes, &expiry);
      } else {
        status = ::AcceptSecurityContext(
            &credential_, first ? nullptr : &context_,
            input.empty() ? nullptr : &in_desc, request,
            SECURITY_NATIVE_DREP, &context_, &out_desc, &attributes, &expiry);
      }
      context_valid_ = true;

      // Schannel sessions are resumable only when the client context allows
      // reconnects. The control token is advisory: older SChannel builds may
      // reject it, in which case the handshake still succeeds without reuse.
      if (client_ && first) {
        SCHANNEL_SESSION_TOKEN token{};
        token.dwTokenType = SCHANNEL_SESSION;
        token.dwFlags = SSL_SESSION_ENABLE_RECONNECTS;
        SecBuffer token_buffer{};
        token_buffer.BufferType = SECBUFFER_TOKEN;
        token_buffer.pvBuffer = &token;
        token_buffer.cbBuffer = sizeof(token);
        SecBufferDesc token_desc{SECBUFFER_VERSION, 1, &token_buffer};
        (void)::ApplyControlToken(&context_, &token_desc);
      }

      if (status == SEC_I_COMPLETE_NEEDED ||
          status == SEC_I_COMPLETE_AND_CONTINUE) {
        const SECURITY_STATUS completed =
            ::CompleteAuthToken(&context_, &out_desc);
        if (completed != SEC_E_OK) {
          return Error(ErrorCode::kExternal,
                       "TLS CompleteAuthToken failed: " +
                           sspi_error(completed));
        }
      }

      TokenGuard outgoing(out_buffers[0]);
      if (out_buffers[0].cbBuffer > 0U) {
        const auto sent = transport_->send(out_buffers[0].pvBuffer,
                                           out_buffers[0].cbBuffer);
        if (!sent) {
          return Error(ErrorCode::kIo,
                       "TLS handshake token send failed: " + sent.error().message);
        }
      }

      std::size_t consumed = input.size();
      for (ULONG i = 0U; i < in_count; ++i) {
        const SecBuffer& buffer = in_buffers[i];
        if (buffer.BufferType == SECBUFFER_EXTRA) {
          consumed = input.size() - buffer.cbBuffer;
          break;
        }
      }
      if (consumed > input.size()) consumed = input.size();
      input.erase(0U, consumed);

      if (status == SEC_E_OK) {
        // A peer can coalesce the first application record with its final
        // handshake flight; keep that ciphertext for the first receive().
        inbound_cipher_ = input;
        auto sizes = ensure_stream_sizes();
        if (!sizes) return sizes.error();
        auto pins = verify_pins();
        if (!pins) return pins.error();
        SecPkgContext_ApplicationProtocol alpn{};
        if (::QueryContextAttributesA(
                &context_, SECPKG_ATTR_APPLICATION_PROTOCOL, &alpn) ==
                SEC_E_OK &&
            alpn.ProtoNegoStatus ==
                SecApplicationProtocolNegotiationStatus_Success &&
            alpn.ProtoNegoExt ==
                SecApplicationProtocolNegotiationExt_ALPN &&
            alpn.ProtocolIdSize > 0U) {
          alpn_protocol_.assign(
              reinterpret_cast<const char*>(alpn.ProtocolId),
              alpn.ProtocolIdSize);
        }
        return {};
      }
      if (status == SEC_I_CONTINUE_NEEDED || status == SEC_I_COMPLETE_NEEDED ||
          status == SEC_I_COMPLETE_AND_CONTINUE ||
          status == SEC_I_RENEGOTIATE ||
          status == SEC_E_INCOMPLETE_MESSAGE) {
        first = false;
        auto more = read_handshake_token(input, deadline);
        if (!more) return more.error();
        continue;
      }
      return Error(ErrorCode::kExternal,
                   "TLS handshake failed: " + sspi_error(status));
    }
  }

  Result<std::size_t> send(const void* data, std::size_t size) override {
    if (!context_valid_ || transport_->closed()) {
      return Error(ErrorCode::kIo, "TLS send on a closed channel");
    }
    auto flushed = flush_pending();
    if (!flushed) return flushed.error();

    std::size_t done = 0U;
    const auto* bytes = static_cast<const unsigned char*>(data);
    while (done < size) {
      const std::size_t chunk =
          std::min<std::size_t>(size - done, stream_sizes_.cbMaximumMessage);
      auto cipher = encrypt_chunk(bytes + done, chunk);
      if (!cipher) return Error(ErrorCode::kIo, cipher.error().message);
      const auto sent = transport_->send(cipher.value().data(),
                                         cipher.value().size());
      if (!sent) {
        return Error(ErrorCode::kIo,
                     "TLS record send failed: " + sent.error().message);
      }
      done += chunk;
    }
    return done;
  }

  IoResult try_send(const void* data, std::size_t size) override {
    if (!context_valid_ || transport_->closed()) return {IoStatus::kClosed, 0U};

    auto flushed = flush_pending();
    if (!flushed) return {IoStatus::kClosed, 0U};
    if (!outbound_pending_.empty()) return {IoStatus::kTimeout, 0U};

    std::size_t done = 0U;
    const auto* bytes = static_cast<const unsigned char*>(data);
    while (done < size) {
      const std::size_t chunk =
          std::min<std::size_t>(size - done, stream_sizes_.cbMaximumMessage);
      auto cipher = encrypt_chunk(bytes + done, chunk);
      if (!cipher) return {IoStatus::kClosed, done};

      const IoResult result =
          transport_->try_send(cipher.value().data(), cipher.value().size());
      if (result.status == IoStatus::kClosed) return {IoStatus::kClosed, done};
      if (result.bytes < cipher.value().size()) {
        // The record is partly on the wire. Keep the remainder and report
        // "nothing accepted" so the caller retries the same plaintext.
        outbound_pending_.assign(cipher.value(), result.bytes);
        return {IoStatus::kTimeout, done};
      }
      done += chunk;
    }
    return {IoStatus::kOk, done};
  }

  IoResult receive(void* data, std::size_t capacity, int timeout_ms) override {
    if (capacity == 0U) return {IoStatus::kOk, 0U};
    if (!decrypted_pending_.empty()) {
      const std::size_t count =
          std::min<std::size_t>(capacity, decrypted_pending_.size());
      std::memcpy(data, decrypted_pending_.data(), count);
      decrypted_pending_.erase(0U, count);
      return {IoStatus::kOk, count};
    }

    const std::int64_t deadline =
        timeout_ms < 0 ? std::numeric_limits<std::int64_t>::max()
                       : steady_ms() + timeout_ms;
    std::string plaintext;
    for (;;) {
      bool incomplete = false;
      const IoResult decoded = decrypt_once(plaintext, incomplete);
      if (decoded.status == IoStatus::kClosed) return {IoStatus::kClosed, 0U};
      if (decoded.status == IoStatus::kOk && !plaintext.empty()) {
        const std::size_t count =
            std::min<std::size_t>(capacity, plaintext.size());
        std::memcpy(data, plaintext.data(), count);
        if (count < plaintext.size()) {
          decrypted_pending_ = plaintext.substr(count);
        }
        return {IoStatus::kOk, count};
      }

      int remaining = 0;
      if (timeout_ms != 0) {
        if (timeout_ms < 0) {
          remaining = 5000;
        } else {
          const std::int64_t left = deadline - steady_ms();
          if (left <= 0) return {IoStatus::kTimeout, 0U};
          remaining = static_cast<int>(
              std::min<std::int64_t>(left, 5000));
        }
      }
      char buffer[8192] = {};
      const IoResult read =
          transport_->receive(buffer, sizeof(buffer), remaining);
      if (read.status == IoStatus::kOk && read.bytes > 0U) {
        inbound_cipher_.append(buffer, read.bytes);
        continue;
      }
      if (read.status == IoStatus::kTimeout) return {IoStatus::kTimeout, 0U};
      return {IoStatus::kClosed, 0U};
    }
  }

  void close() override {
    if (closed_) return;
    closed_ = true;
    send_close_notify();
    if (context_valid_) {
      ::DeleteSecurityContext(&context_);
      context_valid_ = false;
    }
    if (credential_valid_) {
      ::FreeCredentialsHandle(&credential_);
      credential_valid_ = false;
    }
    if (certificate_) {
      ::CertFreeCertificateContext(certificate_);
      certificate_ = nullptr;
    }
    if (cert_store_ != nullptr) {
      ::CertCloseStore(cert_store_, 0U);
      cert_store_ = nullptr;
    }
    if (root_store_ != nullptr) {
      ::CertCloseStore(root_store_, 0U);
      root_store_ = nullptr;
    }
    if (transport_ != nullptr) transport_->close();
  }

  bool closed() const override {
    return closed_ || !transport_ || transport_->closed();
  }

  bool peer_certificate_present() const noexcept override {
    if (!context_valid_) return false;
    PCCERT_CONTEXT certificate = nullptr;
    const SECURITY_STATUS status = ::QueryContextAttributes(
        const_cast<CtxtHandle*>(&context_), SECPKG_ATTR_REMOTE_CERT_CONTEXT,
        &certificate);
    if (status != SEC_E_OK || certificate == nullptr) return false;
    ::CertFreeCertificateContext(certificate);
    return true;
  }

  bool session_resumed() const noexcept override {
    if (!context_valid_) return false;
    SecPkgContext_SessionInfo info{};
    const SECURITY_STATUS status = ::QueryContextAttributes(
        const_cast<CtxtHandle*>(&context_), SECPKG_ATTR_SESSION_INFO, &info);
    if (status != SEC_E_OK) return false;
    return (info.dwFlags & SSL_SESSION_RECONNECT) != 0U;
  }

  std::string peer_text() const override {
    return transport_ ? transport_->peer_text() : std::string();
  }

  IoDescriptor io_descriptor() const noexcept override {
    return transport_ ? transport_->io_descriptor() : IoDescriptor{};
  }

 private:
  Result<void> ensure_stream_sizes() {
    if (stream_sizes_valid_) return {};
    SecPkgContext_StreamSizes sizes{};
    const SECURITY_STATUS status =
        ::QueryContextAttributes(&context_, SECPKG_ATTR_STREAM_SIZES, &sizes);
    if (status != SEC_E_OK) {
      return Error(ErrorCode::kExternal,
                   "TLS stream sizes query failed: " + sspi_error(status));
    }
    stream_sizes_ = sizes;
    stream_sizes_valid_ = true;
    return {};
  }

  Result<void> verify_pins() {
    if (pinned_certificate_.empty() && pinned_public_key_.empty()) return {};

    PCCERT_CONTEXT certificate = nullptr;
    const SECURITY_STATUS status = ::QueryContextAttributes(
        &context_, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &certificate);
    if (status != SEC_E_OK || certificate == nullptr) {
      return Error(ErrorCode::kExternal,
                   "TLS pin check failed: peer sent no certificate");
    }
    Result<void> result{};
    if (!pinned_certificate_.empty()) {
      const std::string der(
          reinterpret_cast<const char*>(certificate->pbCertEncoded),
          certificate->cbCertEncoded);
      if (!detail::pin_matches(foundation::sha256_hex(der),
                               pinned_certificate_)) {
        result = Error(ErrorCode::kExternal,
                       "TLS pin check failed: leaf certificate mismatch");
      }
    }
    if (!result.ok() || pinned_public_key_.empty()) {
      ::CertFreeCertificateContext(certificate);
      return result;
    }

    DWORD spki_size = 0U;
    const CERT_PUBLIC_KEY_INFO* info =
        &certificate->pCertInfo->SubjectPublicKeyInfo;
    if (!::CryptEncodeObject(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, info,
                             nullptr, &spki_size) ||
        spki_size == 0U) {
      result = Error(ErrorCode::kExternal,
                     "TLS pin check failed: public key encoding failed");
    } else {
      std::vector<BYTE> der(spki_size);
      if (!::CryptEncodeObject(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, info,
                               der.data(), &spki_size)) {
        result = Error(ErrorCode::kExternal,
                       "TLS pin check failed: public key encoding failed");
      } else {
        const std::string encoded(
            reinterpret_cast<const char*>(der.data()), spki_size);
        if (!detail::pin_matches(foundation::sha256_hex(encoded),
                                 pinned_public_key_)) {
          result = Error(ErrorCode::kExternal,
                         "TLS pin check failed: public key mismatch");
        }
      }
    }
    ::CertFreeCertificateContext(certificate);
    return result;
  }

  Result<void> acquire_credentials(const TlsOptions& options, bool need_cert) {
    if (need_cert) {
      auto pfx = read_pfx(options);
      if (!pfx) return pfx.error();
      CRYPT_DATA_BLOB blob{};
      blob.cbData = static_cast<DWORD>(pfx.value().size());
      blob.pbData = reinterpret_cast<BYTE*>(
          const_cast<char*>(pfx.value().data()));
      const std::wstring password = utf8_to_wide(options.pfx_password);
      cert_store_ = ::PFXImportCertStore(&blob, password.c_str(),
                                         CRYPT_EXPORTABLE);
      if (cert_store_ == nullptr) {
        return Error(ErrorCode::kInvalidArgument,
                     "tls_wrap: PKCS#12 import failed");
      }
      PCCERT_CONTEXT candidate =
          ::CertEnumCertificatesInStore(cert_store_, nullptr);
      while (candidate != nullptr) {
        DWORD property_size = 0U;
        if (::CertGetCertificateContextProperty(
                candidate, CERT_KEY_PROV_INFO_PROP_ID, nullptr,
                &property_size)) {
          certificate_ = candidate;
          break;
        }
        // CertEnumCertificatesInStore frees the previous context.
        candidate = ::CertEnumCertificatesInStore(cert_store_, candidate);
      }
      if (certificate_ == nullptr) {
        return Error(ErrorCode::kInvalidArgument,
                     "tls_wrap: PKCS#12 has no certificate with a private key");
      }
      credentials_[0] = certificate_;
    }

    // A PEM trust anchor becomes an in-process root store. Using the normal
    // chain-validation path (instead of MANUAL_CRED_VALIDATION) matters for
    // self-signed fixtures: SChannel does not cache manually validated
    // sessions, so resumption cannot be tested or used with that flag.
    if (!options.ca_certificate_pem.empty()) {
      DWORD der_size = 0U;
      const std::string& pem = options.ca_certificate_pem;
      if (!::CryptStringToBinaryA(pem.data(),
                                  static_cast<DWORD>(pem.size()),
                                  CRYPT_STRING_BASE64_ANY, nullptr, &der_size,
                                  nullptr, nullptr) ||
          der_size == 0U) {
        return Error(ErrorCode::kInvalidArgument,
                     "tls_wrap: invalid PEM trust anchor");
      }
      std::vector<BYTE> der(der_size);
      if (!::CryptStringToBinaryA(pem.data(),
                                  static_cast<DWORD>(pem.size()),
                                  CRYPT_STRING_BASE64_ANY, der.data(),
                                  &der_size, nullptr, nullptr)) {
        return Error(ErrorCode::kInvalidArgument,
                     "tls_wrap: cannot decode PEM trust anchor");
      }
      PCCERT_CONTEXT anchor = ::CertCreateCertificateContext(
          X509_ASN_ENCODING, der.data(), der_size);
      if (anchor == nullptr) {
        return Error(ErrorCode::kInvalidArgument,
                     "tls_wrap: PEM trust anchor is not a certificate");
      }
      root_store_ =
          ::CertOpenStore(CERT_STORE_PROV_MEMORY, 0U, 0U,
                          CERT_STORE_CREATE_NEW_FLAG, nullptr);
      const bool added = root_store_ != nullptr &&
                         ::CertAddCertificateContextToStore(
                             root_store_, anchor, CERT_STORE_ADD_ALWAYS,
                             nullptr);
      ::CertFreeCertificateContext(anchor);
      if (!added) {
        if (root_store_ != nullptr) ::CertCloseStore(root_store_, 0U);
        root_store_ = nullptr;
        return Error(ErrorCode::kExternal,
                     "tls_wrap: cannot build PEM trust store");
      }
    }

    SCHANNEL_CRED cred{};
    cred.dwVersion = SCHANNEL_CRED_VERSION;
    cred.cCreds = need_cert ? 1U : 0U;
    cred.paCred = need_cert ? credentials_ : nullptr;
    cred.hRootStore = root_store_;
    cred.grbitEnabledProtocols =
        client_ ? SP_PROT_TLS1_2_CLIENT : SP_PROT_TLS1_2_SERVER;
    cred.dwFlags = SCH_CRED_NO_DEFAULT_CREDS;
    if (revocation_policy_ == TlsRevocationPolicy::kBestEffort) {
      cred.dwFlags |= SCH_CRED_REVOCATION_CHECK_END_CERT |
                      SCH_CRED_IGNORE_NO_REVOCATION_CHECK |
                      SCH_CRED_IGNORE_REVOCATION_OFFLINE;
    } else if (revocation_policy_ == TlsRevocationPolicy::kRequired) {
      cred.dwFlags |= SCH_CRED_REVOCATION_CHECK_CHAIN;
    }
    if (!verify_peer_ && (client_ || request_client_cert_)) {
      // Self-signed fixtures are the only reason to skip SChannel's default
      // chain verification. A server that asks for a client certificate needs
      // the same manual mode when the fixture chain is not trusted.
      cred.dwFlags |= SCH_CRED_MANUAL_CRED_VALIDATION;
    }

    TimeStamp expiry{};
    const SECURITY_STATUS status = ::AcquireCredentialsHandleA(
        nullptr, const_cast<char*>(kSchannelPackage),
        client_ ? SECPKG_CRED_OUTBOUND : SECPKG_CRED_INBOUND, nullptr, &cred,
        nullptr, nullptr, &credential_, &expiry);
    if (status != SEC_E_OK) {
      return Error(ErrorCode::kExternal,
                   "TLS AcquireCredentialsHandle failed: " +
                       sspi_error(status));
    }
    credential_valid_ = true;
    return {};
  }

  Result<void> read_handshake_token(std::string& input,
                                    std::int64_t deadline) {
    int remaining = 5000;
    const std::int64_t left = deadline - steady_ms();
    if (left <= 0) {
      return Error(ErrorCode::kIo, "TLS handshake timed out");
    }
    remaining = static_cast<int>(std::min<std::int64_t>(left, 5000));
    if (remaining <= 0) remaining = 1;

    char buffer[8192] = {};
    const IoResult read = transport_->receive(buffer, sizeof(buffer), remaining);
    if (read.status == IoStatus::kOk && read.bytes > 0U) {
      input.append(buffer, read.bytes);
      return {};
    }
    return Error(ErrorCode::kIo,
                 read.status == IoStatus::kClosed
                     ? "TLS transport closed during handshake"
                     : "TLS handshake timed out");
  }

  Result<void> flush_pending() {
    while (!outbound_pending_.empty()) {
      const auto sent =
          transport_->send(outbound_pending_.data(), outbound_pending_.size());
      if (!sent) {
        return Error(ErrorCode::kIo,
                     "TLS pending record send failed: " +
                         sent.error().message);
      }
      outbound_pending_.erase(0U, sent.value());
    }
    return {};
  }

  Result<std::string> encrypt_chunk(const void* data, std::size_t size) {
    auto sizes = ensure_stream_sizes();
    if (!sizes) return Error(ErrorCode::kIo, sizes.error().message);

    std::string buffer(stream_sizes_.cbHeader + size +
                           stream_sizes_.cbTrailer,
                       '\0');
    SecBuffer buffers[4] = {};
    buffers[0].BufferType = SECBUFFER_STREAM_HEADER;
    buffers[0].pvBuffer = buffer.data();
    buffers[0].cbBuffer = stream_sizes_.cbHeader;
    buffers[1].BufferType = SECBUFFER_DATA;
    buffers[1].pvBuffer = buffer.data() + stream_sizes_.cbHeader;
    buffers[1].cbBuffer = static_cast<ULONG>(size);
    std::memcpy(buffers[1].pvBuffer, data, size);
    buffers[2].BufferType = SECBUFFER_STREAM_TRAILER;
    buffers[2].pvBuffer = static_cast<unsigned char*>(buffers[1].pvBuffer) + size;
    buffers[2].cbBuffer = stream_sizes_.cbTrailer;
    buffers[3].BufferType = SECBUFFER_EMPTY;
    buffers[3].pvBuffer = nullptr;
    buffers[3].cbBuffer = 0U;

    SecBufferDesc desc{SECBUFFER_VERSION, 4, buffers};
    const SECURITY_STATUS status = ::EncryptMessage(&context_, 0U, &desc, 0U);
    if (status != SEC_E_OK) {
      return Error(ErrorCode::kIo,
                   "TLS EncryptMessage failed: " + sspi_error(status));
    }
    const std::size_t total = static_cast<std::size_t>(buffers[0].cbBuffer) +
                              buffers[1].cbBuffer + buffers[2].cbBuffer;
    buffer.resize(total);
    return buffer;
  }

  IoResult decrypt_once(std::string& plaintext, bool& incomplete) {
    incomplete = false;
    if (inbound_cipher_.empty()) return {IoStatus::kTimeout, 0U};

    std::vector<unsigned char> encrypted(inbound_cipher_.begin(),
                                         inbound_cipher_.end());
    SecBuffer buffers[4] = {};
    buffers[0].BufferType = SECBUFFER_DATA;
    buffers[0].pvBuffer = encrypted.data();
    buffers[0].cbBuffer = static_cast<ULONG>(encrypted.size());
    buffers[1].BufferType = SECBUFFER_EMPTY;
    buffers[2].BufferType = SECBUFFER_EMPTY;
    buffers[3].BufferType = SECBUFFER_EMPTY;
    SecBufferDesc desc{SECBUFFER_VERSION, 4, buffers};

    ULONG quality = 0U;
    const SECURITY_STATUS status =
        ::DecryptMessage(&context_, &desc, 0U, &quality);
    if (status == SEC_E_INCOMPLETE_MESSAGE) {
      incomplete = true;
      return {IoStatus::kTimeout, 0U};
    }
    if (status == SEC_I_CONTEXT_EXPIRED) {
      inbound_cipher_.clear();
      return {IoStatus::kClosed, 0U};
    }
    if (status != SEC_E_OK) return {IoStatus::kClosed, 0U};

    std::size_t consumed = encrypted.size();
    for (const SecBuffer& buffer : buffers) {
      if (buffer.BufferType == SECBUFFER_EXTRA) {
        consumed = encrypted.size() - buffer.cbBuffer;
        break;
      }
    }
    plaintext.clear();
    for (const SecBuffer& buffer : buffers) {
      if (buffer.BufferType == SECBUFFER_DATA && buffer.cbBuffer > 0U) {
        plaintext.append(static_cast<const char*>(buffer.pvBuffer),
                         buffer.cbBuffer);
      }
    }
    if (consumed > inbound_cipher_.size()) consumed = inbound_cipher_.size();
    inbound_cipher_.erase(0U, consumed);
    return {IoStatus::kOk, plaintext.size()};
  }

  void send_close_notify() {
    if (!context_valid_ || transport_->closed()) return;

    DWORD shutdown = SCHANNEL_SHUTDOWN;
    SecBuffer control{};
    control.BufferType = SECBUFFER_TOKEN;
    control.pvBuffer = &shutdown;
    control.cbBuffer = sizeof(shutdown);
    SecBufferDesc control_desc{SECBUFFER_VERSION, 1, &control};
    ::ApplyControlToken(&context_, &control_desc);

    SecBuffer out[1] = {};
    out[0].BufferType = SECBUFFER_TOKEN;
    SecBufferDesc out_desc{SECBUFFER_VERSION, 1, out};
    ULONG attributes = 0U;
    TimeStamp expiry{};
    SECURITY_STATUS status;
    if (client_) {
      status = ::InitializeSecurityContextA(
          &credential_, &context_, nullptr,
          ISC_REQ_STREAM | ISC_REQ_ALLOCATE_MEMORY, 0U, SECURITY_NATIVE_DREP,
          nullptr, 0U, nullptr, &out_desc, &attributes, &expiry);
    } else {
      status = ::AcceptSecurityContext(
          &credential_, &context_, nullptr,
          ASC_REQ_STREAM | ASC_REQ_ALLOCATE_MEMORY, SECURITY_NATIVE_DREP,
          nullptr, &out_desc, &attributes, &expiry);
    }
    if (status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED) {
      if (out[0].cbBuffer > 0U) {
        transport_->send(out[0].pvBuffer, out[0].cbBuffer);
      }
    }
    if (out[0].pvBuffer != nullptr) ::FreeContextBuffer(out[0].pvBuffer);
  }

  std::unique_ptr<ByteChannel> transport_;
  bool client_ = false;
  bool verify_peer_ = true;
  bool request_client_cert_ = false;
  TlsRevocationPolicy revocation_policy_ = TlsRevocationPolicy::kOff;
  std::vector<std::string> pinned_certificate_;
  std::vector<std::string> pinned_public_key_;
  bool closed_ = false;
  bool context_valid_ = false;
  bool credential_valid_ = false;
  bool stream_sizes_valid_ = false;
  std::string server_name_;
  int handshake_timeout_ms_ = 5000;
  CredHandle credential_{};
  CtxtHandle context_{};
  HCERTSTORE cert_store_ = nullptr;
  HCERTSTORE root_store_ = nullptr;
  PCCERT_CONTEXT certificate_ = nullptr;
  PCCERT_CONTEXT credentials_[1] = {};
  SecPkgContext_StreamSizes stream_sizes_{};
  std::string inbound_cipher_;
  std::string decrypted_pending_;
  std::string outbound_pending_;
  std::vector<unsigned char> alpn_wire_;
  std::string alpn_protocol_;
};

}  // namespace

bool tls_available() noexcept { return true; }

const char* tls_backend_name() noexcept { return "schannel"; }

// SChannel keeps session tickets in the OS cache keyed by credential and
// server name; there is no application-owned context to share.
std::shared_ptr<void> tls_create_session_context() { return {}; }

Result<std::unique_ptr<TlsChannel>> tls_wrap(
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
  const std::string server_name =
      target_name(options.server_name, transport->peer_text());
  auto channel = std::unique_ptr<TlsChannelImpl>(
      new TlsChannelImpl(std::move(transport), client, server_name,
                         options.handshake_timeout_ms));
  auto handshake = channel->handshake(options);
  if (!handshake) return handshake.error();
  return std::unique_ptr<TlsChannel>(std::move(channel));
}

}  // namespace apparch::platform
