#pragma once

// OpenSSL-only revocation helpers shared by the stream TLS adapter and the
// QUIC TLS 1.3 adapter. Never include from a public header, from the SChannel
// backend, or from tests that target a non-OpenSSL build.

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ocsp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>

#include "platform/tls.hpp"

namespace apparch::platform::detail {

inline std::string last_openssl_error() {
  std::string out;
  for (int i = 0; i < 8; ++i) {
    const unsigned long code = ERR_get_error();
    if (code == 0U) break;
    char buffer[256] = {};
    ERR_error_string_n(code, buffer, sizeof(buffer));
    if (!out.empty()) out += "; ";
    out += buffer;
  }
  return out.empty() ? std::string("OpenSSL error (no error code)") : out;
}

inline int policy_ex_index() {
  static const int index =
      SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
  return index;
}

inline bool crl_unavailable(int error) {
  return error == X509_V_ERR_UNABLE_TO_GET_CRL ||
         error == X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER ||
         error == X509_V_ERR_CRL_HAS_EXPIRED ||
         error == X509_V_ERR_CRL_NOT_YET_VALID;
}

inline int revocation_verify_callback(int ok, X509_STORE_CTX* store) {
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

inline X509* peer_certificate(SSL* ssl) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  return SSL_get1_peer_certificate(ssl);
#else
  return SSL_get_peer_certificate(ssl);
#endif
}

// Returns an up-ref'd issuer certificate (caller must X509_free it). On the
// client side SSL_get_peer_cert_chain() includes the leaf at index 0, so the
// issuer comes from later chain entries or the local verify store.
inline X509* ocsp_issuer(SSL* ssl, X509* certificate,
                         STACK_OF(X509)* chain) {
  if (certificate == nullptr) return nullptr;
  const X509_NAME* issuer_name = X509_get_issuer_name(certificate);
  auto matches = [&](X509* candidate) {
    return candidate != nullptr &&
           X509_NAME_cmp(issuer_name, X509_get_subject_name(candidate)) == 0 &&
           X509_verify(certificate, X509_get0_pubkey(candidate)) == 1;
  };
  if (chain != nullptr) {
    for (int i = 1; i < sk_X509_num(chain); ++i) {
      X509* candidate = sk_X509_value(chain, i);
      if (matches(candidate)) {
        X509_up_ref(candidate);
        return candidate;
      }
    }
  }
  X509_STORE* store = SSL_CTX_get_cert_store(SSL_get_SSL_CTX(ssl));
  STACK_OF(X509)* trusted =
      store != nullptr ? X509_STORE_get1_all_certs(store) : nullptr;
  X509* found = nullptr;
  if (trusted != nullptr) {
    for (int i = 0; i < sk_X509_num(trusted); ++i) {
      X509* candidate = sk_X509_value(trusted, i);
      if (matches(candidate)) {
        found = candidate;
        X509_up_ref(found);
        break;
      }
    }
    sk_X509_pop_free(trusted, X509_free);
  }
  return found;
}

inline bool stapled_ocsp_is_good(SSL* ssl, OCSP_RESPONSE* response) {
  if (OCSP_response_status(response) != OCSP_RESPONSE_STATUS_SUCCESSFUL) {
    return false;
  }
  OCSP_BASICRESP* basic = OCSP_response_get1_basic(response);
  if (basic == nullptr) return false;

  bool good = false;
  X509* certificate = peer_certificate(ssl);
  STACK_OF(X509)* chain = SSL_get_peer_cert_chain(ssl);
  X509* issuer = ocsp_issuer(ssl, certificate, chain);
  OCSP_CERTID* id = certificate != nullptr && issuer != nullptr
                        ? OCSP_cert_to_id(nullptr, certificate, issuer)
                        : nullptr;
  const int basic_ok =
      OCSP_basic_verify(basic, chain,
                        SSL_CTX_get_cert_store(SSL_get_SSL_CTX(ssl)), 0);
  if (id != nullptr && basic_ok == 1) {
    int status = -1;
    int reason = -1;
    ASN1_TIME* this_update = nullptr;
    ASN1_TIME* next_update = nullptr;
    good = OCSP_resp_find_status(basic, id, &status, &reason, &this_update,
                                  &next_update, nullptr) == 1 &&
           status == V_OCSP_CERTSTATUS_GOOD;
  }
  if (id != nullptr) OCSP_CERTID_free(id);
  if (issuer != nullptr) X509_free(issuer);
  if (certificate != nullptr) X509_free(certificate);
  OCSP_BASICRESP_free(basic);
  return good;
}

inline int stapled_ocsp_callback(SSL* ssl, void*) {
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

// Called after SSL_new(). `policy_storage` must outlive `ssl`. Returns false
// and fills `error` on invalid configuration or an unreadable CRL file.
inline bool apply_revocation_policy(SSL_CTX* context, SSL* ssl,
                                    TlsRevocationPolicy* policy_storage,
                                    const TlsOptions& options, bool client,
                                    std::string& error) {
  if (options.revocation_policy == TlsRevocationPolicy::kOff) return true;
  if (options.revocation_policy == TlsRevocationPolicy::kRequired &&
      !options.verify_peer) {
    error = "revocation checking requires verify_peer";
    return false;
  }
  if (!client && !options.request_client_cert) {
    error = "server revocation policy requires mTLS";
    return false;
  }
  *policy_storage = options.revocation_policy;
  SSL_set_ex_data(ssl, policy_ex_index(), policy_storage);
  const int flags =
      options.revocation_policy == TlsRevocationPolicy::kRequired
          ? X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL
          : X509_V_FLAG_CRL_CHECK;
  X509_VERIFY_PARAM_set_flags(SSL_get0_param(ssl), flags);
  if (!options.crl_file.empty() &&
      X509_STORE_load_locations(SSL_CTX_get_cert_store(context),
                                options.crl_file.c_str(), nullptr) != 1) {
    error = "CRL file failed: " + last_openssl_error();
    return false;
  }
  if (options.verify_peer) {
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
  return true;
}

// Reads and validates a server-side DER OCSP staple into `storage`, which
// must outlive the SSL_CTX / SSL objects that reference it.
inline bool load_ocsp_staple(const TlsOptions& options, std::string& storage,
                             std::string& error) {
  if (!options.ocsp_staple_der.empty()) {
    storage = options.ocsp_staple_der;
  } else if (!options.ocsp_staple_file.empty()) {
    std::ifstream input(options.ocsp_staple_file, std::ios::binary);
    if (!input) {
      error = "OCSP staple file failed: " + options.ocsp_staple_file;
      return false;
    }
    storage.assign(std::istreambuf_iterator<char>(input),
                   std::istreambuf_iterator<char>());
    if (storage.empty()) {
      error = "OCSP staple file is empty: " + options.ocsp_staple_file;
      return false;
    }
  } else {
    storage.clear();
    return true;
  }
  const unsigned char* cursor =
      reinterpret_cast<const unsigned char*>(storage.data());
  OCSP_RESPONSE* response = d2i_OCSP_RESPONSE(
      nullptr, &cursor, static_cast<long>(storage.size()));
  if (response == nullptr) {
    error = "OCSP staple DER failed: " + last_openssl_error();
    return false;
  }
  OCSP_RESPONSE_free(response);
  return true;
}

inline int server_ocsp_status_callback(SSL* ssl, void* arg) {
  const auto* staple = static_cast<const std::string*>(arg);
  if (staple == nullptr || staple->empty() ||
      SSL_get_tlsext_status_type(ssl) != TLSEXT_STATUSTYPE_ocsp) {
    return SSL_TLSEXT_ERR_NOACK;
  }
  auto* copy = static_cast<unsigned char*>(OPENSSL_malloc(staple->size()));
  if (copy == nullptr) return SSL_TLSEXT_ERR_ALERT_FATAL;
  std::memcpy(copy, staple->data(), staple->size());
  // SSL_set_tlsext_status_ocsp_resp takes ownership of `copy`.
  const int set_ok = SSL_set_tlsext_status_ocsp_resp(
      ssl, copy, static_cast<int>(staple->size()));
  if (set_ok != 1) {
    OPENSSL_free(copy);
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  }
  return SSL_TLSEXT_ERR_OK;
}

// Configures a server SSL_CTX to staple `staple` (which must outlive the SSL
// objects using this context). Called only on the server side.
inline bool apply_server_ocsp_staple(SSL_CTX* context,
                                     const std::string* staple,
                                     std::string& error) {
  if (staple == nullptr || staple->empty()) return true;
  if (SSL_CTX_set_tlsext_status_cb(context, server_ocsp_status_callback) != 1 ||
      SSL_CTX_set_tlsext_status_arg(
          context, const_cast<std::string*>(staple)) != 1) {
    error = "server OCSP staple setup failed: " + last_openssl_error();
    return false;
  }
  return true;
}

}  // namespace apparch::platform::detail
