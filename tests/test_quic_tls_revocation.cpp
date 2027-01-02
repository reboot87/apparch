// OpenSSL-only QUIC TLS 1.3 CRL / revocation policy tests. Kept in a separate
// translation unit so OpenSSL headers never appear in the backend-agnostic
// suites or in SChannel / null-backend builds.

#include "support/test_helpers.hpp"

#if defined(APPARCH_TEST_TLS_OPENSSL)

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "platform/quic_tls.hpp"

namespace {

using namespace apparch::platform;

std::string bio_to_string(BIO* bio) {
  char* data = nullptr;
  const long size = BIO_get_mem_data(bio, &data);
  return size > 0 && data != nullptr
             ? std::string(data, static_cast<std::size_t>(size))
             : std::string();
}

struct PkiFixture {
  std::string ca_pem;
  std::string server_cert_pem;
  std::string server_key_pem;
  std::string clean_crl_pem;
  std::string revoked_crl_pem;
  std::string ca_key_pem;
  std::string client_cert_pem;
  std::string client_key_pem;
};

EVP_PKEY* make_rsa_key() {
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
  if (ctx == nullptr) return nullptr;
  EVP_PKEY* key = nullptr;
  if (EVP_PKEY_keygen_init(ctx) != 1 ||
      EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) != 1 ||
      EVP_PKEY_keygen(ctx, &key) != 1) {
    key = nullptr;
  }
  EVP_PKEY_CTX_free(ctx);
  return key;
}

std::string pem_key(EVP_PKEY* key) {
  BIO* bio = BIO_new(BIO_s_mem());
  if (bio == nullptr) return {};
  const int ok = PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0,
                                          nullptr, nullptr);
  const std::string out = ok == 1 ? bio_to_string(bio) : std::string();
  BIO_free(bio);
  return out;
}

std::string pem_cert(X509* cert) {
  BIO* bio = BIO_new(BIO_s_mem());
  if (bio == nullptr) return {};
  const int ok = PEM_write_bio_X509(bio, cert);
  const std::string out = ok == 1 ? bio_to_string(bio) : std::string();
  BIO_free(bio);
  return out;
}

X509* make_cert(EVP_PKEY* key, X509* issuer_cert, EVP_PKEY* issuer_key,
                long serial, const char* common_name) {
  X509* cert = X509_new();
  if (cert == nullptr) return nullptr;
  const std::time_t now = std::time(nullptr);
  ASN1_TIME* before = ASN1_TIME_adj(nullptr, now, 0, -3600);
  ASN1_TIME* after = ASN1_TIME_adj(nullptr, now, 0, 86400 * 365);
  bool ok = cert != nullptr && before != nullptr && after != nullptr &&
            ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) == 1 &&
            X509_set_version(cert, 2) == 1 &&
            X509_set1_notBefore(cert, before) == 1 &&
            X509_set1_notAfter(cert, after) == 1 &&
            X509_set_pubkey(cert, key) == 1;
  ASN1_TIME_free(before);
  ASN1_TIME_free(after);
  if (!ok) {
    X509_free(cert);
    return nullptr;
  }
  X509_NAME* subject = X509_get_subject_name(cert);
  ok = X509_NAME_add_entry_by_txt(
           subject, "CN", MBSTRING_ASC,
           reinterpret_cast<const unsigned char*>(common_name), -1, -1, 0) ==
       1;
  if (issuer_cert == nullptr) {
    ok = ok && X509_set_issuer_name(cert, subject) == 1;
  } else {
    ok = ok && X509_set_issuer_name(cert, X509_get_subject_name(issuer_cert)) ==
                   1;
  }
  X509V3_CTX v3ctx;
  X509V3_set_ctx_nodb(&v3ctx);
  X509V3_set_ctx(&v3ctx, issuer_cert != nullptr ? issuer_cert : cert, cert,
                 nullptr, nullptr, 0);
  const char* constraints = issuer_cert == nullptr ? "critical,CA:TRUE"
                                                   : "critical,CA:FALSE";
  X509_EXTENSION* ext =
      X509V3_EXT_conf_nid(nullptr, &v3ctx, NID_basic_constraints,
                          const_cast<char*>(constraints));
  ok = ok && ext != nullptr && X509_add_ext(cert, ext, -1) == 1;
  if (ext != nullptr) X509_EXTENSION_free(ext);
  if (issuer_cert != nullptr) {
    X509_EXTENSION* san = X509V3_EXT_conf_nid(
        nullptr, &v3ctx, NID_subject_alt_name,
        const_cast<char*>("DNS:localhost"));
    ok = ok && san != nullptr && X509_add_ext(cert, san, -1) == 1;
    if (san != nullptr) X509_EXTENSION_free(san);
  }
  ok = ok && X509_sign(cert, issuer_key != nullptr ? issuer_key : key,
                       EVP_sha256()) > 0;
  if (!ok) {
    X509_free(cert);
    return nullptr;
  }
  return cert;
}

std::string make_crl_pem(X509* ca_cert, EVP_PKEY* ca_key,
                         X509* revoked_cert) {
  X509_CRL* crl = X509_CRL_new();
  if (crl == nullptr) return {};
  const std::time_t now = std::time(nullptr);
  ASN1_TIME* before = ASN1_TIME_adj(nullptr, now, 0, -3600);
  ASN1_TIME* after = ASN1_TIME_adj(nullptr, now, 0, 86400);
  bool ok = before != nullptr && after != nullptr &&
            X509_CRL_set_version(crl, 1) == 1 &&
            X509_CRL_set_issuer_name(crl, X509_get_subject_name(ca_cert)) == 1 &&
            X509_CRL_set1_lastUpdate(crl, before) == 1 &&
            X509_CRL_set1_nextUpdate(crl, after) == 1;
  ASN1_TIME_free(before);
  ASN1_TIME_free(after);
  if (revoked_cert != nullptr) {
    X509_REVOKED* entry = X509_REVOKED_new();
    ASN1_TIME* when = ASN1_TIME_adj(nullptr, now, 0, -60);
    ok = ok && entry != nullptr && when != nullptr &&
         X509_REVOKED_set_serialNumber(entry,
                                       X509_get_serialNumber(revoked_cert)) ==
             1 &&
         X509_REVOKED_set_revocationDate(entry, when) == 1 &&
         X509_CRL_add0_revoked(crl, entry) == 1;
    if (ok) entry = nullptr;  // owned by crl from here
    X509_REVOKED_free(entry);
    ASN1_TIME_free(when);
  }
  ok = ok && X509_CRL_sign(crl, ca_key, EVP_sha256()) > 0;
  BIO* bio = BIO_new(BIO_s_mem());
  ok = ok && bio != nullptr && PEM_write_bio_X509_CRL(bio, crl) == 1;
  const std::string out = ok ? bio_to_string(bio) : std::string();
  if (bio != nullptr) BIO_free(bio);
  X509_CRL_free(crl);
  return out;
}

std::string make_ocsp_response_der(X509* ca_cert, EVP_PKEY* ca_key,
                                   X509* subject, bool good) {
  if (ca_cert == nullptr || ca_key == nullptr || subject == nullptr) return {};
  OCSP_CERTID* id = OCSP_cert_to_id(nullptr, subject, ca_cert);
  OCSP_BASICRESP* basic = OCSP_BASICRESP_new();
  OCSP_RESPONSE* response = nullptr;
  BIO* bio = nullptr;
  std::string out;
  const std::time_t now = std::time(nullptr);
  ASN1_TIME* this_upd = ASN1_TIME_adj(nullptr, now, 0, -3600);
  ASN1_TIME* next_upd = ASN1_TIME_adj(nullptr, now, 0, 86400);
  ASN1_TIME* revoked_time =
      good ? nullptr : ASN1_TIME_adj(nullptr, now, 0, -60);
  bool ok = id != nullptr && basic != nullptr && this_upd != nullptr &&
            next_upd != nullptr && (good || revoked_time != nullptr) &&
            OCSP_basic_add1_status(
                basic, id,
                good ? V_OCSP_CERTSTATUS_GOOD : V_OCSP_CERTSTATUS_REVOKED,
                good ? -1 : OCSP_REVOKED_STATUS_KEYCOMPROMISE, revoked_time,
                this_upd, next_upd) != nullptr &&
            OCSP_basic_sign(basic, ca_cert, ca_key, EVP_sha256(), nullptr, 0) ==
                1;
  if (ok) {
    response = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic);
    bio = BIO_new(BIO_s_mem());
    ok = response != nullptr && bio != nullptr &&
         i2d_OCSP_RESPONSE_bio(bio, response) == 1;
    if (ok) out = bio_to_string(bio);
  }
  if (bio != nullptr) BIO_free(bio);
  if (response != nullptr) OCSP_RESPONSE_free(response);
  if (basic != nullptr) OCSP_BASICRESP_free(basic);
  if (id != nullptr) OCSP_CERTID_free(id);
  if (this_upd != nullptr) ASN1_TIME_free(this_upd);
  if (next_upd != nullptr) ASN1_TIME_free(next_upd);
  if (revoked_time != nullptr) ASN1_TIME_free(revoked_time);
  ERR_clear_error();
  return out;
}

PkiFixture make_pki_fixture() {
  PkiFixture fixture;
  EVP_PKEY* ca_key = make_rsa_key();
  EVP_PKEY* server_key = make_rsa_key();
  EVP_PKEY* client_key = make_rsa_key();
  X509* ca_cert = ca_key != nullptr
                      ? make_cert(ca_key, nullptr, nullptr, 1, "apparch-test-ca")
                      : nullptr;
  X509* server_cert = ca_cert != nullptr && server_key != nullptr
                          ? make_cert(server_key, ca_cert, ca_key, 2, "localhost")
                          : nullptr;
  X509* client_cert = ca_cert != nullptr && client_key != nullptr
                          ? make_cert(client_key, ca_cert, ca_key, 3,
                                      "apparch-test-client")
                          : nullptr;
  if (ca_cert != nullptr && server_cert != nullptr && client_cert != nullptr) {
    fixture.ca_pem = pem_cert(ca_cert);
    fixture.ca_key_pem = pem_key(ca_key);
    fixture.server_cert_pem = pem_cert(server_cert);
    fixture.server_key_pem = pem_key(server_key);
    fixture.client_cert_pem = pem_cert(client_cert);
    fixture.client_key_pem = pem_key(client_key);
    fixture.clean_crl_pem = make_crl_pem(ca_cert, ca_key, nullptr);
    fixture.revoked_crl_pem = make_crl_pem(ca_cert, ca_key, server_cert);
  }
  X509_free(client_cert);
  X509_free(server_cert);
  X509_free(ca_cert);
  EVP_PKEY_free(client_key);
  EVP_PKEY_free(server_key);
  EVP_PKEY_free(ca_key);
  return fixture;
}

class TempFixtureFile {
 public:
  TempFixtureFile(const std::string& bytes, const char* suffix) {
    static std::uint64_t counter = 0U;
    path_ = std::filesystem::temp_directory_path() /
            ("apparch_quic_tls_" + std::to_string(counter++) + suffix);
    std::ofstream out(path_, std::ios::binary | std::ios::trunc);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    out.flush();
  }
  ~TempFixtureFile() {
    std::error_code ec;
    std::filesystem::remove(path_, ec);
  }
  std::string path() const { return path_.string(); }

 private:
  std::filesystem::path path_;
};

QuicTlsOptions make_client_options(const PkiFixture& pki) {
  QuicTlsOptions opts;
  opts.dcid = "Initial1";
  opts.scid = "Cscid123";
  opts.tls.verify_peer = true;
  opts.tls.server_name = "localhost";
  opts.tls.ca_certificate_pem = pki.ca_pem;
  opts.tls.alpn_protocols = {"h3"};
  opts.handshake_timeout_ms = 5000;
  opts.initial_pto_ms = 200;
  return opts;
}

QuicTlsOptions make_server_options(const PkiFixture& pki) {
  QuicTlsOptions opts;
  opts.is_server = true;
  opts.scid = "Sscid123";
  opts.tls.verify_peer = false;
  opts.tls.certificate_pem = pki.server_cert_pem;
  opts.tls.private_key_pem = pki.server_key_pem;
  opts.tls.alpn_protocols = {"h3"};
  opts.handshake_timeout_ms = 5000;
  opts.initial_pto_ms = 200;
  // The synchronous test driver exchanges no ACK-bearing flight after the
  // server's first response, so a stapled server flight (~2.5 KB) exceeds the
  // RFC 9000 8.1 anti-amplification budget (3x ClientHello bytes) and the
  // tail packets would be dropped forever. Stapling correctness is not what
  // these tests exercise, so the budget is disabled here.
  opts.enforce_anti_amplification = false;
  return opts;
}

bool drive_handshake(QuicTlsSession& client, QuicTlsSession& server) {
  auto c0 = client.start(1000);
  if (!c0.ok()) return false;
  std::vector<std::string> to_server = std::move(c0).take();
  std::vector<std::string> to_client;
  std::int64_t now = 1000;
  for (int round = 0; round < 40; ++round) {
    now += 5;
    bool ok = true;
    std::vector<std::string> next_to_client;
    std::vector<std::string> next_to_server;
    for (const std::string& packet : to_server) {
      auto r = server.receive(packet, now);
      if (!r.ok()) {
        ok = false;
        break;
      }
      for (auto& p : r.value()) next_to_client.push_back(std::move(p));
    }
    for (const std::string& packet : to_client) {
      auto r = client.receive(packet, now);
      if (!r.ok()) {
        ok = false;
        break;
      }
      for (auto& p : r.value()) next_to_server.push_back(std::move(p));
    }
    if (!ok) return false;
    to_client = std::move(next_to_client);
    to_server = std::move(next_to_server);
    if (client.connected() && server.connected()) return true;
    if (to_client.empty() && to_server.empty()) return false;
  }
  return false;
}

}  // namespace

APPARCH_TEST_CASE("QUIC TLS CRL policy accepts clean CRL and rejects revoked peer") {
  const PkiFixture pki = make_pki_fixture();
  APPARCH_CHECK(!pki.ca_pem.empty() && !pki.server_cert_pem.empty() &&
                !pki.clean_crl_pem.empty() && !pki.revoked_crl_pem.empty());
  if (pki.ca_pem.empty() || pki.revoked_crl_pem.empty()) return;

  TempFixtureFile clean(pki.clean_crl_pem, ".pem");
  TempFixtureFile revoked(pki.revoked_crl_pem, ".pem");

  auto run = [&](TlsRevocationPolicy policy, const std::string& crl_file) {
    auto copts = make_client_options(pki);
    copts.tls.revocation_policy = policy;
    copts.tls.crl_file = crl_file;
    auto sopts = make_server_options(pki);
    auto client = QuicTlsSession::create(copts);
    auto server = QuicTlsSession::create(sopts);
    APPARCH_CHECK(client.ok() && server.ok());
    if (!client.ok() || !server.ok()) return false;
    return drive_handshake(client.value(), server.value());
  };

  // kBestEffort tolerates a missing OCSP staple but still enforces a loaded
  // CRL: a clean CRL passes and a revoked serial is rejected.
  APPARCH_CHECK(run(TlsRevocationPolicy::kBestEffort, clean.path()));
  APPARCH_CHECK(!run(TlsRevocationPolicy::kBestEffort, revoked.path()));
  // kRequired additionally demands a valid OCSP staple (same policy as the
  // stream TLS backend), so a server without stapling is rejected even with a
  // clean CRL.
  APPARCH_CHECK(!run(TlsRevocationPolicy::kRequired, clean.path()));
  APPARCH_CHECK(!run(TlsRevocationPolicy::kRequired, revoked.path()));
  // kOff ignores revocation information even when a CRL is configured.
  APPARCH_CHECK(run(TlsRevocationPolicy::kOff, revoked.path()));
}

APPARCH_TEST_CASE("QUIC TLS revocation policy handles missing CRL and bad config") {
  const PkiFixture pki = make_pki_fixture();
  APPARCH_CHECK(!pki.ca_pem.empty() && !pki.clean_crl_pem.empty());
  if (pki.ca_pem.empty() || pki.clean_crl_pem.empty()) return;

  auto run = [&](TlsRevocationPolicy policy, const std::string& crl_file) {
    auto copts = make_client_options(pki);
    copts.tls.revocation_policy = policy;
    copts.tls.crl_file = crl_file;
    auto sopts = make_server_options(pki);
    auto client = QuicTlsSession::create(copts);
    auto server = QuicTlsSession::create(sopts);
    APPARCH_CHECK(client.ok() && server.ok());
    if (!client.ok() || !server.ok()) return false;
    return drive_handshake(client.value(), server.value());
  };

  APPARCH_CHECK(run(TlsRevocationPolicy::kBestEffort, ""));
  APPARCH_CHECK(!run(TlsRevocationPolicy::kRequired, ""));

  auto bad = make_client_options(pki);
  bad.tls.revocation_policy = TlsRevocationPolicy::kBestEffort;
  bad.tls.crl_file = "missing-apparch-quic-crl-file.pem";
  APPARCH_CHECK(!QuicTlsSession::create(bad).ok());

  auto no_verify = make_client_options(pki);
  no_verify.tls.verify_peer = false;
  no_verify.tls.revocation_policy = TlsRevocationPolicy::kRequired;
  APPARCH_CHECK(!QuicTlsSession::create(no_verify).ok());

  auto server_no_mtls = make_server_options(pki);
  server_no_mtls.tls.revocation_policy = TlsRevocationPolicy::kBestEffort;
  APPARCH_CHECK(!QuicTlsSession::create(server_no_mtls).ok());
}

APPARCH_TEST_CASE("QUIC TLS CRL policy verifies client certificate in mTLS") {
  const PkiFixture pki = make_pki_fixture();
  APPARCH_CHECK(!pki.ca_pem.empty() && !pki.revoked_crl_pem.empty());
  if (pki.ca_pem.empty() || pki.revoked_crl_pem.empty()) return;

  // Build a CRL revoking the client certificate instead of the server one.
  EVP_PKEY* ca_key = nullptr;
  X509* ca_cert = nullptr;
  X509* revoked_client = nullptr;
  BIO* ca_key_bio = BIO_new_mem_buf(pki.ca_key_pem.data(),
                                    static_cast<int>(pki.ca_key_pem.size()));
  BIO* ca_bio = BIO_new_mem_buf(pki.ca_pem.data(),
                                static_cast<int>(pki.ca_pem.size()));
  BIO* client_bio = BIO_new_mem_buf(pki.client_cert_pem.data(),
                                    static_cast<int>(pki.client_cert_pem.size()));
  if (ca_key_bio != nullptr && ca_bio != nullptr && client_bio != nullptr) {
    ca_key = PEM_read_bio_PrivateKey(ca_key_bio, nullptr, nullptr, nullptr);
    ca_cert = PEM_read_bio_X509(ca_bio, nullptr, nullptr, nullptr);
    revoked_client = PEM_read_bio_X509(client_bio, nullptr, nullptr, nullptr);
  }
  BIO_free(ca_key_bio);
  BIO_free(ca_bio);
  BIO_free(client_bio);
  APPARCH_CHECK(ca_key != nullptr && ca_cert != nullptr &&
                revoked_client != nullptr);
  std::string client_revoked_crl =
      ca_key != nullptr && ca_cert != nullptr && revoked_client != nullptr
          ? make_crl_pem(ca_cert, ca_key, revoked_client)
          : std::string();
  X509_free(revoked_client);
  X509_free(ca_cert);
  EVP_PKEY_free(ca_key);
  APPARCH_CHECK(!client_revoked_crl.empty());
  if (client_revoked_crl.empty()) return;

  TempFixtureFile clean(pki.clean_crl_pem, ".pem");
  TempFixtureFile revoked(client_revoked_crl, ".pem");

  auto run = [&](TlsRevocationPolicy policy, const std::string& crl_file) {
    auto copts = make_client_options(pki);
    copts.tls.certificate_pem = pki.client_cert_pem;
    copts.tls.private_key_pem = pki.client_key_pem;
    auto sopts = make_server_options(pki);
    sopts.tls.verify_peer = true;
    sopts.tls.ca_certificate_pem = pki.ca_pem;
    sopts.tls.request_client_cert = true;
    sopts.tls.revocation_policy = policy;
    sopts.tls.crl_file = crl_file;
    auto client = QuicTlsSession::create(copts);
    auto server = QuicTlsSession::create(sopts);
    APPARCH_CHECK(client.ok() && server.ok());
    if (!client.ok() || !server.ok()) return false;
    return drive_handshake(client.value(), server.value());
  };

  APPARCH_CHECK(run(TlsRevocationPolicy::kRequired, clean.path()));
  APPARCH_CHECK(!run(TlsRevocationPolicy::kRequired, revoked.path()));
}

APPARCH_TEST_CASE("QUIC TLS server OCSP stapling satisfies kRequired") {
  const PkiFixture pki = make_pki_fixture();
  APPARCH_CHECK(!pki.ca_pem.empty() && !pki.ca_key_pem.empty() &&
                !pki.server_cert_pem.empty() && !pki.clean_crl_pem.empty());
  if (pki.ca_pem.empty() || pki.ca_key_pem.empty() ||
      pki.server_cert_pem.empty() || pki.clean_crl_pem.empty()) return;

  EVP_PKEY* ca_key = nullptr;
  X509* ca_cert = nullptr;
  X509* server_cert = nullptr;
  BIO* key_bio = BIO_new_mem_buf(pki.ca_key_pem.data(),
                                 static_cast<int>(pki.ca_key_pem.size()));
  BIO* ca_bio =
      BIO_new_mem_buf(pki.ca_pem.data(), static_cast<int>(pki.ca_pem.size()));
  BIO* cert_bio = BIO_new_mem_buf(pki.server_cert_pem.data(),
                                  static_cast<int>(pki.server_cert_pem.size()));
  if (key_bio != nullptr && ca_bio != nullptr && cert_bio != nullptr) {
    ca_key = PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr);
    ca_cert = PEM_read_bio_X509(ca_bio, nullptr, nullptr, nullptr);
    server_cert = PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr);
  }
  BIO_free(key_bio);
  BIO_free(ca_bio);
  BIO_free(cert_bio);
  const std::string good_der =
      make_ocsp_response_der(ca_cert, ca_key, server_cert, true);
  const std::string revoked_der =
      make_ocsp_response_der(ca_cert, ca_key, server_cert, false);
  X509_free(server_cert);
  X509_free(ca_cert);
  EVP_PKEY_free(ca_key);
  APPARCH_CHECK(!good_der.empty() && !revoked_der.empty());
  if (good_der.empty() || revoked_der.empty()) return;

  TempFixtureFile clean(pki.clean_crl_pem, ".pem");
  TempFixtureFile good_file(good_der, ".der");

  auto run = [&](TlsRevocationPolicy policy, const std::string& crl_file,
                 const std::string& staple_der,
                 const std::string& staple_file) {
    auto copts = make_client_options(pki);
    copts.tls.revocation_policy = policy;
    copts.tls.crl_file = crl_file;
    auto sopts = make_server_options(pki);
    sopts.tls.ocsp_staple_der = staple_der;
    sopts.tls.ocsp_staple_file = staple_file;
    auto client = QuicTlsSession::create(copts);
    auto server = QuicTlsSession::create(sopts);
    if (!client.ok() || !server.ok()) return false;
    return drive_handshake(client.value(), server.value());
  };

  // Valid staple over DER or file lets kRequired succeed with a clean CRL.
  APPARCH_CHECK(run(TlsRevocationPolicy::kRequired, clean.path(), good_der,
                    ""));
  APPARCH_CHECK(run(TlsRevocationPolicy::kRequired, clean.path(), "",
                    good_file.path()));
  // A revoked OCSP status, a missing staple and malformed DER all fail.
  APPARCH_CHECK(!run(TlsRevocationPolicy::kRequired, clean.path(), revoked_der,
                     ""));
  APPARCH_CHECK(!run(TlsRevocationPolicy::kRequired, clean.path(), "", ""));
  APPARCH_CHECK(!run(TlsRevocationPolicy::kRequired, clean.path(),
                     "not-an-ocsp-response", ""));
}

#endif  // APPARCH_TEST_TLS_OPENSSL
