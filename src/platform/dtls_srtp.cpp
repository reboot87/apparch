#include "platform/dtls_srtp.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/system/file.hpp"
#include "foundation/text/base64.hpp"
#include "foundation/text/checksum.hpp"

namespace apparch::platform {

namespace {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

Error invalid_error(const char* function, std::string text) {
  return Error(ErrorCode::kInvalidArgument,
               std::string(function) + ": " + std::move(text));
}

Result<std::string> local_certificate_pem(const DtlsOptions& options) {
  if (!options.certificate_pem.empty()) return options.certificate_pem;
  if (!options.cert_file.empty()) {
    auto text = foundation::read_file(options.cert_file);
    if (!text) return text.error();
    return text.value();
  }
  return invalid_error(__func__,
                       "DTLS-SRTP needs certificate_pem or cert_file");
}

Result<std::string> first_certificate_der(std::string_view pem) {
  constexpr std::string_view kBegin = "-----BEGIN CERTIFICATE-----";
  constexpr std::string_view kEnd = "-----END CERTIFICATE-----";
  const std::size_t begin = pem.find(kBegin);
  if (begin == std::string_view::npos) {
    return invalid_error(__func__, "PEM has no certificate block");
  }
  const std::size_t body_begin = begin + kBegin.size();
  const std::size_t end = pem.find(kEnd, body_begin);
  if (end == std::string_view::npos) {
    return invalid_error(__func__, "PEM certificate block is not terminated");
  }
  std::string encoded;
  for (std::size_t i = body_begin; i < end; ++i) {
    const char ch = pem[i];
    if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') continue;
    encoded.push_back(ch);
  }
  std::string der;
  if (encoded.empty() || !foundation::base64_decode(encoded, der) ||
      der.empty()) {
    return invalid_error(__func__, "PEM certificate has invalid base64");
  }
  return der;
}

std::string format_fingerprint(const foundation::Sha256Digest& digest) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(digest.bytes.size() * 3U);
  for (std::size_t i = 0U; i < digest.bytes.size(); ++i) {
    if (i > 0U) out.push_back(':');
    const std::uint8_t byte = digest.bytes[i];
    out.push_back(kHex[(byte >> 4U) & 0x0FU]);
    out.push_back(kHex[byte & 0x0FU]);
  }
  return out;
}

const SdpFingerprint* effective_fingerprint(
    const SdpDescription& sdp, const SdpMediaDescription& media) {
  if (media.fingerprint.has_value()) return &*media.fingerprint;
  if (sdp.fingerprint.has_value()) return &*sdp.fingerprint;
  return nullptr;
}

const SdpSetup* effective_setup(const SdpDescription& sdp,
                                const SdpMediaDescription& media) {
  if (media.setup.has_value()) return &*media.setup;
  if (sdp.setup.has_value()) return &*sdp.setup;
  return nullptr;
}

const SdpMediaDescription* find_media(const SdpDescription& sdp,
                                      std::string_view mid) {
  if (!mid.empty()) {
    for (const SdpMediaDescription& media : sdp.media) {
      if (media.mid == mid) return &media;
    }
  }
  return &sdp.media.front();
}

Result<std::pair<const SdpMediaDescription*, const SdpMediaDescription*>>
select_media(const SdpDescription& local, const SdpDescription& remote) {
  if (local.media.empty() || remote.media.empty()) {
    return invalid_error(__func__, "SDP has no media description");
  }
  bool local_has_mid = false;
  bool remote_has_mid = false;
  for (const SdpMediaDescription& media : local.media) {
    if (!media.mid.empty()) local_has_mid = true;
  }
  for (const SdpMediaDescription& media : remote.media) {
    if (!media.mid.empty()) remote_has_mid = true;
  }
  for (const SdpMediaDescription& left : local.media) {
    if (left.mid.empty()) continue;
    for (const SdpMediaDescription& right : remote.media) {
      if (right.mid == left.mid) return std::make_pair(&left, &right);
    }
  }
  if (local_has_mid && remote_has_mid) {
    return invalid_error(__func__, "local and remote SDP have no matching mid");
  }
  return std::make_pair(&local.media.front(), &remote.media.front());
}

Result<bool> determine_client_role(SdpSetup local, SdpSetup remote) {
  if (local == SdpSetup::kHoldconn || remote == SdpSetup::kHoldconn) {
    return invalid_error(__func__, "SDP setup:holdconn is not supported");
  }
  if (local == SdpSetup::kActive && remote == SdpSetup::kPassive) return true;
  if (local == SdpSetup::kPassive && remote == SdpSetup::kActive) return false;
  if (local == SdpSetup::kActpass && remote == SdpSetup::kActive) return false;
  if (local == SdpSetup::kActpass && remote == SdpSetup::kPassive) return true;
  if (local == SdpSetup::kActive && remote == SdpSetup::kActpass) return true;
  if (local == SdpSetup::kPassive && remote == SdpSetup::kActpass) return false;
  return invalid_error(__func__,
                       "SDP setup roles cannot be combined into a DTLS role");
}

}  // namespace

foundation::Result<std::string> dtls_certificate_fingerprint_sha256(
    const DtlsOptions& options) {
  auto pem = local_certificate_pem(options);
  if (!pem) return pem.error();
  auto der = first_certificate_der(pem.value());
  if (!der) return der.error();
  return format_fingerprint(foundation::sha256(der.value()));
}

Result<std::string> dtls_srtp_make_offer(const DtlsSrtpOptions& options) {
  if (options.connection_address.empty() || options.media_type.empty() ||
      options.formats.empty()) {
    return invalid_error(__func__, "incomplete DTLS-SRTP offer options");
  }
  auto fingerprint = dtls_certificate_fingerprint_sha256(options.dtls);
  if (!fingerprint) return fingerprint.error();
  SdpDescription sdp;
  sdp.origin = std::string("- 0 0 IN ") +
               (options.connection_address.find(':') == std::string::npos
                    ? "IP4 "
                    : "IP6 ") +
               options.connection_address;
  sdp.session_name = "apparch";
  sdp.connection_address = options.connection_address;
  SdpMediaDescription media;
  media.type = options.media_type;
  media.port = options.port;
  media.protocol = "UDP/TLS/RTP/SAVPF";
  media.formats = options.formats;
  media.mid = options.mid;
  media.setup = SdpSetup::kActpass;
  media.fingerprint = SdpFingerprint{"sha-256", fingerprint.value()};
  sdp.media.push_back(std::move(media));
  return encode_sdp(sdp);
}

Result<std::string> dtls_srtp_make_answer(std::string_view offer_sdp,
                                          const DtlsSrtpOptions& options) {
  auto offer = parse_sdp(offer_sdp);
  if (!offer) return offer.error();
  const SdpMediaDescription* offered =
      find_media(offer.value(), options.mid);
  const SdpSetup* offer_setup = effective_setup(offer.value(), *offered);
  const SdpFingerprint* offer_fingerprint =
      effective_fingerprint(offer.value(), *offered);
  if (offer_setup == nullptr || offer_fingerprint == nullptr) {
    return invalid_error(__func__,
                         "offer lacks a=fingerprint or a=setup");
  }
  const SdpSetup answer_setup = options.answer_setup;
  if (answer_setup != SdpSetup::kActive &&
      answer_setup != SdpSetup::kPassive) {
    return invalid_error(__func__, "answer setup must be active or passive");
  }
  if ((*offer_setup == SdpSetup::kActive &&
       answer_setup == SdpSetup::kActive) ||
      (*offer_setup == SdpSetup::kPassive &&
       answer_setup == SdpSetup::kPassive)) {
    return invalid_error(__func__, "offer and answer setup roles conflict");
  }
  if (*offer_setup == SdpSetup::kHoldconn) {
    return invalid_error(__func__, "offer uses unsupported setup:holdconn");
  }
  auto fingerprint = dtls_certificate_fingerprint_sha256(options.dtls);
  if (!fingerprint) return fingerprint.error();

  SdpDescription answer;
  answer.origin = std::string("- 0 0 IN ") +
                  (options.connection_address.find(':') == std::string::npos
                       ? "IP4 "
                       : "IP6 ") +
                  options.connection_address;
  answer.session_name = "apparch";
  answer.connection_address = options.connection_address;
  SdpMediaDescription media;
  media.type = offered->type;
  media.port = offered->port;
  media.protocol = offered->protocol;
  media.formats = offered->formats;
  media.mid = offered->mid;
  media.setup = answer_setup;
  media.fingerprint = SdpFingerprint{"sha-256", fingerprint.value()};
  answer.media.push_back(std::move(media));
  return encode_sdp(answer);
}

namespace {
using DtlsStartFn =
    std::function<Result<void>(DtlsSession&, bool client, const DtlsOptions&)>;

Result<DtlsSrtpSession> dtls_srtp_handshake_via(
    const DtlsStartFn& start, std::string_view local_sdp,
    std::string_view remote_sdp, const DtlsOptions& options,
    std::vector<SrtpSuite> suites) {
  if (suites.empty()) suites.push_back(SrtpSuite::kAes128CmSha1_80);
  std::vector<SrtpSuite> unique_suites;
  std::vector<std::string> profile_names;
  for (SrtpSuite suite : suites) {
    bool seen = false;
    for (SrtpSuite existing : unique_suites) {
      if (existing == suite) seen = true;
    }
    if (seen) continue;
    unique_suites.push_back(suite);
    profile_names.emplace_back(srtp_suite_openssl_name(suite));
  }

  auto local = parse_sdp(local_sdp);
  if (!local) return local.error();
  auto remote = parse_sdp(remote_sdp);
  if (!remote) return remote.error();
  auto selected = select_media(local.value(), remote.value());
  if (!selected) return selected.error();
  const SdpMediaDescription& local_media = *selected.value().first;
  const SdpMediaDescription& remote_media = *selected.value().second;
  if (local_media.type != remote_media.type ||
      local_media.protocol != remote_media.protocol) {
    return invalid_error(__func__, "SDP media type or protocol differs");
  }
  const SdpSetup* local_setup =
      effective_setup(local.value(), local_media);
  const SdpSetup* remote_setup =
      effective_setup(remote.value(), remote_media);
  const SdpFingerprint* local_fingerprint =
      effective_fingerprint(local.value(), local_media);
  const SdpFingerprint* remote_fingerprint =
      effective_fingerprint(remote.value(), remote_media);
  if (local_setup == nullptr || remote_setup == nullptr) {
    return invalid_error(__func__, "SDP is missing a=setup");
  }
  if (local_fingerprint == nullptr || remote_fingerprint == nullptr) {
    return invalid_error(__func__, "SDP is missing a=fingerprint");
  }
  if (local_fingerprint->algorithm != "sha-256" ||
      remote_fingerprint->algorithm != "sha-256") {
    return invalid_error(__func__, "DTLS-SRTP requires sha-256 fingerprints");
  }
  auto actual_local =
      dtls_certificate_fingerprint_sha256(options);
  if (!actual_local) return actual_local.error();
  if (actual_local.value() != local_fingerprint->value) {
    return invalid_error(__func__,
                         "local SDP fingerprint does not match certificate");
  }
  auto role = determine_client_role(*local_setup, *remote_setup);
  if (!role) return role.error();

  DtlsSrtpSession session;
  session.client = role.value();
  DtlsOptions dtls_options = options;
  dtls_options.srtp_profiles = profile_names;
  if (!session.client) dtls_options.request_client_cert = true;
  auto started = start(session.dtls, session.client, dtls_options);
  if (!started) return started.error();
  auto peer_fingerprint =
      session.dtls.peer_certificate_fingerprint_sha256();
  if (!peer_fingerprint) return peer_fingerprint.error();
  if (peer_fingerprint.value() != remote_fingerprint->value) {
    return invalid_error(__func__,
                         "DTLS peer certificate fingerprint mismatch");
  }
  const std::uint16_t selected_id = session.dtls.selected_srtp_profile_id();
  auto selected_suite = srtp_suite_from_profile_id(selected_id);
  if (!selected_suite) {
    return invalid_error(__func__,
                         "peer did not negotiate a supported DTLS-SRTP profile");
  }
  bool offered_suite = false;
  for (SrtpSuite suite : unique_suites) {
    if (suite == selected_suite.value()) offered_suite = true;
  }
  if (!offered_suite) {
    return invalid_error(__func__,
                         "negotiated DTLS-SRTP profile was not offered");
  }
  session.suite = selected_suite.value();
  auto exported = session.dtls.export_keying_material(
      "EXTRACTOR-dtls_srtp", srtp_suite_exporter_bytes(session.suite));
  if (!exported) return exported.error();
  auto client_keys =
      srtp_keys_from_exporter(exported.value(), true, session.suite);
  if (!client_keys) return client_keys.error();
  auto server_keys =
      srtp_keys_from_exporter(exported.value(), false, session.suite);
  if (!server_keys) return server_keys.error();
  if (session.client) {
    session.send_keys = client_keys.value();
    session.receive_keys = server_keys.value();
  } else {
    session.send_keys = server_keys.value();
    session.receive_keys = client_keys.value();
  }
  return session;
}
}  // namespace

Result<DtlsSrtpSession> dtls_srtp_handshake(
    UdpSocket& socket, const Endpoint& peer, std::string_view local_sdp,
    std::string_view remote_sdp, const DtlsOptions& options,
    std::vector<SrtpSuite> suites) {
  return dtls_srtp_handshake_via(
      [&](DtlsSession& dtls, bool client,
          const DtlsOptions& opts) -> Result<void> {
        if (client) return dtls.connect(socket, peer, opts);
        return dtls.accept(socket, opts);
      },
      local_sdp, remote_sdp, options, std::move(suites));
}

Result<DtlsSrtpSession> dtls_srtp_handshake(
    const DtlsDatagramTransport& transport, const Endpoint& peer,
    std::string_view local_sdp, std::string_view remote_sdp,
    const DtlsOptions& options, std::vector<SrtpSuite> suites) {
  if (!transport.send || !transport.receive) {
    return invalid_error(__func__, "custom DTLS transport is incomplete");
  }
  return dtls_srtp_handshake_via(
      [&](DtlsSession& dtls, bool client,
          const DtlsOptions& opts) -> Result<void> {
        if (client) return dtls.connect(transport, peer, opts);
        return dtls.accept(transport, opts);
      },
      local_sdp, remote_sdp, options, std::move(suites));
}

}  // namespace apparch::platform
