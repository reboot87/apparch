// Minimal SDP and DTLS-SRTP offer/answer negotiation tests.
#include "support/test_helpers.hpp"
#include "support/tls_fixture.hpp"

#include <atomic>
#include <string>
#include <thread>
#include <utility>

#include "foundation/diagnostics/test.hpp"
#include "platform/dtls.hpp"
#include "platform/dtls_srtp.hpp"
#include "platform/rtp.hpp"
#include "platform/sdp.hpp"
#include "platform/socket.hpp"
#include "platform/srtp.hpp"

namespace {

using apparch::platform::DtlsOptions;
using apparch::platform::DtlsSrtpOptions;
using apparch::platform::DtlsSrtpSession;
using apparch::platform::Endpoint;
using apparch::platform::SdpSetup;
using apparch::platform::UdpSocket;

std::string test_fingerprint() {
  std::string value;
  for (int i = 0; i < 32; ++i) {
    if (i > 0) value.push_back(':');
    value += (i % 2 == 0) ? "AA" : "BB";
  }
  return value;
}

DtlsOptions test_dtls_options() {
  DtlsOptions options;
  options.verify_peer = false;
  options.certificate_pem = apparch::test_support::kTlsTestCertificate;
  options.private_key_pem = apparch::test_support::kTlsTestPrivateKey;
  options.handshake_timeout_ms = 4000;
  return options;
}

std::string mutate_fingerprint(std::string sdp) {
  auto parsed = apparch::platform::parse_sdp(sdp);
  if (!parsed.ok()) return sdp;
  auto& media = parsed.value().media.front();
  if (!media.fingerprint.has_value() || media.fingerprint->value.empty()) {
    return sdp;
  }
  char& first = media.fingerprint->value[0];
  first = first == 'A' ? 'B' : 'A';
  return apparch::platform::encode_sdp(parsed.value());
}

void check_directional_srtp(const DtlsSrtpSession& sender,
                            const DtlsSrtpSession& receiver,
                            std::uint16_t sequence) {
  apparch::platform::SrtpContext protect(sender.send_keys);
  apparch::platform::SrtpContext unprotect(receiver.receive_keys);
  apparch::platform::RtpPacket packet;
  packet.payload_type = 96U;
  packet.sequence = sequence;
  packet.ssrc = 0x1234U;
  packet.payload = "negotiated-dtls-srtp";
  auto wire = apparch::platform::encode_rtp(packet);
  APPARCH_CHECK(wire.ok());
  if (!wire.ok()) return;
  auto srtp = protect.protect_rtp(wire.value());
  APPARCH_CHECK(srtp.ok());
  if (!srtp.ok()) return;
  auto plain = unprotect.unprotect_rtp(srtp.value());
  APPARCH_CHECK(plain.ok());
  if (plain.ok()) APPARCH_CHECK_EQ(plain.value(), wire.value());
}

}  // namespace

APPARCH_TEST_CASE("SDP parses and serializes DTLS-SRTP attributes") {
  const std::string fingerprint = test_fingerprint();
  const std::string sdp =
      "v=0\r\n"
      "o=- 1 1 IN IP4 127.0.0.1\r\n"
      "s=test\r\n"
      "c=IN IP4 127.0.0.1\r\n"
      "t=0 0\r\n"
      "m=audio 9 UDP/TLS/RTP/SAVPF 111 0\r\n"
      "a=mid:audio0\r\n"
      "a=setup:actpass\r\n"
      "a=fingerprint:sha-256 " + fingerprint + "\r\n";
  auto parsed = apparch::platform::parse_sdp(sdp);
  APPARCH_CHECK(parsed.ok());
  if (!parsed.ok()) return;
  APPARCH_CHECK_EQ(parsed.value().media.size(), std::size_t{1});
  const auto& media = parsed.value().media.front();
  APPARCH_CHECK_EQ(media.type, std::string("audio"));
  APPARCH_CHECK_EQ(media.port, static_cast<std::uint16_t>(9));
  APPARCH_CHECK_EQ(media.protocol, std::string("UDP/TLS/RTP/SAVPF"));
  APPARCH_CHECK_EQ(media.formats.size(), std::size_t{2});
  APPARCH_CHECK_EQ(media.mid, std::string("audio0"));
  APPARCH_CHECK(media.setup.has_value());
  if (media.setup.has_value()) {
    APPARCH_CHECK(*media.setup == SdpSetup::kActpass);
  }
  APPARCH_CHECK(media.fingerprint.has_value());
  if (media.fingerprint.has_value()) {
    APPARCH_CHECK_EQ(media.fingerprint->algorithm, std::string("sha-256"));
    APPARCH_CHECK_EQ(media.fingerprint->value, fingerprint);
  }

  const std::string encoded = apparch::platform::encode_sdp(parsed.value());
  auto reparsed = apparch::platform::parse_sdp(encoded);
  APPARCH_CHECK(reparsed.ok());
  if (reparsed.ok()) {
    APPARCH_CHECK_EQ(reparsed.value().media.front().fingerprint->value,
                     fingerprint);
    APPARCH_CHECK(*reparsed.value().media.front().setup ==
                  SdpSetup::kActpass);
  }
}

APPARCH_TEST_CASE("SDP rejects malformed fingerprint and setup lines") {
  auto missing_version = apparch::platform::parse_sdp(
      "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n");
  APPARCH_CHECK(!missing_version.ok());

  auto short_fingerprint = apparch::platform::parse_sdp(
      "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
      "a=fingerprint:sha-256 AA:BB\r\n");
  APPARCH_CHECK(!short_fingerprint.ok());

  auto bad_setup = apparch::platform::parse_sdp(
      "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
      "a=setup:sometimes\r\n");
  APPARCH_CHECK(!bad_setup.ok());

  auto no_media = apparch::platform::parse_sdp("v=0\r\ns=test\r\n");
  APPARCH_CHECK(!no_media.ok());
}

APPARCH_TEST_CASE("DTLS-SRTP offer and answer carry local fingerprints") {
  DtlsSrtpOptions options;
  options.dtls = test_dtls_options();
  auto fingerprint =
      apparch::platform::dtls_certificate_fingerprint_sha256(options.dtls);
  APPARCH_CHECK(fingerprint.ok());
  auto offer = apparch::platform::dtls_srtp_make_offer(options);
  APPARCH_CHECK(offer.ok());
  if (!offer.ok() || !fingerprint.ok()) return;
  auto parsed_offer = apparch::platform::parse_sdp(offer.value());
  APPARCH_CHECK(parsed_offer.ok());
  if (!parsed_offer.ok()) return;
  const auto& offer_media = parsed_offer.value().media.front();
  APPARCH_CHECK(offer_media.setup.has_value());
  if (offer_media.setup.has_value()) {
    APPARCH_CHECK(*offer_media.setup == SdpSetup::kActpass);
  }
  APPARCH_CHECK(offer_media.fingerprint.has_value());
  if (offer_media.fingerprint.has_value()) {
    APPARCH_CHECK_EQ(offer_media.fingerprint->value, fingerprint.value());
  }

  auto answer = apparch::platform::dtls_srtp_make_answer(offer.value(), options);
  APPARCH_CHECK(answer.ok());
  if (!answer.ok()) return;
  auto parsed_answer = apparch::platform::parse_sdp(answer.value());
  APPARCH_CHECK(parsed_answer.ok());
  if (parsed_answer.ok()) {
    const auto& answer_media = parsed_answer.value().media.front();
    APPARCH_CHECK(answer_media.setup.has_value());
    if (answer_media.setup.has_value()) {
      APPARCH_CHECK(*answer_media.setup == SdpSetup::kActive);
    }
  }

  // The offerer is active, so the answerer must be passive.
  options.answer_setup = SdpSetup::kActive;
  auto active_offer = offer.value();
  auto parsed = apparch::platform::parse_sdp(active_offer);
  APPARCH_CHECK(parsed.ok());
  if (parsed.ok()) {
    parsed.value().media.front().setup = SdpSetup::kActive;
    active_offer = apparch::platform::encode_sdp(parsed.value());
    auto conflict =
        apparch::platform::dtls_srtp_make_answer(active_offer, options);
    APPARCH_CHECK(!conflict.ok());
  }
}

APPARCH_TEST_CASE("DTLS-SRTP handshake verifies fingerprints and derives keys") {
  if (!apparch::platform::dtls_available()) return;

  auto server_socket_result = UdpSocket::bind({"127.0.0.1", 0U});
  auto client_socket_result = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(server_socket_result.ok());
  APPARCH_CHECK(client_socket_result.ok());
  if (!server_socket_result.ok() || !client_socket_result.ok()) return;
  auto server_socket = std::move(server_socket_result).take();
  auto client_socket = std::move(client_socket_result).take();

  DtlsSrtpOptions offer_options;
  offer_options.dtls = test_dtls_options();
  auto offer = apparch::platform::dtls_srtp_make_offer(offer_options);
  APPARCH_CHECK(offer.ok());
  if (!offer.ok()) return;
  DtlsSrtpOptions answer_options = offer_options;
  auto answer =
      apparch::platform::dtls_srtp_make_answer(offer.value(), answer_options);
  APPARCH_CHECK(answer.ok());
  if (!answer.ok()) return;

  std::atomic<bool> server_ok{false};
  DtlsSrtpSession server_session;
  std::thread server([&] {
    auto negotiated = apparch::platform::dtls_srtp_handshake(
        *server_socket, Endpoint{}, offer.value(), answer.value(),
        offer_options.dtls);
    if (!negotiated.ok()) return;
    server_session = std::move(negotiated).take();
    server_ok = true;
  });

  auto negotiated = apparch::platform::dtls_srtp_handshake(
      *client_socket, Endpoint{"127.0.0.1", server_socket->port()},
      answer.value(), offer.value(), answer_options.dtls);
  APPARCH_CHECK(negotiated.ok());
  DtlsSrtpSession client_session;
  if (negotiated.ok()) {
    client_session = std::move(negotiated).take();
  }
  server.join();
  APPARCH_CHECK(server_ok.load());
  if (!server_ok.load() || !negotiated.ok()) return;

  // Offerer is passive (server), answerer is active (client).
  APPARCH_CHECK(!server_session.client);
  APPARCH_CHECK(client_session.client);
  APPARCH_CHECK(server_session.dtls.open());
  APPARCH_CHECK(client_session.dtls.open());

  // Client->server traffic uses the client write key on both ends.
  check_directional_srtp(client_session, server_session, 1U);
  // Server->client traffic uses the server write key on both ends.
  check_directional_srtp(server_session, client_session, 2U);
}

APPARCH_TEST_CASE("DTLS-SRTP rejects a peer certificate fingerprint mismatch") {
  if (!apparch::platform::dtls_available()) return;

  auto server_socket_result = UdpSocket::bind({"127.0.0.1", 0U});
  auto client_socket_result = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(server_socket_result.ok());
  APPARCH_CHECK(client_socket_result.ok());
  if (!server_socket_result.ok() || !client_socket_result.ok()) return;
  auto server_socket = std::move(server_socket_result).take();
  auto client_socket = std::move(client_socket_result).take();

  DtlsSrtpOptions options;
  options.dtls = test_dtls_options();
  auto offer = apparch::platform::dtls_srtp_make_offer(options);
  APPARCH_CHECK(offer.ok());
  if (!offer.ok()) return;
  auto answer =
      apparch::platform::dtls_srtp_make_answer(offer.value(), options);
  APPARCH_CHECK(answer.ok());
  if (!answer.ok()) return;
  const std::string wrong_offer = mutate_fingerprint(offer.value());
  APPARCH_CHECK(wrong_offer != offer.value());

  std::atomic<bool> server_done{false};
  std::thread server([&] {
    (void)apparch::platform::dtls_srtp_handshake(
        *server_socket, Endpoint{}, offer.value(), answer.value(),
        options.dtls);
    server_done = true;
  });

  auto negotiated = apparch::platform::dtls_srtp_handshake(
      *client_socket, Endpoint{"127.0.0.1", server_socket->port()},
      answer.value(), wrong_offer, options.dtls);
  APPARCH_CHECK(!negotiated.ok());
  server.join();
  APPARCH_CHECK(server_done.load());
}

APPARCH_TEST_CASE("DTLS-SRTP rejects ambiguous actpass roles") {
  if (!apparch::platform::dtls_available()) return;
  auto socket_result = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(socket_result.ok());
  if (!socket_result.ok()) return;
  auto socket = std::move(socket_result).take();
  DtlsSrtpOptions options;
  options.dtls = test_dtls_options();
  auto offer = apparch::platform::dtls_srtp_make_offer(options);
  APPARCH_CHECK(offer.ok());
  if (!offer.ok()) return;
  auto negotiated = apparch::platform::dtls_srtp_handshake(
      *socket, Endpoint{"127.0.0.1", 1}, offer.value(), offer.value(),
      options.dtls);
  APPARCH_CHECK(!negotiated.ok());
}
