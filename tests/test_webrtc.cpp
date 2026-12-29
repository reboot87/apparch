// End-to-end WebRTC (ICE + DTLS-SRTP + SRTP/SRTCP + BUNDLE SDP) tests.
#include "support/test_helpers.hpp"
#include "support/tls_fixture.hpp"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "foundation/text/checksum.hpp"
#include "platform/dtls.hpp"
#include "platform/dtls_srtp.hpp"
#include "platform/ice.hpp"
#include "platform/rtp.hpp"
#include "platform/sdp.hpp"
#include "platform/socket.hpp"
#include "platform/srtp.hpp"
#include "platform/webrtc.hpp"

namespace {

using namespace apparch::platform;
using apparch::foundation::ErrorCode;

DtlsOptions test_webrtc_dtls_options() {
  DtlsOptions options;
  options.verify_peer = false;
  options.certificate_pem = apparch::test_support::kTlsTestCertificate;
  options.private_key_pem = apparch::test_support::kTlsTestPrivateKey;
  options.handshake_timeout_ms = 4000;
  return options;
}

WebRtcMediaSection audio_section() {
  WebRtcMediaSection section;
  section.mid = "0";
  section.type = "audio";
  section.codecs = {{111, "opus", 48000U, 2}, {0, "PCMU", 8000U, 0}};
  section.fmtp = {"111 minptime=10;useinbandfec=1"};
  section.rtcp_fb = {"111 nack"};
  return section;
}

WebRtcMediaSection video_section() {
  WebRtcMediaSection section;
  section.mid = "1";
  section.type = "video";
  section.codecs = {{96, "H264", 90000U, 0}};
  section.fmtp = {"96 profile-level-id=42e01f"};
  section.rtcp_fb = {"96 nack", "96 pli"};
  return section;
}

IceCredentials test_ice_creds() {
  IceCredentials credentials;
  credentials.local_ufrag = "localUfrag";
  credentials.local_password = "localPassword123456";
  credentials.remote_ufrag = "remoteUfrag";
  credentials.remote_password = "remotePassword12345";
  return credentials;
}

bool connect_webrtc_pair(WebRtcSession& offerer, WebRtcSession& answerer) {
  std::atomic<bool> server_ok{false};
  std::thread server_thread([&] {
    auto connected = answerer.connect();
    server_ok.store(connected.ok());
  });
  auto client_connected = offerer.connect();
  server_thread.join();
  return client_connected.ok() && server_ok.load();
}

bool connect_webrtc_pair_with_sdp(WebRtcSession& offerer,
                                  WebRtcSession& answerer,
                                  std::string* offer_out = nullptr,
                                  std::string* answer_out = nullptr) {
  WebRtcSdpOptions offer_opts;
  offer_opts.dtls = test_webrtc_dtls_options();
  offer_opts.local_candidates.clear();
  auto offer = offerer.create_offer({audio_section(), video_section()},
                                    offer_opts);
  if (!offer.ok()) return false;

  WebRtcSdpOptions answer_opts;
  answer_opts.dtls = test_webrtc_dtls_options();
  auto answer = answerer.create_answer(offer.value(),
                                       {audio_section(), video_section()},
                                       answer_opts);
  if (!answer.ok()) return false;

  auto remote_set = offerer.set_remote_description(answer.value());
  if (!remote_set.ok()) return false;
  if (offer_out != nullptr) *offer_out = offer.value();
  if (answer_out != nullptr) *answer_out = answer.value();
  return connect_webrtc_pair(offerer, answerer);
}

std::optional<WebRtcInboundPacket> receive_until(
    WebRtcSession& session, WebRtcInboundType type, int timeout_ms) {
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(timeout_ms);
  while (std::chrono::steady_clock::now() < deadline) {
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                               deadline - std::chrono::steady_clock::now())
                               .count();
    auto packet = session.receive(static_cast<int>(remaining > 0 ? remaining : 1));
    if (!packet.ok()) return std::nullopt;
    if (packet.value().has_value() && packet.value()->type == type) {
      return std::move(packet.value());
    }
  }
  return std::nullopt;
}

}  // namespace

APPARCH_TEST_CASE("ICE packet helpers build, verify and answer STUN without socket I/O") {
  IceCredentials creds = test_ice_creds();
  IceCheckOptions options;
  options.controlling = true;
  options.use_candidate = true;
  options.tie_breaker = 1234567U;

  std::array<std::uint8_t, 12> txid{};
  auto request = ice_build_binding_request_packet(2130706431U, creds, options,
                                                  &txid);
  APPARCH_CHECK(request.ok());
  if (!request.ok()) return;
  APPARCH_CHECK(ice_is_stun(request.value()));
  const std::array<std::uint8_t, 12> zero_txid{};
  APPARCH_CHECK(txid != zero_txid);

  IceCredentials peer_creds;
  peer_creds.local_ufrag = creds.remote_ufrag;
  peer_creds.local_password = creds.remote_password;
  peer_creds.remote_ufrag = creds.local_ufrag;
  peer_creds.remote_password = creds.local_password;

  const Endpoint observed{"127.0.0.1", 45678U};
  auto processed = ice_process_binding_datagram(request.value(), observed,
                                                peer_creds, false, 99999U);
  APPARCH_CHECK(processed.ok() && processed.value().has_value());
  if (!processed.ok() || !processed.value().has_value()) return;
  APPARCH_CHECK(processed.value()->inbound.use_candidate);
  APPARCH_CHECK_EQ(processed.value()->inbound.from.port, observed.port);
  APPARCH_CHECK(ice_is_stun(processed.value()->reply));

  auto classified = ice_classify_binding_response_packet(
      processed.value()->reply, observed, observed, txid, creds);
  APPARCH_CHECK(classified.ok() && classified.value().has_value());
  if (classified.ok() && classified.value().has_value()) {
    APPARCH_CHECK(classified.value()->succeeded);
    APPARCH_CHECK_EQ(classified.value()->mapped.port, observed.port);
  }

  // Wrong password or non-STUN datagrams are ignored with no reply.
  IceCredentials wrong_creds = peer_creds;
  wrong_creds.local_password = "wrong-password-0000";
  auto rejected = ice_process_binding_datagram(request.value(), observed,
                                               wrong_creds, false, 1U);
  APPARCH_CHECK(rejected.ok() && !rejected.value().has_value());
  APPARCH_CHECK(!ice_is_stun(std::string_view("\x80\x60\x00\x01", 4U)));
}

APPARCH_TEST_CASE("IceAgent controlled side nominates on USE-CANDIDATE and re-answers") {
  auto server_sock = UdpSocket::bind({"127.0.0.1", 0U});
  auto peer_sock = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(server_sock.ok() && peer_sock.ok());
  if (!server_sock.ok() || !peer_sock.ok()) return;
  auto server_socket = std::move(server_sock).take();
  auto peer_socket = std::move(peer_sock).take();

  IceCandidate local;
  local.type = IceCandidateType::kHost;
  local.foundation = "1";
  local.endpoint = {"127.0.0.1", server_socket->port()};
  local.base = local.endpoint;
  local.priority = ice_candidate_priority(IceCandidateType::kHost, 65535U, 1);
  IceCandidate remote = local;
  remote.endpoint = {"127.0.0.1", peer_socket->port()};

  IceCredentials creds;
  creds.local_ufrag = "lufrag";
  creds.local_password = "local-password-123456";
  creds.remote_ufrag = "rufrag";
  creds.remote_password = "remote-password-12345";
  IceCredentials peer_creds;
  peer_creds.local_ufrag = creds.remote_ufrag;
  peer_creds.local_password = creds.remote_password;
  peer_creds.remote_ufrag = creds.local_ufrag;
  peer_creds.remote_password = creds.local_password;

  auto agent = IceAgent::create({local}, {remote}, creds, false, 1000);
  APPARCH_CHECK(agent.ok());
  if (!agent.ok()) return;

  IceCheckOptions check_options;
  check_options.controlling = true;
  check_options.use_candidate = true;
  check_options.timeout_ms = 2000;

  std::atomic<bool> agent_ok{false};
  std::thread responder([&] {
    auto first = agent.value().handle_inbound(*server_socket, 2000);
    auto second = agent.value().handle_inbound(*server_socket, 2000);
    agent_ok.store(first.ok() && second.ok());
  });

  auto c1 = ice_connectivity_check(*peer_socket, local.endpoint,
                                   remote.priority, peer_creds, check_options);
  auto c2 = ice_connectivity_check(*peer_socket, local.endpoint,
                                   remote.priority, peer_creds, check_options);
  responder.join();

  APPARCH_CHECK(c1.ok() && c1.value().succeeded);
  APPARCH_CHECK(c2.ok() && c2.value().succeeded);
  APPARCH_CHECK(agent_ok.load());
  APPARCH_CHECK(!agent.value().controlling());
  APPARCH_CHECK(agent.value().selected().has_value());
  if (agent.value().selected().has_value()) {
    APPARCH_CHECK(agent.value().selected()->nominated);
  }
}

APPARCH_TEST_CASE("WebRTC SDP offer/answer negotiates codecs, BUNDLE and rejections") {
  WebRtcSdpOptions offer_opts;
  offer_opts.dtls = test_webrtc_dtls_options();
  offer_opts.connection_address = "127.0.0.1";
  offer_opts.port = 9U;
  IceCandidate candidate;
  candidate.type = IceCandidateType::kHost;
  candidate.foundation = "host1";
  candidate.endpoint = {"127.0.0.1", 40000U};
  candidate.base = candidate.endpoint;
  candidate.priority = ice_candidate_priority(IceCandidateType::kHost, 65535U, 1);
  offer_opts.local_candidates = {candidate};

  auto offer = webrtc_make_offer({audio_section(), video_section()}, offer_opts);
  APPARCH_CHECK(offer.ok());
  if (!offer.ok()) return;
  auto parsed_offer = parse_sdp(offer.value());
  APPARCH_CHECK(parsed_offer.ok());
  if (!parsed_offer.ok()) return;
  APPARCH_CHECK_EQ(parsed_offer.value().bundle.size(), std::size_t{2});
  APPARCH_CHECK_EQ(parsed_offer.value().media.size(), std::size_t{2});
  APPARCH_CHECK_EQ(parsed_offer.value().media[0].ice_ufrag.size(),
                   std::size_t{8});
  APPARCH_CHECK_EQ(parsed_offer.value().media[0].ice_pwd.size(),
                   std::size_t{24});
  APPARCH_CHECK_EQ(parsed_offer.value().media[0].candidates.size(),
                   std::size_t{1});
  APPARCH_CHECK_EQ(parsed_offer.value().media[1].rtcp_fb.size(),
                   std::size_t{2});

  // Answerer accepts audio with a subset of codecs, and offers VP8-only for
  // video -> video m= line is rejected with port=0 and excluded from BUNDLE.
  WebRtcMediaSection answer_audio = audio_section();
  answer_audio.codecs = {{111, "opus", 48000U, 2}};
  answer_audio.formats = {"111"};
  WebRtcMediaSection answer_video = video_section();
  answer_video.codecs = {{98, "VP8", 90000U, 0}};
  answer_video.formats = {"98"};
  WebRtcSdpOptions answer_opts = offer_opts;
  answer_opts.port = 41000U;
  answer_opts.answer_setup = SdpSetup::kPassive;
  answer_opts.ice_ufrag.clear();
  answer_opts.ice_password.clear();

  auto answer = webrtc_make_answer(offer.value(),
                                   {answer_audio, answer_video}, answer_opts);
  APPARCH_CHECK(answer.ok());
  if (!answer.ok()) return;
  auto parsed_answer = parse_sdp(answer.value());
  APPARCH_CHECK(parsed_answer.ok());
  if (!parsed_answer.ok()) return;
  APPARCH_CHECK_EQ(parsed_answer.value().media.size(), std::size_t{2});
  APPARCH_CHECK_EQ(parsed_answer.value().media[0].port,
                   static_cast<std::uint16_t>(41000U));
  APPARCH_CHECK(parsed_answer.value().media[0].setup.has_value() &&
                *parsed_answer.value().media[0].setup == SdpSetup::kPassive);
  APPARCH_CHECK(parsed_answer.value().media[0].rtcp_mux);
  APPARCH_CHECK_EQ(parsed_answer.value().media[1].port,
                   static_cast<std::uint16_t>(0U));
  APPARCH_CHECK_EQ(parsed_answer.value().bundle.size(), std::size_t{1});
  APPARCH_CHECK_EQ(parsed_answer.value().bundle[0], std::string("0"));

  // Both perspectives select the same PT and mid.
  auto from_offerer = webrtc_negotiated_media(offer.value(), answer.value());
  auto from_answerer = webrtc_negotiated_media(answer.value(), offer.value());
  APPARCH_CHECK(from_offerer.ok() && from_answerer.ok());
  if (from_offerer.ok() && from_answerer.ok()) {
    APPARCH_CHECK_EQ(from_offerer.value().size(), std::size_t{1});
    APPARCH_CHECK_EQ(from_offerer.value().size(), from_answerer.value().size());
    APPARCH_CHECK_EQ(from_offerer.value()[0].mid, std::string("0"));
    APPARCH_CHECK_EQ(from_offerer.value()[0].payload_type, 111);
    APPARCH_CHECK_EQ(from_offerer.value()[0].payload_type,
                     from_answerer.value()[0].payload_type);
    APPARCH_CHECK(from_offerer.value()[0].bundled);
  }

  auto reuse = webrtc_can_reuse_transport(offer.value(), answer.value(),
                                         offer.value(), answer.value());
  APPARCH_CHECK(reuse.ok() && reuse.value());

  auto altered = parsed_answer.value();
  altered.media[0].ice_pwd = "different-password-000";
  auto no_reuse = webrtc_can_reuse_transport(
      offer.value(), answer.value(), offer.value(), encode_sdp(altered));
  APPARCH_CHECK(no_reuse.ok() && !no_reuse.value());
}

APPARCH_TEST_CASE("WebRTC SDP rejects malformed sections and setup roles") {
  WebRtcSdpOptions options;
  options.dtls = test_webrtc_dtls_options();
  APPARCH_CHECK(!webrtc_make_offer({}, options).ok());

  WebRtcMediaSection duplicate = audio_section();
  APPARCH_CHECK(!webrtc_make_offer({audio_section(), duplicate}, options).ok());

  WebRtcMediaSection bad_pt = audio_section();
  bad_pt.codecs = {{300, "opus", 48000U, 2}};
  APPARCH_CHECK(!webrtc_make_offer({bad_pt}, options).ok());

  WebRtcSdpOptions bad_answer_opts = options;
  bad_answer_opts.answer_setup = SdpSetup::kActpass;
  auto offer = webrtc_make_offer({audio_section()}, options);
  APPARCH_CHECK(offer.ok());
  if (offer.ok()) {
    APPARCH_CHECK(!webrtc_make_answer(offer.value(), {audio_section()},
                                      bad_answer_opts)
                       .ok());
  }
}

APPARCH_TEST_CASE("RFC 8285 MID extension encodes, replaces and validates items") {
  RtpPacket packet;
  packet.ssrc = 42U;
  packet.payload = "data";
  APPARCH_CHECK(rtp_set_mid_extension(packet, 1U, "audio0").ok());
  // Append a non-MID extension item of id 2 and length 2.
  packet.extension.push_back(static_cast<char>(0x22));
  packet.extension.push_back('x');
  packet.extension.push_back('y');
  // Replace the MID: old item must not shadow the new value.
  APPARCH_CHECK(rtp_set_mid_extension(packet, 1U, "video1").ok());

  auto wire = encode_rtp(packet);
  APPARCH_CHECK(wire.ok());
  if (!wire.ok()) return;
  auto decoded = decode_rtp(wire.value());
  APPARCH_CHECK(decoded.ok());
  if (!decoded.ok()) return;
  APPARCH_CHECK(decoded.value().has_extension);
  APPARCH_CHECK_EQ(decoded.value().extension_profile,
                   kRtpOneByteExtensionProfile);
  auto mid = rtp_mid_extension(decoded.value(), 1U);
  APPARCH_CHECK(mid.ok() && mid.value().has_value());
  if (mid.ok() && mid.value().has_value()) {
    APPARCH_CHECK_EQ(*mid.value(), std::string("video1"));
  }

  RtpPacket bad = decoded.value();
  bad.extension = std::string(1U, static_cast<char>(0x15));  // claims 5 bytes
  APPARCH_CHECK(!rtp_mid_extension(bad, 1U).ok());
  APPARCH_CHECK(!rtp_set_mid_extension(packet, 0U, "x").ok());
  APPARCH_CHECK(!rtp_set_mid_extension(packet, 15U, "x").ok());
  APPARCH_CHECK(!rtp_set_mid_extension(packet, 1U, "").ok());
  APPARCH_CHECK(!rtp_set_mid_extension(packet, 1U, "1234567890123456").ok());
}

APPARCH_TEST_CASE("WebRtcSession binds SDP and requires DTLS backend or connect") {
  WebRtcSessionOptions offerer_options;
  offerer_options.dtls = test_webrtc_dtls_options();
  offerer_options.controlling = true;
  WebRtcSessionOptions answerer_options = offerer_options;
  answerer_options.controlling = false;

  auto offerer = WebRtcSession::create(offerer_options);
  auto answerer = WebRtcSession::create(answerer_options);
  APPARCH_CHECK(offerer.ok() && answerer.ok());
  if (!offerer.ok() || !answerer.ok()) return;

  APPARCH_CHECK_EQ(offerer.value().local_ice_ufrag().size(), std::size_t{8});
  APPARCH_CHECK(offerer.value().local_port() != 0U);
  APPARCH_CHECK_EQ(offerer.value().local_candidates().front().endpoint.port,
                   offerer.value().local_port());

  std::string offer_sdp;
  std::string answer_sdp;
  const bool paired = [&]() {
    WebRtcSdpOptions sdp_options;
    sdp_options.dtls = test_webrtc_dtls_options();
    auto offer = offerer.value().create_offer({audio_section(), video_section()},
                                              sdp_options);
    if (!offer.ok()) return false;
    offer_sdp = offer.value();
    auto answer = answerer.value().create_answer(offer_sdp,
                                                 {audio_section(), video_section()},
                                                 sdp_options);
    if (!answer.ok()) return false;
    answer_sdp = answer.value();
    return offerer.value().set_remote_description(answer_sdp).ok();
  }();
  APPARCH_CHECK(paired);
  if (!paired) return;

  auto parsed_offer = parse_sdp(offer_sdp);
  APPARCH_CHECK(parsed_offer.ok());
  if (parsed_offer.ok()) {
    APPARCH_CHECK_EQ(parsed_offer.value().media[0].port,
                     offerer.value().local_port());
    APPARCH_CHECK_EQ(parsed_offer.value().media[0].candidates.front().port,
                     offerer.value().local_port());
  }

  RtpPacket packet;
  packet.ssrc = 0x1234U;
  APPARCH_CHECK(!offerer.value().send_rtp("0", packet).ok());

  if (!dtls_available()) {
    auto connected = offerer.value().connect();
    APPARCH_CHECK(!connected.ok() && connected.error().is(ErrorCode::kNotConfigured));
    APPARCH_CHECK(!offerer.value().connected());
  }
}

namespace {

bool run_dtls_pair_with_noise(DtlsSrtpSession* server_out,
                              DtlsSrtpSession* client_out) {
  if (!dtls_available()) return true;
  auto server_socket_result = UdpSocket::bind({"127.0.0.1", 0U});
  auto client_socket_result = UdpSocket::bind({"127.0.0.1", 0U});
  auto noise_socket_result = UdpSocket::bind({"127.0.0.1", 0U});
  if (!server_socket_result.ok() || !client_socket_result.ok() ||
      !noise_socket_result.ok()) {
    return false;
  }
  auto server_socket = std::move(server_socket_result).take();
  auto client_socket = std::move(client_socket_result).take();
  auto noise_socket = std::move(noise_socket_result).take();

  DtlsSrtpOptions options;
  options.dtls = test_webrtc_dtls_options();
  auto offer = dtls_srtp_make_offer(options);
  if (!offer.ok()) return false;
  DtlsSrtpOptions answer_options;
  answer_options.dtls = options.dtls;
  auto answer = dtls_srtp_make_answer(offer.value(), answer_options);
  if (!answer.ok()) return false;

  std::atomic<bool> server_ok{false};
  std::thread server_thread([&] {
    auto negotiated = dtls_srtp_handshake(
        *server_socket, Endpoint{}, offer.value(), answer.value(),
        options.dtls, {SrtpSuite::kAeadAes128Gcm});
    if (negotiated.ok()) {
      *server_out = std::move(negotiated).take();
      server_ok.store(true);
    }
  });

  // Fire non-DTLS STUN datagrams from an unrelated socket before the client
  // connects. Without DTLS BIO filtering, accept() would latch onto the noise
  // socket as its peer or feed STUN bytes into OpenSSL.
  IceCredentials noise_creds;
  noise_creds.local_ufrag = "noiseUfrag";
  noise_creds.local_password = "noisePassword1234567";
  noise_creds.remote_ufrag = "noisePeer";
  noise_creds.remote_password = "noisePeerPassword1234";
  IceCheckOptions noise_options;
  noise_options.controlling = true;
  for (int i = 0; i < 5; ++i) {
    auto packet = ice_build_binding_request_packet(12345U, noise_creds,
                                                   noise_options, nullptr);
    if (packet.ok()) {
      (*noise_socket).send_to({"127.0.0.1", (*server_socket).port()},
                              packet.value().data(), packet.value().size());
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }

  auto client_negotiated = dtls_srtp_handshake(
      *client_socket, {"127.0.0.1", (*server_socket).port()}, answer.value(),
      offer.value(), answer_options.dtls, {SrtpSuite::kAeadAes128Gcm});
  server_thread.join();
  if (!client_negotiated.ok() || !server_ok.load()) return false;
  *client_out = std::move(client_negotiated).take();
  return server_out->dtls.peer().port == (*client_socket).port();
}

}  // namespace

APPARCH_TEST_CASE("DTLS BIO skips STUN packets and non-DTLS source endpoints") {
  if (!dtls_available()) return;
  DtlsSrtpSession server_session;
  DtlsSrtpSession client_session;
  const bool ok = run_dtls_pair_with_noise(&server_session, &client_session);
  APPARCH_CHECK(ok);
}

APPARCH_TEST_CASE("WebRtcSession end-to-end ICE, DTLS-SRTP GCM, BUNDLE audio+video and RTCP") {
  if (!dtls_available()) return;

  WebRtcSessionOptions offerer_options;
  offerer_options.dtls = test_webrtc_dtls_options();
  offerer_options.controlling = true;
  offerer_options.srtp_suites = {SrtpSuite::kAeadAes128Gcm,
                                SrtpSuite::kAes128CmSha1_80};
  WebRtcSessionOptions answerer_options = offerer_options;
  answerer_options.controlling = false;

  auto offerer = WebRtcSession::create(offerer_options);
  auto answerer = WebRtcSession::create(answerer_options);
  APPARCH_CHECK(offerer.ok() && answerer.ok());
  if (!offerer.ok() || !answerer.ok()) return;

  std::string offer_sdp;
  std::string answer_sdp;
  APPARCH_CHECK(connect_webrtc_pair_with_sdp(offerer.value(), answerer.value(),
                                             &offer_sdp, &answer_sdp));
  APPARCH_CHECK(offerer.value().connected() && answerer.value().connected());
  APPARCH_CHECK(offerer.value().srtp_suite() == SrtpSuite::kAeadAes128Gcm);
  APPARCH_CHECK_EQ(offerer.value().srtp_suite(), answerer.value().srtp_suite());
  APPARCH_CHECK_EQ(offerer.value().selected_remote().port,
                   answerer.value().local_port());
  APPARCH_CHECK_EQ(answerer.value().selected_remote().port,
                   offerer.value().local_port());

  // Send video (mid "1") and audio (mid "0") multiplexed on the same socket.
  RtpPacket video;
  video.payload_type = 77U;  // stamped with negotiated PT 96 by send_rtp
  video.ssrc = 0xAAAA0001U;
  video.sequence = 10U;
  video.timestamp = 9000U;
  video.payload = "video-packet-1";
  APPARCH_CHECK(offerer.value().send_rtp("1", video).ok());

  RtpPacket audio;
  audio.payload_type = 77U;
  audio.ssrc = 0xBBBB0002U;
  audio.sequence = 20U;
  audio.timestamp = 48000U;
  audio.payload = "audio-packet-1";
  APPARCH_CHECK(offerer.value().send_rtp("0", audio).ok());

  auto first = receive_until(answerer.value(), WebRtcInboundType::kRtp, 2000);
  auto second = receive_until(answerer.value(), WebRtcInboundType::kRtp, 2000);
  APPARCH_CHECK(first.has_value() && second.has_value());
  if (first.has_value() && second.has_value()) {
    APPARCH_CHECK_EQ(first->rtp.payload, std::string("video-packet-1"));
    APPARCH_CHECK_EQ(first->mid, std::string("1"));
    APPARCH_CHECK_EQ(first->rtp.payload_type, static_cast<std::uint8_t>(96U));
    APPARCH_CHECK_EQ(second->rtp.payload, std::string("audio-packet-1"));
    APPARCH_CHECK_EQ(second->mid, std::string("0"));
    APPARCH_CHECK_EQ(second->rtp.payload_type, static_cast<std::uint8_t>(111U));
  }

  // Reverse direction audio from answerer back to offerer.
  RtpPacket back;
  back.ssrc = 0xCCCC0003U;
  back.sequence = 7U;
  back.timestamp = 960U;
  back.payload = "answerer-audio";
  APPARCH_CHECK(answerer.value().send_rtp("0", back).ok());
  auto received_back = receive_until(offerer.value(), WebRtcInboundType::kRtp,
                                     2000);
  APPARCH_CHECK(received_back.has_value());
  if (received_back.has_value()) {
    APPARCH_CHECK_EQ(received_back->mid, std::string("0"));
    APPARCH_CHECK_EQ(received_back->rtp.payload, std::string("answerer-audio"));
    APPARCH_CHECK_EQ(received_back->rtp.ssrc, 0xCCCC0003U);
  }

  // Compound RTCP over SRTCP on the same BUNDLE socket.
  RtcpPacket sr;
  sr.packet_type = kRtcpTypeSr;
  sr.ssrc = 0xAAAA0001U;
  sr.ntp_timestamp = 0x0102030405060708ULL;
  sr.rtp_timestamp = 90000U;
  sr.packet_count = 2U;
  sr.octet_count = 200U;
  RtcpSdesChunk chunk;
  chunk.ssrc = 0xAAAA0001U;
  chunk.items = {{kRtcpSdesCname, "user@apparch"}};
  RtcpPacket sdes;
  sdes.packet_type = kRtcpTypeSdes;
  sdes.sdes_chunks = {chunk};
  auto compound = encode_rtcp_compound({sr, sdes});
  APPARCH_CHECK(compound.ok());
  if (compound.ok()) {
    APPARCH_CHECK(offerer.value().send_rtcp("1", compound.value()).ok());
  }
  auto rtcp_event = receive_until(answerer.value(), WebRtcInboundType::kRtcp,
                                  2000);
  APPARCH_CHECK(rtcp_event.has_value());
  if (rtcp_event.has_value()) {
    APPARCH_CHECK_EQ(rtcp_event->rtcp.size(), std::size_t{2});
    APPARCH_CHECK_EQ(rtcp_event->rtcp[0].packet_type,
                     static_cast<std::uint8_t>(kRtcpTypeSr));
  }
}

APPARCH_TEST_CASE("WebRtcSession BUNDLE keeps per-SSRC SRTP sequence state independent") {
  if (!dtls_available()) return;

  WebRtcSessionOptions offerer_options;
  offerer_options.dtls = test_webrtc_dtls_options();
  offerer_options.controlling = true;
  offerer_options.mid_extension_id = 0U;  // exercise SSRC / PT demux
  WebRtcSessionOptions answerer_options = offerer_options;
  answerer_options.controlling = false;
  answerer_options.srtp_suites = {SrtpSuite::kAes128CmSha1_80};

  auto offerer = WebRtcSession::create(offerer_options);
  auto answerer = WebRtcSession::create(answerer_options);
  APPARCH_CHECK(offerer.ok() && answerer.ok());
  if (!offerer.ok() || !answerer.ok()) return;
  APPARCH_CHECK(connect_webrtc_pair_with_sdp(offerer.value(), answerer.value()));
  APPARCH_CHECK(offerer.value().srtp_suite() == SrtpSuite::kAes128CmSha1_80);

  APPARCH_CHECK(answerer.value().set_remote_ssrc("0", 0x55550002U).ok());
  // Two audio streams interleaved with widely separated sequence numbers:
  // sharing one SrtpContext per session would reject these as replays/rollover.
  const std::uint32_t ssrc_a = 0x55550001U;
  const std::uint32_t ssrc_b = 0x55550002U;
  for (std::uint16_t step = 0U; step < 4U; ++step) {
    RtpPacket a;
    a.ssrc = ssrc_a;
    a.sequence = static_cast<std::uint16_t>(100U + step);
    a.timestamp = 48000U * (step + 1U);
    a.payload = "stream-a-" + std::to_string(step);
    APPARCH_CHECK(offerer.value().send_rtp("0", a).ok());

    RtpPacket b;
    b.ssrc = ssrc_b;
    b.sequence = static_cast<std::uint16_t>(60000U + step);
    b.timestamp = 48000U * (step + 1U);
    b.payload = "stream-b-" + std::to_string(step);
    APPARCH_CHECK(offerer.value().send_rtp("0", b).ok());
  }

  int count_a = 0;
  int count_b = 0;
  for (int i = 0; i < 8; ++i) {
    auto got = receive_until(answerer.value(), WebRtcInboundType::kRtp, 2000);
    APPARCH_CHECK(got.has_value());
    if (!got.has_value()) return;
    APPARCH_CHECK_EQ(got->mid, std::string("0"));
    if (got->rtp.ssrc == ssrc_a) {
      ++count_a;
      APPARCH_CHECK_EQ(got->rtp.sequence, static_cast<std::uint16_t>(100 + count_a - 1));
    } else if (got->rtp.ssrc == ssrc_b) {
      ++count_b;
      APPARCH_CHECK_EQ(got->rtp.sequence,
                       static_cast<std::uint16_t>(60000 + count_b - 1));
    } else {
      APPARCH_CHECK(got->rtp.ssrc == ssrc_a || got->rtp.ssrc == ssrc_b);
    }
  }
  APPARCH_CHECK_EQ(count_a, 4);
  APPARCH_CHECK_EQ(count_b, 4);
}

APPARCH_TEST_CASE("WebRtcSession renegotiates media codecs in place and rejects ICE change") {
  if (!dtls_available()) return;

  WebRtcSessionOptions offerer_options;
  offerer_options.dtls = test_webrtc_dtls_options();
  offerer_options.controlling = true;
  WebRtcSessionOptions answerer_options = offerer_options;
  answerer_options.controlling = false;

  auto offerer = WebRtcSession::create(offerer_options);
  auto answerer = WebRtcSession::create(answerer_options);
  APPARCH_CHECK(offerer.ok() && answerer.ok());
  if (!offerer.ok() || !answerer.ok()) return;
  std::string old_offer;
  std::string old_answer;
  APPARCH_CHECK(connect_webrtc_pair_with_sdp(offerer.value(), answerer.value(),
                                             &old_offer, &old_answer));
  auto old_offer_parsed = parse_sdp(old_offer);
  auto old_answer_parsed = parse_sdp(old_answer);
  APPARCH_CHECK(old_offer_parsed.ok() && old_answer_parsed.ok());
  if (!old_offer_parsed.ok() || !old_answer_parsed.ok()) return;

  // New offer switches audio codec to PCMU (PT 0) only. Offerer stays DTLS
  // passive/server (it was offer with actpass answered by active).
  WebRtcMediaSection pcmu_audio;
  pcmu_audio.mid = "0";
  pcmu_audio.type = "audio";
  pcmu_audio.codecs = {{0, "PCMU", 8000U, 0}};

  WebRtcSdpOptions new_offer_opts;
  new_offer_opts.dtls = test_webrtc_dtls_options();
  new_offer_opts.offer_setup = SdpSetup::kPassive;
  new_offer_opts.ice_ufrag = old_offer_parsed.value().media[0].ice_ufrag;
  new_offer_opts.ice_password = old_offer_parsed.value().media[0].ice_pwd;
  new_offer_opts.local_candidates = offerer.value().local_candidates();
  new_offer_opts.port = offerer.value().local_port();
  auto new_offer = webrtc_make_offer({pcmu_audio}, new_offer_opts);
  APPARCH_CHECK(new_offer.ok());
  if (!new_offer.ok()) return;

  WebRtcSdpOptions new_answer_opts = new_offer_opts;
  new_answer_opts.answer_setup = SdpSetup::kActive;
  new_answer_opts.ice_ufrag = old_answer_parsed.value().media[0].ice_ufrag;
  new_answer_opts.ice_password = old_answer_parsed.value().media[0].ice_pwd;
  new_answer_opts.local_candidates = answerer.value().local_candidates();
  new_answer_opts.port = answerer.value().local_port();
  auto new_answer = webrtc_make_answer(new_offer.value(), {pcmu_audio},
                                       new_answer_opts);
  APPARCH_CHECK(new_answer.ok());
  if (!new_answer.ok()) return;

  APPARCH_CHECK(offerer.value().renegotiate(new_offer.value(), new_answer.value()).ok());
  APPARCH_CHECK(answerer.value().renegotiate(new_answer.value(), new_offer.value()).ok());

  RtpPacket packet;
  packet.ssrc = 0x33334444U;
  packet.sequence = 1U;
  packet.timestamp = 160U;
  packet.payload = "pcmu-after-renegotiate";
  APPARCH_CHECK(offerer.value().send_rtp("0", packet).ok());
  auto got = receive_until(answerer.value(), WebRtcInboundType::kRtp, 2000);
  APPARCH_CHECK(got.has_value());
  if (got.has_value()) {
    APPARCH_CHECK_EQ(got->rtp.payload_type, static_cast<std::uint8_t>(0U));
    APPARCH_CHECK_EQ(got->rtp.payload, std::string("pcmu-after-renegotiate"));
  }

  // ICE credential change requires a fresh transport and is refused here.
  auto changed = parse_sdp(new_answer.value());
  APPARCH_CHECK(changed.ok());
  if (changed.ok()) {
    changed.value().media[0].ice_pwd = "brand-new-password-999";
    auto bad_local = webrtc_make_offer({pcmu_audio}, new_offer_opts);
    APPARCH_CHECK(bad_local.ok());
    if (bad_local.ok()) {
      auto rejected = offerer.value().renegotiate(bad_local.value(),
                                                 encode_sdp(changed.value()));
      APPARCH_CHECK(!rejected.ok());
      if (!rejected.ok()) {
        APPARCH_CHECK(rejected.error().is(ErrorCode::kInvalidState));
      }
    }
  }
}

APPARCH_TEST_CASE("WebRtcSession rejects a mismatched remote DTLS fingerprint") {
  if (!dtls_available()) return;

  WebRtcSessionOptions offerer_options;
  offerer_options.dtls = test_webrtc_dtls_options();
  offerer_options.controlling = true;
  offerer_options.ice_timeout_ms = 2500;
  offerer_options.dtls.handshake_timeout_ms = 2000;
  WebRtcSessionOptions answerer_options = offerer_options;
  answerer_options.controlling = false;

  auto offerer = WebRtcSession::create(offerer_options);
  auto answerer = WebRtcSession::create(answerer_options);
  APPARCH_CHECK(offerer.ok() && answerer.ok());
  if (!offerer.ok() || !answerer.ok()) return;

  WebRtcSdpOptions offer_opts;
  offer_opts.dtls = test_webrtc_dtls_options();
  auto offer = offerer.value().create_offer({audio_section()}, offer_opts);
  APPARCH_CHECK(offer.ok());
  if (!offer.ok()) return;
  WebRtcSdpOptions answer_opts;
  answer_opts.dtls = test_webrtc_dtls_options();
  auto answer = answerer.value().create_answer(offer.value(), {audio_section()},
                                               answer_opts);
  APPARCH_CHECK(answer.ok());
  if (!answer.ok()) return;

  auto mutated = parse_sdp(answer.value());
  APPARCH_CHECK(mutated.ok());
  if (!mutated.ok()) return;
  auto& fp = mutated.value().media[0].fingerprint->value;
  fp[0] = fp[0] == 'A' ? 'B' : 'A';
  APPARCH_CHECK(offerer.value().set_remote_description(encode_sdp(mutated.value())).ok());

  std::atomic<bool> answerer_finished{false};
  std::thread server_thread([&] {
    (void)answerer.value().connect();
    answerer_finished.store(true);
  });
  auto client_connect = offerer.value().connect();
  server_thread.join();
  APPARCH_CHECK(!client_connect.ok());
  APPARCH_CHECK(answerer_finished.load());
}

APPARCH_TEST_CASE("WebRtcSession NACK triggers RTX retransmission and PLI/FIR keyframe requests") {
  if (!dtls_available()) return;

  WebRtcSessionOptions offerer_options;
  offerer_options.dtls = test_webrtc_dtls_options();
  offerer_options.controlling = true;
  offerer_options.srtp_suites = {SrtpSuite::kAeadAes128Gcm,
                                 SrtpSuite::kAes128CmSha1_80};
  offerer_options.enable_rtx = true;
  offerer_options.retransmission_cache_size = 16U;
  WebRtcSessionOptions answerer_options = offerer_options;
  answerer_options.controlling = false;

  auto offerer = WebRtcSession::create(offerer_options);
  auto answerer = WebRtcSession::create(answerer_options);
  APPARCH_CHECK(offerer.ok() && answerer.ok());
  if (!offerer.ok() || !answerer.ok()) return;
  APPARCH_CHECK(!offerer.value().send_nack("0", 1U, {1U}).ok());
  APPARCH_CHECK(offerer.value().local_rtx_ssrc("0") == 0U);

  APPARCH_CHECK(connect_webrtc_pair_with_sdp(offerer.value(), answerer.value()));
  APPARCH_CHECK(offerer.value().connected() && answerer.value().connected());

  const std::uint32_t primary_ssrc = 0xDDDD0001U;
  for (std::uint16_t seq = 10U; seq <= 12U; ++seq) {
    RtpPacket packet;
    packet.ssrc = primary_ssrc;
    packet.sequence = seq;
    packet.timestamp = 48000U + seq;
    packet.payload = "frame-" + std::to_string(seq);
    APPARCH_CHECK(offerer.value().send_rtp("0", packet).ok());
  }
  const std::uint32_t rtx_ssrc = offerer.value().local_rtx_ssrc("0");
  APPARCH_CHECK(rtx_ssrc != 0U && rtx_ssrc != primary_ssrc);
  for (int i = 0; i < 3; ++i) {
    auto received = receive_until(answerer.value(), WebRtcInboundType::kRtp, 2000);
    APPARCH_CHECK(received.has_value());
    if (received.has_value()) {
      APPARCH_CHECK(!received->retransmitted);
      APPARCH_CHECK_EQ(received->rtp.ssrc, primary_ssrc);
    }
  }

  APPARCH_CHECK(!answerer.value().set_remote_rtx_ssrc("0", primary_ssrc, 0U).ok());
  APPARCH_CHECK(answerer.value()
                    .set_remote_rtx_ssrc("0", primary_ssrc, rtx_ssrc)
                    .ok());
  APPARCH_CHECK(answerer.value().send_nack("0", primary_ssrc, {11U}).ok());

  // The offerer's receive() parses the NACK and retransmits seq 11 over RTX.
  auto nack_event = receive_until(offerer.value(), WebRtcInboundType::kRtcp, 2000);
  APPARCH_CHECK(nack_event.has_value());
  if (nack_event.has_value()) {
    APPARCH_CHECK_EQ(nack_event->rtcp.size(), std::size_t{1});
    APPARCH_CHECK_EQ(nack_event->rtcp[0].packet_type,
                     static_cast<std::uint8_t>(kRtcpTypeRtpfb));
    APPARCH_CHECK_EQ(nack_event->rtcp[0].subtype_or_fmt,
                     static_cast<std::uint8_t>(kRtcpFmtNack));
  }
  APPARCH_CHECK_EQ(offerer.value().retransmitted_packets(), std::uint64_t{1});

  auto recovered = receive_until(answerer.value(), WebRtcInboundType::kRtp, 2000);
  APPARCH_CHECK(recovered.has_value());
  if (recovered.has_value()) {
    APPARCH_CHECK(recovered->retransmitted);
    APPARCH_CHECK_EQ(recovered->mid, std::string("0"));
    APPARCH_CHECK_EQ(recovered->rtp.ssrc, primary_ssrc);
    APPARCH_CHECK_EQ(recovered->rtp.sequence, std::uint16_t{11});
    APPARCH_CHECK_EQ(recovered->rtp.payload, std::string("frame-11"));
  }

  APPARCH_CHECK(answerer.value().send_pli("0", primary_ssrc).ok());
  auto pli_event = receive_until(offerer.value(), WebRtcInboundType::kRtcp, 2000);
  APPARCH_CHECK(pli_event.has_value());
  if (pli_event.has_value()) {
    APPARCH_CHECK_EQ(pli_event->rtcp[0].packet_type,
                     static_cast<std::uint8_t>(kRtcpTypePsfb));
    APPARCH_CHECK_EQ(pli_event->rtcp[0].subtype_or_fmt,
                     static_cast<std::uint8_t>(kRtcpFmtPli));
  }
  APPARCH_CHECK(offerer.value().keyframe_requested("0"));
  APPARCH_CHECK(offerer.value().keyframe_requested());
  APPARCH_CHECK(!offerer.value().keyframe_requested("1"));
  auto requests = offerer.value().take_keyframe_requests();
  APPARCH_CHECK((requests == std::vector<std::string>{"0"}));
  APPARCH_CHECK(!offerer.value().keyframe_requested());

  APPARCH_CHECK(answerer.value().send_fir("0", primary_ssrc, 4U).ok());
  auto fir_event = receive_until(offerer.value(), WebRtcInboundType::kRtcp, 2000);
  APPARCH_CHECK(fir_event.has_value());
  if (fir_event.has_value()) {
    APPARCH_CHECK_EQ(fir_event->rtcp[0].subtype_or_fmt,
                     static_cast<std::uint8_t>(kRtcpFmtFir));
    auto entries = rtcp_parse_fir_fci(fir_event->rtcp[0].fci);
    APPARCH_CHECK(entries.ok());
    if (entries.ok()) {
      APPARCH_CHECK((entries.value() ==
                     std::vector<RtcpFirEntry>{{primary_ssrc, 4U}}));
    }
  }
  APPARCH_CHECK(offerer.value().keyframe_requested("0"));
  APPARCH_CHECK(!offerer.value().send_nack("unknown", primary_ssrc, {1U}).ok());
  APPARCH_CHECK(!offerer.value().send_pli("unknown", primary_ssrc).ok());
  APPARCH_CHECK(!offerer.value().send_fir("unknown", primary_ssrc).ok());
}

namespace mini_turn_fixture {

constexpr std::array<std::uint8_t, 4> kMagic{0x21U, 0x12U, 0xA4U, 0x42U};

std::uint16_t rd_u16(const std::uint8_t* data) {
  return static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(data[0]) << 8U) | data[1]);
}

void wr_u16(std::uint8_t* data, std::uint16_t value) {
  data[0] = static_cast<std::uint8_t>(value >> 8U);
  data[1] = static_cast<std::uint8_t>(value & 0xFFU);
}

struct Attr {
  std::uint16_t type = 0U;
  std::string_view value;
};

std::vector<Attr> attrs(const std::uint8_t* data, std::size_t size) {
  std::vector<Attr> out;
  std::size_t offset = 20U;
  while (offset + 4U <= size) {
    const std::uint16_t type = rd_u16(data + offset);
    const std::size_t length = rd_u16(data + offset + 2U);
    offset += 4U;
    if (length > size - offset) break;
    out.push_back(
        {type, std::string_view(
                   reinterpret_cast<const char*>(data + offset), length)});
    offset += (length + 3U) & ~std::size_t{3U};
  }
  return out;
}

std::string_view attr_of(const std::vector<Attr>& list, std::uint16_t type) {
  for (const Attr& a : list) {
    if (a.type == type) return a.value;
  }
  return {};
}

std::vector<std::uint8_t> msg(
    std::uint16_t type, const std::array<std::uint8_t, 12>& txid) {
  std::vector<std::uint8_t> out(20U, 0U);
  wr_u16(out.data(), type);
  std::copy(kMagic.begin(), kMagic.end(), out.begin() + 4U);
  std::copy(txid.begin(), txid.end(), out.begin() + 8U);
  return out;
}

void add_attr(std::vector<std::uint8_t>* out, std::uint16_t type,
              std::string_view value) {
  const std::size_t pos = out->size();
  out->resize(pos + 4U, 0U);
  wr_u16(out->data() + pos, type);
  wr_u16(out->data() + pos + 2U, static_cast<std::uint16_t>(value.size()));
  out->insert(out->end(), value.begin(), value.end());
  while ((out->size() - pos - 4U) % 4U != 0U) out->push_back(0U);
  wr_u16(out->data() + 2U, static_cast<std::uint16_t>(out->size() - 20U));
}

void sign_msg(std::vector<std::uint8_t>* out, std::string_view key) {
  wr_u16(out->data() + 2U, static_cast<std::uint16_t>(out->size() - 20U + 24U));
  const auto mac = apparch::foundation::hmac_sha1(
      key, std::string_view(reinterpret_cast<const char*>(out->data()),
                            out->size()));
  add_attr(out, 0x0008U, std::string_view(
                            reinterpret_cast<const char*>(mac.bytes.data()),
                            mac.bytes.size()));
  wr_u16(out->data() + 2U, static_cast<std::uint16_t>(out->size() - 20U));
}

std::string key_for(std::string_view username, std::string_view realm,
                    std::string_view password) {
  std::string material(username);
  material.push_back(':');
  material.append(realm);
  material.push_back(':');
  material.append(password);
  const auto digest = apparch::foundation::md5(material);
  return std::string(reinterpret_cast<const char*>(digest.bytes.data()),
                     digest.bytes.size());
}

std::string xor_addr(const Endpoint& endpoint) {
  unsigned octets[4] = {0, 0, 0, 0};
  std::size_t pos = 0;
  for (std::size_t i = 0; i < 4; ++i) {
    unsigned value = 0;
    while (pos < endpoint.host.size() && endpoint.host[pos] >= '0' &&
           endpoint.host[pos] <= '9') {
      value = value * 10U + static_cast<unsigned>(endpoint.host[pos] - '0');
      ++pos;
    }
    octets[i] = value;
    if (pos < endpoint.host.size() && endpoint.host[pos] == '.') {
      ++pos;
    }
  }
  const unsigned a = octets[0], b = octets[1], c = octets[2], d = octets[3];
  std::string value(8U, '\0');
  value[1] = 1;
  wr_u16(reinterpret_cast<std::uint8_t*>(value.data()) + 2U,
         static_cast<std::uint16_t>(
             endpoint.port ^ (0x2112U)));
  value[4] = static_cast<char>(a ^ kMagic[0]);
  value[5] = static_cast<char>(b ^ kMagic[1]);
  value[6] = static_cast<char>(c ^ kMagic[2]);
  value[7] = static_cast<char>(d ^ kMagic[3]);
  return value;
}

bool decode_xor_addr(std::string_view value, Endpoint* out,
                     std::string* out_ip) {
  if (value.size() < 8U || static_cast<unsigned char>(value[1]) != 1U) {
    return false;
  }
  const auto* v = reinterpret_cast<const std::uint8_t*>(value.data());
  out->host = std::to_string(v[4] ^ kMagic[0]) + "." +
              std::to_string(v[5] ^ kMagic[1]) + "." +
              std::to_string(v[6] ^ kMagic[2]) + "." +
              std::to_string(v[7] ^ kMagic[3]);
  out->port = static_cast<std::uint16_t>(rd_u16(v + 2U) ^ 0x2112U);
  if (out_ip != nullptr) *out_ip = out->host;
  return true;
}

std::string ep_key(const Endpoint& ep) {
  return ep.host + ":" + std::to_string(ep.port);
}

// Multi-allocation mini TURN server on loopback. Supports long-term Allocate,
// Refresh, CreatePermission, ChannelBind, Send Indication, ChannelData from
// clients, and Data Indication / ChannelData delivery back to clients.
class Server {
 public:
  Server(std::string_view username, std::string_view password)
      : username_(username),
        realm_("apparch.test"),
        nonce_("wrtcnonce"),
        key_(key_for(username, realm_, password)) {
    server_ = UdpSocket::bind({"127.0.0.1", 0U}).take();
    thread_ = std::thread([this] { run(); });
  }

  ~Server() {
    done_.store(true);
    if (thread_.joinable()) thread_.join();
  }

  Endpoint endpoint() const { return {"127.0.0.1", server_->port()}; }

  std::atomic<int> channel_data_from_client{0};
  std::atomic<int> channel_data_to_client{0};
  std::atomic<int> send_indications_from_client{0};
  std::atomic<int> allocations_created{0};

 private:
  struct Allocation {
    Endpoint client;
    std::unique_ptr<UdpSocket> relay;
    std::set<std::string> permitted_ips;
    std::map<std::uint16_t, Endpoint> channels;
    std::map<std::string, std::uint16_t> peer_channels;
  };

  void send_stun(const Endpoint& to, const std::vector<std::uint8_t>& frame) {
    (void)server_->send_to(to, frame.data(), frame.size());
  }

  void handle_server_datagram(const std::uint8_t* data, std::size_t size,
                              const Endpoint& from) {
    if (size < 4U) return;
    const std::uint16_t type = rd_u16(data);
    if (type >= 0x4000U && type <= 0x4FFFU) {
      const std::size_t dlen = rd_u16(data + 2U);
      auto it = allocs_.find(ep_key(from));
      if (it == allocs_.end() || 4U + dlen > size) return;
      const auto ch_it = it->second.channels.find(type);
      if (ch_it == it->second.channels.end()) return;
      channel_data_from_client.fetch_add(1);
      (void)it->second.relay->send_to(
          ch_it->second,
          reinterpret_cast<const char*>(data + 4U), dlen);
      return;
    }
    if (size < 20U || type == 0x0017U) return;
    if (std::memcmp(data + 4U, kMagic.data(), kMagic.size()) != 0) return;
    std::array<std::uint8_t, 12> txid{};
    std::copy(data + 8U, data + 20U, txid.begin());
    const auto list = attrs(data, size);

    if (type == 0x0003U) {  // Allocate
      std::vector<std::uint8_t> resp;
      bool has_integrity = false;
      for (const Attr& a : list) {
        if (a.type == 0x0008U) has_integrity = true;
      }
      if (!has_integrity) {
        resp = msg(0x0113U, txid);
        std::string code(4U, '\0');
        code[2] = 4;
        code[3] = 1;
        add_attr(&resp, 0x0009U, code);
        add_attr(&resp, 0x0014U, realm_);
        add_attr(&resp, 0x0015U, nonce_);
        send_stun(from, resp);
        return;
      }
      Allocation alloc;
      alloc.client = from;
      alloc.relay = UdpSocket::bind({"127.0.0.1", 0U}).take();
      const Endpoint relayed = {"127.0.0.1", alloc.relay->port()};
      allocs_[ep_key(from)] = std::move(alloc);
      allocations_created.fetch_add(1);
      resp = msg(0x0103U, txid);
      add_attr(&resp, 0x0016U, xor_addr(relayed));
      std::string lifetime(4U, '\0');
      lifetime[2] = 0x02;
      lifetime[3] = 0x58;
      add_attr(&resp, 0x000DU, lifetime);
      add_attr(&resp, 0x0014U, realm_);
      add_attr(&resp, 0x0015U, nonce_);
      sign_msg(&resp, key_);
      send_stun(from, resp);
      return;
    }

    auto it = allocs_.find(ep_key(from));
    if (it == allocs_.end()) return;
    Allocation& alloc = it->second;

    if (type == 0x0008U) {  // CreatePermission
      Endpoint peer;
      std::string ip;
      if (decode_xor_addr(attr_of(list, 0x0012U), &peer, &ip)) {
        alloc.permitted_ips.insert(ip);
      }
      auto resp = msg(0x0108U, txid);
      sign_msg(&resp, key_);
      send_stun(from, resp);
    } else if (type == 0x0009U) {  // ChannelBind
      Endpoint peer;
      std::string ip;
      const std::string_view ch_attr = attr_of(list, 0x000CU);
      if (decode_xor_addr(attr_of(list, 0x0012U), &peer, &ip) &&
          ch_attr.size() >= 2U) {
        const std::uint16_t ch = rd_u16(
            reinterpret_cast<const std::uint8_t*>(ch_attr.data()));
        alloc.permitted_ips.insert(ip);
        alloc.channels[ch] = peer;
        alloc.peer_channels[peer.host + ":" +
                            std::to_string(peer.port)] = ch;
      }
      auto resp = msg(0x0109U, txid);
      sign_msg(&resp, key_);
      send_stun(from, resp);
    } else if (type == 0x0004U) {  // Refresh
      auto resp = msg(0x0104U, txid);
      std::string lifetime(4U, '\0');
      lifetime[2] = 0x02;
      lifetime[3] = 0x58;
      add_attr(&resp, 0x000DU, lifetime);
      sign_msg(&resp, key_);
      send_stun(from, resp);
    } else if (type == 0x0016U) {  // Send Indication
      Endpoint peer;
      std::string ip;
      if (decode_xor_addr(attr_of(list, 0x0012U), &peer, &ip) &&
          alloc.permitted_ips.count(ip) != 0U) {
        send_indications_from_client.fetch_add(1);
        const std::string_view payload = attr_of(list, 0x0013U);
        (void)alloc.relay->send_to(peer, payload.data(), payload.size());
      }
    }
  }

  void run() {
    while (!done_.load()) {
      std::array<char, 65536> buffer{};
      Endpoint from;
      const IoResult received =
          server_->receive_from(buffer.data(), buffer.size(), 5, &from);
      if (received.status == IoStatus::kOk && received.bytes >= 4U) {
        handle_server_datagram(
            reinterpret_cast<const std::uint8_t*>(buffer.data()),
            received.bytes, from);
      }

      // Forward peer datagrams from each allocation's relayed socket back to
      // that allocation's TURN client (ChannelData when bound, else Data
      // Indication).
      for (auto& entry : allocs_) {
        Allocation& alloc = entry.second;
        for (int k = 0; k < 8; ++k) {
          Endpoint peer_from;
          const IoResult r = alloc.relay->receive_from(
              buffer.data(), buffer.size(), 0, &peer_from);
          if (r.status != IoStatus::kOk || r.bytes == 0U) break;
          const std::string_view payload(buffer.data(), r.bytes);
          const std::string pkey = peer_from.host + ":" +
                                   std::to_string(peer_from.port);
          const auto pc = alloc.peer_channels.find(pkey);
          if (pc != alloc.peer_channels.end()) {
            std::vector<std::uint8_t> cd;
            cd.reserve(4U + payload.size());
            cd.push_back(static_cast<std::uint8_t>(pc->second >> 8U));
            cd.push_back(static_cast<std::uint8_t>(pc->second & 0xFFU));
            cd.push_back(0U);
            cd.push_back(0U);
            wr_u16(cd.data() + 2U,
                   static_cast<std::uint16_t>(payload.size()));
            cd.insert(cd.end(), payload.begin(), payload.end());
            send_stun(alloc.client, cd);
            channel_data_to_client.fetch_add(1);
          } else {
            auto ind = msg(0x0017U, std::array<std::uint8_t, 12>{});
            add_attr(&ind, 0x0012U, xor_addr(peer_from));
            add_attr(&ind, 0x0013U, payload);
            send_stun(alloc.client, ind);
          }
        }
      }
    }
  }

  std::string username_;
  std::string realm_;
  std::string nonce_;
  std::string key_;
  std::unique_ptr<UdpSocket> server_;
  std::map<std::string, Allocation> allocs_;
  std::atomic<bool> done_{false};
  std::thread thread_;
};

}  // namespace mini_turn_fixture

namespace {

TurnOptions mini_turn_client_options() {
  TurnOptions options;
  options.username = "turnuser";
  options.password = "turnpass";
  options.timeout_ms = 4000;  // align with the WebRtcSession ICE timeout
  options.auto_refresh_margin_seconds = 60;
  return options;
}

}  // namespace

APPARCH_TEST_CASE("WebRtcSession TURN relay pair runs ICE, DTLS-SRTP GCM, SRTP and RTCP over ChannelData") {
  if (!dtls_available()) return;

  mini_turn_fixture::Server turn_server("turnuser", "turnpass");
  const Endpoint server_ep = turn_server.endpoint();

  // Offerer uses owned TURN settings in WebRtcSessionOptions.
  WebRtcSessionOptions offerer_opts;
  offerer_opts.dtls = test_webrtc_dtls_options();
  offerer_opts.controlling = true;
  offerer_opts.ice_timeout_ms = 4000;
  offerer_opts.ice_rto_ms = 200;
  offerer_opts.ice_ta_ms = 10;
  offerer_opts.relay_only = true;
  offerer_opts.turn_server = server_ep;
  offerer_opts.turn_options = mini_turn_client_options();
  offerer_opts.srtp_suites = {SrtpSuite::kAeadAes128Gcm,
                              SrtpSuite::kAes128CmSha1_80};

  // Answerer attaches an externally allocated TurnSession (non-owning).
  auto ext_turn_r = TurnSession::allocate(server_ep, mini_turn_client_options());
  APPARCH_CHECK(ext_turn_r.ok());
  if (!ext_turn_r.ok()) return;
  TurnSession ext_turn = std::move(ext_turn_r).take();

  WebRtcSessionOptions answerer_opts;
  answerer_opts.dtls = test_webrtc_dtls_options();
  answerer_opts.controlling = false;
  answerer_opts.ice_timeout_ms = 4000;
  answerer_opts.ice_rto_ms = 200;
  answerer_opts.ice_ta_ms = 10;
  answerer_opts.relay_only = true;
  answerer_opts.srtp_suites = {SrtpSuite::kAeadAes128Gcm};

  auto offerer = WebRtcSession::create(offerer_opts);
  auto answerer = WebRtcSession::create(answerer_opts);
  APPARCH_CHECK(offerer.ok() && answerer.ok());
  if (!offerer.ok() || !answerer.ok()) return;
  APPARCH_CHECK(answerer.value().attach_turn_session(ext_turn).ok());
  APPARCH_CHECK(!answerer.value().selected_via_relay());

  APPARCH_CHECK_EQ(offerer.value().local_candidates().size(), 1U);
  APPARCH_CHECK_EQ(answerer.value().local_candidates().size(), 1U);
  APPARCH_CHECK(offerer.value().local_candidates()[0].type ==
                IceCandidateType::kRelay);
  WebRtcSdpOptions sdp_opts;
  sdp_opts.dtls = test_webrtc_dtls_options();
  auto offer = offerer.value().create_offer({audio_section()}, sdp_opts);
  APPARCH_CHECK(offer.ok());
  if (!offer.ok()) return;
  auto answer = answerer.value().create_answer(offer.value(), {audio_section()}, sdp_opts);
  APPARCH_CHECK(answer.ok());
  if (!answer.ok()) return;
  APPARCH_CHECK(offerer.value().set_remote_description(answer.value()).ok());

  APPARCH_CHECK(connect_webrtc_pair(offerer.value(), answerer.value()));
  APPARCH_CHECK(offerer.value().connected() && answerer.value().connected());
  APPARCH_CHECK(offerer.value().selected_via_relay());
  APPARCH_CHECK(answerer.value().selected_via_relay());
  APPARCH_CHECK(offerer.value().srtp_suite() == SrtpSuite::kAeadAes128Gcm);
  APPARCH_CHECK(answerer.value().srtp_suite() == SrtpSuite::kAeadAes128Gcm);

  // ICE checks and DTLS-SRTP already went through ChannelData on the TURN leg.
  APPARCH_CHECK(turn_server.channel_data_from_client.load() > 0);
  APPARCH_CHECK(turn_server.channel_data_to_client.load() > 0);

  RtpPacket rtp;
  rtp.ssrc = 0x11223344U;
  rtp.sequence = 42U;
  rtp.timestamp = 9600U;
  rtp.payload = "relay-srtp-payload-abcdefghijklmnop";
  APPARCH_CHECK(offerer.value().send_rtp("0", rtp).ok());
  auto got_rtp = receive_until(answerer.value(), WebRtcInboundType::kRtp, 3000);
  APPARCH_CHECK(got_rtp.has_value());
  if (got_rtp.has_value()) {
    APPARCH_CHECK_EQ(got_rtp->mid, std::string("0"));
    APPARCH_CHECK_EQ(got_rtp->rtp.payload, rtp.payload);
    APPARCH_CHECK_EQ(got_rtp->rtp.sequence, 42U);
  }

  // Reverse direction through the relay.
  RtpPacket rtp2;
  rtp2.ssrc = 0x55667788U;
  rtp2.sequence = 7U;
  rtp2.timestamp = 12345U;
  rtp2.payload = "reverse-relay-srtp-0123456789abcdef";
  APPARCH_CHECK(answerer.value().send_rtp("0", rtp2).ok());
  auto got_rtp2 = receive_until(offerer.value(), WebRtcInboundType::kRtp, 3000);
  APPARCH_CHECK(got_rtp2.has_value());
  if (got_rtp2.has_value()) {
    APPARCH_CHECK_EQ(got_rtp2->rtp.payload, rtp2.payload);
  }

  APPARCH_CHECK(answerer.value().send_pli("0", rtp.ssrc).ok());
  auto got_pli = receive_until(offerer.value(), WebRtcInboundType::kRtcp, 3000);
  APPARCH_CHECK(got_pli.has_value());
  if (got_pli.has_value()) {
    APPARCH_CHECK_EQ(got_pli->rtcp.size(), 1U);
    APPARCH_CHECK(got_pli->rtcp[0].packet_type == kRtcpTypePsfb);
    APPARCH_CHECK(got_pli->rtcp[0].subtype_or_fmt == kRtcpFmtPli);
  }

  // External STUN Binding Request sent via answerer's relay leg to offerer:
  // offerer's receive() answers it via ChannelData and skips STUN.
  IceCredentials stun_creds;
  stun_creds.local_ufrag = answerer.value().local_ice_ufrag();
  stun_creds.remote_ufrag = offerer.value().local_ice_ufrag();
  stun_creds.remote_password = offerer.value().local_ice_password();
  IceCheckOptions stun_opts;
  stun_opts.controlling = true;
  stun_opts.use_candidate = false;
  std::array<std::uint8_t, 12> stun_txid{};
  auto stun_req = ice_build_binding_request_packet(1694498815U, stun_creds,
                                                   stun_opts, &stun_txid);
  APPARCH_CHECK(stun_req.ok());
  if (!stun_req.ok()) return;
  const Endpoint answerer_relayed =
      answerer.value().local_candidates()[0].endpoint;
  const auto before_stun_cd = turn_server.channel_data_from_client.load();
  APPARCH_CHECK(ext_turn.send_channel(answerer_relayed, stun_req.value()).ok());
  auto skipped = offerer.value().receive(150);
  APPARCH_CHECK(skipped.ok() && !skipped.value().has_value());
  APPARCH_CHECK(turn_server.channel_data_from_client.load() > before_stun_cd);

  // Validation: relay_only without any TURN session rejects SDP creation.
  WebRtcSessionOptions bad_opts;
  bad_opts.relay_only = true;
  auto bad = WebRtcSession::create(bad_opts);
  APPARCH_CHECK(bad.ok());
  if (bad.ok()) {
    APPARCH_CHECK(!bad.value().create_offer({audio_section()}, sdp_opts).ok());
  }
}

APPARCH_TEST_CASE("WebRtcSession mixed TURN relay answerer with direct host offerer") {
  if (!dtls_available()) return;

  mini_turn_fixture::Server turn_server("turnuser", "turnpass");
  auto ext_turn_r = TurnSession::allocate(
      turn_server.endpoint(), mini_turn_client_options());
  APPARCH_CHECK(ext_turn_r.ok());
  if (!ext_turn_r.ok()) return;
  TurnSession ext_turn = std::move(ext_turn_r).take();

  WebRtcSessionOptions offerer_opts;
  offerer_opts.dtls = test_webrtc_dtls_options();
  offerer_opts.controlling = true;
  offerer_opts.ice_timeout_ms = 4000;
  offerer_opts.ice_rto_ms = 200;
  offerer_opts.ice_ta_ms = 10;

  WebRtcSessionOptions answerer_opts;
  answerer_opts.dtls = test_webrtc_dtls_options();
  answerer_opts.controlling = false;
  answerer_opts.ice_timeout_ms = 4000;
  answerer_opts.ice_rto_ms = 200;
  answerer_opts.ice_ta_ms = 10;
  answerer_opts.relay_only = true;

  auto offerer = WebRtcSession::create(offerer_opts);
  auto answerer = WebRtcSession::create(answerer_opts);
  APPARCH_CHECK(offerer.ok() && answerer.ok());
  if (!offerer.ok() || !answerer.ok()) return;
  APPARCH_CHECK(answerer.value().attach_turn_session(ext_turn).ok());

  WebRtcSdpOptions sdp_opts;
  sdp_opts.dtls = test_webrtc_dtls_options();
  auto offer = offerer.value().create_offer({audio_section()}, sdp_opts);
  APPARCH_CHECK(offer.ok());
  if (!offer.ok()) return;
  auto answer = answerer.value().create_answer(offer.value(), {audio_section()}, sdp_opts);
  APPARCH_CHECK(answer.ok());
  if (!answer.ok()) return;
  // Answerer SDP already contains only its relay candidate; offerer keeps its
  // host candidate and reaches that relay endpoint directly from its socket.
  APPARCH_CHECK(offerer.value().set_remote_description(answer.value()).ok());
  APPARCH_CHECK(connect_webrtc_pair(offerer.value(), answerer.value()));
  APPARCH_CHECK(offerer.value().connected());
  APPARCH_CHECK(!offerer.value().selected_via_relay());
  APPARCH_CHECK(answerer.value().selected_via_relay());
  APPARCH_CHECK(offerer.value().selected_remote().host ==
                answerer.value().local_candidates()[0].endpoint.host);
  APPARCH_CHECK_EQ(offerer.value().selected_remote().port,
                   answerer.value().local_candidates()[0].endpoint.port);

  RtpPacket rtp;
  rtp.ssrc = 0x99AABBCCU;
  rtp.sequence = 5U;
  rtp.timestamp = 5000U;
  rtp.payload = "mixed-mode-relay-leg-srtp-payload";
  APPARCH_CHECK(offerer.value().send_rtp("0", rtp).ok());
  auto got_rtp = receive_until(answerer.value(), WebRtcInboundType::kRtp, 3000);
  APPARCH_CHECK(got_rtp.has_value());
  if (got_rtp.has_value()) APPARCH_CHECK_EQ(got_rtp->rtp.payload, rtp.payload);

  RtpPacket rtp2;
  rtp2.ssrc = 0xDDEEFF00U;
  rtp2.sequence = 9U;
  rtp2.timestamp = 9000U;
  rtp2.payload = "mixed-mode-return-srtp-payload-xyz";
  APPARCH_CHECK(answerer.value().send_rtp("0", rtp2).ok());
  auto got_rtp2 = receive_until(offerer.value(), WebRtcInboundType::kRtp, 3000);
  APPARCH_CHECK(got_rtp2.has_value());
  if (got_rtp2.has_value()) APPARCH_CHECK_EQ(got_rtp2->rtp.payload, rtp2.payload);
}
