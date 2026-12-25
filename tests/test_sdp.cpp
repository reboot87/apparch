// SDP WebRTC extensions: ICE candidate/credential attributes, BUNDLE,
// rtpmap/fmtp/rtcp-fb, direction, rtcp-mux and codec negotiation.
#include "support/test_helpers.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "platform/sdp.hpp"

namespace {

using apparch::platform::SdpCodecMatch;
using apparch::platform::SdpDescription;
using apparch::platform::SdpFingerprint;
using apparch::platform::SdpIceCandidate;
using apparch::platform::SdpMediaDescription;
using apparch::platform::SdpRtpMap;
using apparch::platform::SdpSetup;
using apparch::platform::encode_sdp;
using apparch::platform::encode_sdp_candidate;
using apparch::platform::encode_sdp_rtpmap;
using apparch::platform::parse_sdp;
using apparch::platform::parse_sdp_candidate;
using apparch::platform::parse_sdp_rtpmap;
using apparch::platform::sdp_bundle_mid;
using apparch::platform::sdp_negotiate_codec;

constexpr char kFingerprintHex[] =
    "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:"
    "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA";

}  // namespace

APPARCH_TEST_CASE("SDP ICE candidate encode and parse round-trip") {
  SdpIceCandidate host;
  host.foundation = "1";
  host.component = 1U;
  host.transport = "udp";
  host.priority = 2122260223U;
  host.address = "192.0.2.10";
  host.port = 5000U;
  host.type = "host";
  const std::string wire = encode_sdp_candidate(host);
  APPARCH_CHECK_EQ(
      wire, std::string("1 1 udp 2122260223 192.0.2.10 5000 typ host"));
  auto parsed = parse_sdp_candidate(wire);
  APPARCH_CHECK(parsed.ok());
  APPARCH_CHECK_EQ(parsed.value().foundation, std::string("1"));
  APPARCH_CHECK_EQ(parsed.value().component, 1U);
  APPARCH_CHECK_EQ(parsed.value().transport, std::string("udp"));
  APPARCH_CHECK_EQ(parsed.value().priority, 2122260223U);
  APPARCH_CHECK_EQ(parsed.value().address, std::string("192.0.2.10"));
  APPARCH_CHECK_EQ(parsed.value().port, 5000U);
  APPARCH_CHECK_EQ(parsed.value().type, std::string("host"));

  SdpIceCandidate relay;
  relay.foundation = "2";
  relay.component = 2U;
  relay.transport = "tcp";
  relay.priority = 100U;
  relay.address = "2001:db8::1";
  relay.port = 6000U;
  relay.type = "relay";
  relay.related_address = "198.51.100.1";
  relay.related_port = 6001U;
  relay.tcptype = "active";
  const std::string relay_wire = encode_sdp_candidate(relay);
  APPARCH_CHECK_EQ(
      relay_wire,
      std::string("2 2 tcp 100 2001:db8::1 6000 typ relay raddr 198.51.100.1 "
                  "rport 6001 tcptype active"));
  auto relay_parsed = parse_sdp_candidate(relay_wire);
  APPARCH_CHECK(relay_parsed.ok());
  APPARCH_CHECK_EQ(relay_parsed.value().related_address,
                   std::string("198.51.100.1"));
  APPARCH_CHECK_EQ(relay_parsed.value().related_port, 6001U);
  APPARCH_CHECK_EQ(relay_parsed.value().tcptype, std::string("active"));

  APPARCH_CHECK(!parse_sdp_candidate("1 1 udp 100 192.0.2.10 5000 typ").ok());
  APPARCH_CHECK(
      !parse_sdp_candidate("1 1 icmp 100 192.0.2.10 5000 typ host").ok());
  APPARCH_CHECK(
      !parse_sdp_candidate("1 1 udp 100 192.0.2.10 70000 typ host").ok());
  APPARCH_CHECK(
      !parse_sdp_candidate("1 1 udp 100 192.0.2.10 5000 typ bogus").ok());
  APPARCH_CHECK(
      !parse_sdp_candidate("1 1 udp 100 192.0.2.10 5000 xyz host").ok());
  APPARCH_CHECK(
      !parse_sdp_candidate("1 1 udp 100 192.0.2.10 5000 typ host raddr").ok());
}

APPARCH_TEST_CASE("SDP rtpmap encode and parse round-trip") {
  SdpRtpMap opus;
  opus.payload_type = 111;
  opus.encoding = "opus";
  opus.clock_rate = 48000U;
  opus.channels = 2;
  const std::string wire = encode_sdp_rtpmap(opus);
  APPARCH_CHECK_EQ(wire, std::string("111 opus/48000/2"));
  auto parsed = parse_sdp_rtpmap(wire);
  APPARCH_CHECK(parsed.ok());
  APPARCH_CHECK_EQ(parsed.value().payload_type, 111);
  APPARCH_CHECK_EQ(parsed.value().encoding, std::string("opus"));
  APPARCH_CHECK_EQ(parsed.value().clock_rate, 48000U);
  APPARCH_CHECK_EQ(parsed.value().channels, 2);

  auto mono = parse_sdp_rtpmap("0 PCMU/8000");
  APPARCH_CHECK(mono.ok());
  APPARCH_CHECK_EQ(mono.value().encoding, std::string("PCMU"));
  APPARCH_CHECK_EQ(mono.value().clock_rate, 8000U);
  APPARCH_CHECK_EQ(mono.value().channels, 0);
  APPARCH_CHECK_EQ(encode_sdp_rtpmap(mono.value()), std::string("0 PCMU/8000"));

  APPARCH_CHECK(!parse_sdp_rtpmap("111").ok());
  APPARCH_CHECK(!parse_sdp_rtpmap("111 opus").ok());
  APPARCH_CHECK(!parse_sdp_rtpmap("111 opus/0").ok());
  APPARCH_CHECK(!parse_sdp_rtpmap("999 opus/48000").ok());
  APPARCH_CHECK(!parse_sdp_rtpmap("111 opus/48000/0").ok());
}

APPARCH_TEST_CASE("SDP WebRTC attributes parse and encode round-trip") {
  const std::string sdp =
      "v=0\r\n"
      "o=- 0 0 IN IP4 127.0.0.1\r\n"
      "s=apparch\r\n"
      "c=IN IP4 127.0.0.1\r\n"
      "t=0 0\r\n"
      "a=group:BUNDLE 0 1\r\n"
      "a=ice-ufrag:sessufrag\r\n"
      "a=ice-pwd:sesspassword\r\n"
      "m=audio 9 UDP/TLS/RTP/SAVPF 111 0\r\n"
      "c=IN IP4 0.0.0.0\r\n"
      "a=mid:0\r\n"
      "a=ice-ufrag:audufrag\r\n"
      "a=ice-pwd:audpassword\r\n"
      "a=rtcp-mux\r\n"
      "a=sendrecv\r\n"
      "a=rtpmap:111 opus/48000/2\r\n"
      "a=fmtp:111 minptime=10;useinbandfec=1\r\n"
      "a=rtcp-fb:111 transport-cc\r\n"
      "a=candidate:1 1 udp 2122260223 192.0.2.10 5000 typ host\r\n"
      "a=setup:actpass\r\n"
      "a=fingerprint:sha-256 " + std::string(kFingerprintHex) + "\r\n"
      "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
      "c=IN IP4 0.0.0.0\r\n"
      "a=mid:1\r\n"
      "a=recvonly\r\n"
      "a=rtpmap:96 VP8/90000\r\n"
      "a=candidate:2 1 udp 2122260223 192.0.2.10 5000 typ host\r\n";
  auto parsed = parse_sdp(sdp);
  APPARCH_CHECK(parsed.ok());
  const SdpDescription& description = parsed.value();
  APPARCH_CHECK_EQ(description.bundle.size(), 2U);
  APPARCH_CHECK_EQ(description.bundle[0], std::string("0"));
  APPARCH_CHECK_EQ(description.bundle[1], std::string("1"));
  APPARCH_CHECK_EQ(description.ice_ufrag, std::string("sessufrag"));
  APPARCH_CHECK_EQ(description.ice_pwd, std::string("sesspassword"));
  APPARCH_CHECK_EQ(description.media.size(), 2U);

  const SdpMediaDescription& audio = description.media[0];
  APPARCH_CHECK_EQ(audio.mid, std::string("0"));
  APPARCH_CHECK_EQ(audio.ice_ufrag, std::string("audufrag"));
  APPARCH_CHECK_EQ(audio.ice_pwd, std::string("audpassword"));
  APPARCH_CHECK(audio.rtcp_mux);
  APPARCH_CHECK_EQ(audio.direction, std::string("sendrecv"));
  APPARCH_CHECK_EQ(audio.formats.size(), 2U);
  APPARCH_CHECK_EQ(audio.rtpmaps.size(), 1U);
  APPARCH_CHECK_EQ(audio.rtpmaps[0].encoding, std::string("opus"));
  APPARCH_CHECK_EQ(audio.rtpmaps[0].channels, 2);
  APPARCH_CHECK_EQ(audio.fmtp.size(), 1U);
  APPARCH_CHECK_EQ(audio.fmtp[0],
                   std::string("111 minptime=10;useinbandfec=1"));
  APPARCH_CHECK_EQ(audio.rtcp_fb.size(), 1U);
  APPARCH_CHECK_EQ(audio.rtcp_fb[0], std::string("111 transport-cc"));
  APPARCH_CHECK_EQ(audio.candidates.size(), 1U);
  APPARCH_CHECK_EQ(audio.candidates[0].address, std::string("192.0.2.10"));
  APPARCH_CHECK(audio.setup.has_value());
  APPARCH_CHECK(*audio.setup == SdpSetup::kActpass);
  APPARCH_CHECK(audio.fingerprint.has_value());

  const SdpMediaDescription& video = description.media[1];
  APPARCH_CHECK_EQ(video.mid, std::string("1"));
  APPARCH_CHECK_EQ(video.direction, std::string("recvonly"));
  APPARCH_CHECK_EQ(video.rtpmaps.size(), 1U);
  APPARCH_CHECK_EQ(video.rtpmaps[0].encoding, std::string("VP8"));
  APPARCH_CHECK_EQ(video.rtpmaps[0].clock_rate, 90000U);
  APPARCH_CHECK_EQ(video.candidates.size(), 1U);
  APPARCH_CHECK(!video.rtcp_mux);

  const std::string encoded = encode_sdp(description);
  auto reparsed = parse_sdp(encoded);
  APPARCH_CHECK(reparsed.ok());
  const SdpDescription& round = reparsed.value();
  APPARCH_CHECK_EQ(round.bundle.size(), 2U);
  APPARCH_CHECK_EQ(round.ice_ufrag, std::string("sessufrag"));
  APPARCH_CHECK_EQ(round.media.size(), 2U);
  APPARCH_CHECK_EQ(round.media[0].rtpmaps.size(), 1U);
  APPARCH_CHECK_EQ(round.media[0].rtpmaps[0].encoding, std::string("opus"));
  APPARCH_CHECK_EQ(round.media[0].candidates.size(), 1U);
  APPARCH_CHECK(round.media[0].rtcp_mux);
  APPARCH_CHECK_EQ(round.media[1].direction, std::string("recvonly"));
  APPARCH_CHECK_EQ(round.media[1].candidates.size(), 1U);
  APPARCH_CHECK(round.media[0].fingerprint.has_value());
  APPARCH_CHECK_EQ(round.media[0].fingerprint->value,
                   std::string(kFingerprintHex));
}

APPARCH_TEST_CASE("SDP codec negotiation picks first common codec") {
  SdpMediaDescription local;
  local.formats = {"111", "0", "96"};
  local.rtpmaps.push_back({111, "opus", 48000U, 2});
  local.rtpmaps.push_back({0, "PCMU", 8000U, 0});
  local.rtpmaps.push_back({96, "VP8", 90000U, 0});

  SdpMediaDescription remote;
  remote.formats = {"0", "96", "111"};
  remote.rtpmaps.push_back({111, "OPUS", 48000U, 2});
  remote.rtpmaps.push_back({0, "pcmu", 8000U, 0});
  remote.rtpmaps.push_back({96, "vp8", 90000U, 0});

  auto match = sdp_negotiate_codec(local, remote);
  APPARCH_CHECK(match.ok());
  APPARCH_CHECK_EQ(match.value().payload_type, 111);
  APPARCH_CHECK_EQ(match.value().encoding, std::string("opus"));
  APPARCH_CHECK_EQ(match.value().clock_rate, 48000U);
  APPARCH_CHECK_EQ(match.value().channels, 2);

  // Static payload types match without rtpmap lines.
  SdpMediaDescription static_local;
  static_local.formats = {"0"};
  SdpMediaDescription static_remote;
  static_remote.formats = {"0"};
  auto static_match = sdp_negotiate_codec(static_local, static_remote);
  APPARCH_CHECK(static_match.ok());
  APPARCH_CHECK_EQ(static_match.value().payload_type, 0);
  APPARCH_CHECK_EQ(static_match.value().encoding, std::string("pcmu"));
  APPARCH_CHECK_EQ(static_match.value().clock_rate, 8000U);

  // Channels 0 (absent) and 1 are equivalent (mono).
  SdpMediaDescription mono_local;
  mono_local.formats = {"111"};
  mono_local.rtpmaps.push_back({111, "opus", 48000U, 0});
  SdpMediaDescription mono_remote;
  mono_remote.formats = {"111"};
  mono_remote.rtpmaps.push_back({111, "opus", 48000U, 1});
  auto mono_match = sdp_negotiate_codec(mono_local, mono_remote);
  APPARCH_CHECK(mono_match.ok());
  APPARCH_CHECK_EQ(mono_match.value().payload_type, 111);

  // Channel mismatch or missing payload type yields no common codec.
  SdpMediaDescription stereo_remote;
  stereo_remote.formats = {"111"};
  stereo_remote.rtpmaps.push_back({111, "opus", 48000U, 2});
  APPARCH_CHECK(!sdp_negotiate_codec(mono_local, stereo_remote).ok());
  SdpMediaDescription empty_remote;
  empty_remote.formats = {"5"};
  APPARCH_CHECK(!sdp_negotiate_codec(local, empty_remote).ok());
}

APPARCH_TEST_CASE("SDP BUNDLE validation and malformed attributes") {
  const std::string sdp =
      "v=0\r\n"
      "s=apparch\r\n"
      "a=group:BUNDLE 0 1\r\n"
      "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n"
      "a=mid:0\r\n"
      "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
      "a=mid:1\r\n";
  auto parsed = parse_sdp(sdp);
  APPARCH_CHECK(parsed.ok());
  auto bundle = sdp_bundle_mid(parsed.value());
  APPARCH_CHECK(bundle.ok());
  APPARCH_CHECK_EQ(bundle.value(), std::string("0"));

  const std::string bad_bundle =
      "v=0\r\n"
      "s=apparch\r\n"
      "a=group:BUNDLE 0 2\r\n"
      "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n"
      "a=mid:0\r\n";
  auto parsed_bad = parse_sdp(bad_bundle);
  APPARCH_CHECK(parsed_bad.ok());
  APPARCH_CHECK(!sdp_bundle_mid(parsed_bad.value()).ok());

  const std::string no_bundle =
      "v=0\r\n"
      "s=apparch\r\n"
      "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n"
      "a=mid:0\r\n";
  auto parsed_none = parse_sdp(no_bundle);
  APPARCH_CHECK(parsed_none.ok());
  APPARCH_CHECK(!sdp_bundle_mid(parsed_none.value()).ok());

  // Non-BUNDLE groups are ignored.
  const std::string ls_group =
      "v=0\r\n"
      "s=apparch\r\n"
      "a=group:LS 0\r\n"
      "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n"
      "a=mid:0\r\n";
  auto parsed_ls = parse_sdp(ls_group);
  APPARCH_CHECK(parsed_ls.ok());
  APPARCH_CHECK(parsed_ls.value().bundle.empty());

  APPARCH_CHECK(!parse_sdp("v=0\r\ns=x\r\na=candidate:1 1 udp 1 1.2.3.4 1 "
                           "typ host\r\nm=audio 9 RTP/AVP 0\r\n")
                     .ok());
  APPARCH_CHECK(!parse_sdp("v=0\r\ns=x\r\nm=audio 9 RTP/AVP 0\r\n"
                           "a=rtpmap:bad\r\n")
                     .ok());
  APPARCH_CHECK(!parse_sdp("v=0\r\ns=x\r\nm=audio 9 RTP/AVP 0\r\n"
                           "a=candidate:1 1 udp 1 1.2.3.4 1 typ host extra\r\n")
                     .ok());
  APPARCH_CHECK(!parse_sdp("v=0\r\ns=x\r\nm=audio 9 RTP/AVP 0\r\n"
                           "a=ice-ufrag:\r\n")
                     .ok());
  APPARCH_CHECK(!parse_sdp("v=0\r\ns=x\r\na=group:\r\n"
                           "m=audio 9 RTP/AVP 0\r\n")
                     .ok());
  APPARCH_CHECK(!parse_sdp("v=0\r\ns=x\r\na=group:BUNDLE\r\n"
                           "m=audio 9 RTP/AVP 0\r\n")
                     .ok());
}
