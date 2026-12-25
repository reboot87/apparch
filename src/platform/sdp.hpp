#pragma once

// Minimal SDP (RFC 4566) plus WebRTC attributes (RFC 8839 ICE candidates,
// a=group:BUNDLE, rtpmap/fmtp/rtcp-fb, direction, rtcp-mux).
//
// The core fields (mid, setup, fingerprint) are what DTLS-SRTP negotiation
// needs; the WebRTC extensions cover multi-media-line offers with ICE
// credentials/candidates, BUNDLE grouping and codec negotiation. Unknown
// attributes are ignored on parse; malformed modelled attributes are rejected.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::platform {

enum class SdpSetup { kActpass, kActive, kPassive, kHoldconn };

const char* sdp_setup_name(SdpSetup setup) noexcept;
std::optional<SdpSetup> sdp_setup_from_string(std::string_view text);

struct SdpFingerprint {
  // Lower-case algorithm name, e.g. "sha-256".
  std::string algorithm;
  // Upper-case colon-separated hex, e.g. "AB:CD:...".
  std::string value;
};

// RFC 8839 section 5.1 candidate attribute (without the "a=candidate:" prefix).
struct SdpIceCandidate {
  std::string foundation;
  std::uint32_t component = 1U;
  std::string transport = "udp";
  std::uint32_t priority = 0U;
  std::string address;
  std::uint16_t port = 0U;
  std::string type = "host";  // host | srflx | prflx | relay
  std::string related_address;
  std::uint16_t related_port = 0U;
  std::string tcptype;  // optional, for tcp candidates
};
std::string encode_sdp_candidate(const SdpIceCandidate& candidate);
foundation::Result<SdpIceCandidate> parse_sdp_candidate(std::string_view value);

// RFC 4566 section 6 rtpmap attribute (without the "a=rtpmap:" prefix).
struct SdpRtpMap {
  int payload_type = 0;
  std::string encoding;
  std::uint32_t clock_rate = 0U;
  int channels = 0;  // 0 = absent (mono)
};
std::string encode_sdp_rtpmap(const SdpRtpMap& map);
foundation::Result<SdpRtpMap> parse_sdp_rtpmap(std::string_view value);

struct SdpMediaDescription {
  std::string type;
  std::uint16_t port = 0;
  std::string protocol;
  std::vector<std::string> formats;
  std::string mid;
  std::string connection_address;
  std::optional<SdpSetup> setup;
  std::optional<SdpFingerprint> fingerprint;
  std::string ice_ufrag;
  std::string ice_pwd;
  std::vector<SdpIceCandidate> candidates;
  std::vector<SdpRtpMap> rtpmaps;
  std::vector<std::string> fmtp;     // raw "<pt> <params>"
  std::vector<std::string> rtcp_fb;  // raw "<pt> <feedback>"
  std::string direction;             // sendrecv/sendonly/recvonly/inactive
  bool rtcp_mux = false;
};

struct SdpDescription {
  std::string origin;
  std::string session_name;
  std::string connection_address;
  std::optional<SdpSetup> setup;
  std::optional<SdpFingerprint> fingerprint;
  std::string ice_ufrag;
  std::string ice_pwd;
  std::vector<std::string> bundle;  // a=group:BUNDLE mids (in order)
  std::vector<SdpRtpMap> rtpmaps;
  std::vector<std::string> fmtp;
  std::vector<std::string> rtcp_fb;
  std::string direction;
  std::vector<SdpMediaDescription> media;
};

// Parses a media SDP. Requires v=0 and at least one m= line; malformed
// fingerprint, setup, candidate or rtpmap values are rejected rather than
// ignored.
foundation::Result<SdpDescription> parse_sdp(std::string_view sdp);

// Serializes to canonical CRLF-terminated SDP.
std::string encode_sdp(const SdpDescription& sdp);

// Parses "sha-256 AA:BB:..." into a normalized fingerprint. SHA-256 must have
// exactly 32 octets; other algorithms are accepted only with a valid hex list.
foundation::Result<SdpFingerprint> parse_sdp_fingerprint(std::string_view value);

// Codec negotiation: picks the first payload type listed in `local.formats`
// that `remote.formats` also lists and whose rtpmap agrees on encoding
// (case-insensitive), clock rate and channels. Known static payload types
// (0/8/9/18) are recognized without rtpmap lines.
struct SdpCodecMatch {
  int payload_type = 0;
  std::string encoding;
  std::uint32_t clock_rate = 0U;
  int channels = 0;
};
foundation::Result<SdpCodecMatch> sdp_negotiate_codec(
    const SdpMediaDescription& local, const SdpMediaDescription& remote);

// Validates a=group:BUNDLE and returns the first bundled mid. Errors when no
// BUNDLE group is present or a bundled mid is missing from the media lines.
foundation::Result<std::string> sdp_bundle_mid(const SdpDescription& sdp);

}  // namespace apparch::platform
