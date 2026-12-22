#pragma once

// Minimal SDP (RFC 4566) support for DTLS-SRTP negotiation. Only the fields
// needed to describe a single media stream and its certificate fingerprint /
// setup role are modelled; unknown attributes are ignored on parse.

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

struct SdpMediaDescription {
  std::string type;
  std::uint16_t port = 0;
  std::string protocol;
  std::vector<std::string> formats;
  std::string mid;
  std::string connection_address;
  std::optional<SdpSetup> setup;
  std::optional<SdpFingerprint> fingerprint;
};

struct SdpDescription {
  std::string origin;
  std::string session_name;
  std::string connection_address;
  std::optional<SdpSetup> setup;
  std::optional<SdpFingerprint> fingerprint;
  std::vector<SdpMediaDescription> media;
};

// Parses a media SDP. Requires v=0 and at least one m= line; malformed
// fingerprint or setup values are rejected rather than ignored.
foundation::Result<SdpDescription> parse_sdp(std::string_view sdp);

// Serializes to canonical CRLF-terminated SDP.
std::string encode_sdp(const SdpDescription& sdp);

// Parses "sha-256 AA:BB:..." into a normalized fingerprint. SHA-256 must have
// exactly 32 octets; other algorithms are accepted only with a valid hex list.
foundation::Result<SdpFingerprint> parse_sdp_fingerprint(std::string_view value);

}  // namespace apparch::platform
