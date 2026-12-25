#include "platform/sdp.hpp"

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace apparch::platform {

namespace {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

Error invalid_error(const char* function, std::string text) {
  return Error(ErrorCode::kInvalidArgument,
               std::string(function) + ": " + std::move(text));
}

std::string_view trim(std::string_view text) {
  while (!text.empty() &&
         (text.front() == ' ' || text.front() == '\t' ||
          text.front() == '\r' || text.front() == '\n')) {
    text.remove_prefix(1U);
  }
  while (!text.empty() &&
         (text.back() == ' ' || text.back() == '\t' ||
          text.back() == '\r' || text.back() == '\n')) {
    text.remove_suffix(1U);
  }
  return text;
}

std::vector<std::string_view> split_tokens(std::string_view text) {
  std::vector<std::string_view> tokens;
  std::size_t offset = 0U;
  while (offset < text.size()) {
    while (offset < text.size() &&
           (text[offset] == ' ' || text[offset] == '\t')) {
      ++offset;
    }
    if (offset >= text.size()) break;
    const std::size_t begin = offset;
    while (offset < text.size() && text[offset] != ' ' &&
           text[offset] != '\t') {
      ++offset;
    }
    tokens.push_back(text.substr(begin, offset - begin));
  }
  return tokens;
}

int hex_value(char ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

char lower_ascii(char ch) {
  return (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : ch;
}

std::string lower_ascii(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (const char ch : text) out.push_back(lower_ascii(ch));
  return out;
}

bool parse_port(std::string_view text, std::uint16_t* port) {
  const std::size_t slash = text.find('/');
  if (slash != std::string_view::npos) text = text.substr(0U, slash);
  if (text.empty()) return false;
  unsigned value = 0U;
  for (const char ch : text) {
    if (ch < '0' || ch > '9') return false;
    value = value * 10U + static_cast<unsigned>(ch - '0');
    if (value > 65535U) return false;
  }
  *port = static_cast<std::uint16_t>(value);
  return true;
}

bool parse_u32(std::string_view text, std::uint32_t* value) {
  if (text.empty()) return false;
  std::uint64_t result = 0U;
  for (const char ch : text) {
    if (ch < '0' || ch > '9') return false;
    result = result * 10U + static_cast<unsigned>(ch - '0');
    if (result > 0xFFFFFFFFULL) return false;
  }
  *value = static_cast<std::uint32_t>(result);
  return true;
}

int effective_channels(int channels) { return channels <= 0 ? 1 : channels; }

struct StaticCodec {
  int payload_type;
  const char* encoding;
  std::uint32_t clock_rate;
  int channels;
};

constexpr StaticCodec kStaticCodecs[] = {
    {0, "pcmu", 8000U, 0},
    {8, "pcma", 8000U, 0},
    {9, "g722", 8000U, 0},
    {18, "g729", 8000U, 0},
};

const StaticCodec* find_static_codec(int payload_type) {
  for (const StaticCodec& codec : kStaticCodecs) {
    if (codec.payload_type == payload_type) return &codec;
  }
  return nullptr;
}

const SdpRtpMap* find_rtpmap(const std::vector<SdpRtpMap>& maps,
                             int payload_type) {
  for (const SdpRtpMap& map : maps) {
    if (map.payload_type == payload_type) return &map;
  }
  return nullptr;
}

bool effective_codec(const SdpMediaDescription& media, int payload_type,
                     std::string* encoding, std::uint32_t* clock_rate,
                     int* channels) {
  const SdpRtpMap* map = find_rtpmap(media.rtpmaps, payload_type);
  if (map != nullptr) {
    *encoding = map->encoding;
    *clock_rate = map->clock_rate;
    *channels = map->channels;
    return true;
  }
  const StaticCodec* static_codec = find_static_codec(payload_type);
  if (static_codec != nullptr) {
    *encoding = static_codec->encoding;
    *clock_rate = static_codec->clock_rate;
    *channels = static_codec->channels;
    return true;
  }
  return false;
}

Result<std::string> parse_connection_address(std::string_view value) {
  const std::vector<std::string_view> tokens = split_tokens(value);
  if (tokens.size() < 3U || tokens[0] != "IN" ||
      (tokens[1] != "IP4" && tokens[1] != "IP6")) {
    return invalid_error(__func__, "malformed SDP c= line");
  }
  return std::string(tokens[2]);
}

std::string join_formats(const std::vector<std::string>& formats) {
  std::string out;
  for (const std::string& format : formats) {
    if (!out.empty()) out.push_back(' ');
    out += format;
  }
  return out;
}

std::string connection_line(std::string_view address) {
  return std::string(address.find(':') == std::string_view::npos
                         ? "c=IN IP4 "
                         : "c=IN IP6 ") +
         std::string(address);
}

}  // namespace

const char* sdp_setup_name(SdpSetup setup) noexcept {
  switch (setup) {
    case SdpSetup::kActpass:
      return "actpass";
    case SdpSetup::kActive:
      return "active";
    case SdpSetup::kPassive:
      return "passive";
    case SdpSetup::kHoldconn:
      return "holdconn";
  }
  return "holdconn";
}

std::optional<SdpSetup> sdp_setup_from_string(std::string_view text) {
  const std::string value = lower_ascii(trim(text));
  if (value == "actpass") return SdpSetup::kActpass;
  if (value == "active") return SdpSetup::kActive;
  if (value == "passive") return SdpSetup::kPassive;
  if (value == "holdconn") return SdpSetup::kHoldconn;
  return std::nullopt;
}

Result<SdpFingerprint> parse_sdp_fingerprint(std::string_view value) {
  const std::size_t space = value.find_first_of(" \t");
  if (space == std::string_view::npos) {
    return invalid_error(__func__, "fingerprint needs algorithm and value");
  }
  const std::string algorithm =
      lower_ascii(trim(value.substr(0U, space)));
  const std::string_view hex = trim(value.substr(space + 1U));
  if (algorithm.empty() || hex.empty()) {
    return invalid_error(__func__, "fingerprint needs algorithm and value");
  }
  std::string normalized;
  normalized.reserve(hex.size());
  std::size_t octets = 0U;
  std::size_t offset = 0U;
  while (offset < hex.size()) {
    if (offset + 2U > hex.size()) {
      return invalid_error(__func__, "fingerprint has an odd hex digit count");
    }
    const int high = hex_value(hex[offset]);
    const int low = hex_value(hex[offset + 1U]);
    if (high < 0 || low < 0) {
      return invalid_error(__func__, "fingerprint contains non-hex digits");
    }
    if (octets > 0U) normalized.push_back(':');
    static constexpr char kHex[] = "0123456789ABCDEF";
    normalized.push_back(kHex[high]);
    normalized.push_back(kHex[low]);
    ++octets;
    offset += 2U;
    if (offset == hex.size()) break;
    if (hex[offset] != ':') {
      return invalid_error(__func__, "fingerprint octets must be colon-separated");
    }
    ++offset;
    if (offset == hex.size()) {
      return invalid_error(__func__, "fingerprint has a trailing colon");
    }
  }
  if (octets == 0U) {
    return invalid_error(__func__, "fingerprint is empty");
  }
  if (algorithm == "sha-256" && octets != 32U) {
    return invalid_error(__func__, "sha-256 fingerprint must be 32 octets");
  }
  SdpFingerprint result;
  result.algorithm = algorithm;
  result.value = std::move(normalized);
  return result;
}

Result<SdpIceCandidate> parse_sdp_candidate(std::string_view value) {
  const std::vector<std::string_view> tokens = split_tokens(trim(value));
  if (tokens.size() < 8U) {
    return invalid_error(__func__, "candidate needs at least 8 fields");
  }
  SdpIceCandidate candidate;
  candidate.foundation = std::string(tokens[0]);
  if (candidate.foundation.empty()) {
    return invalid_error(__func__, "candidate foundation is empty");
  }
  std::uint32_t component = 0U;
  if (!parse_u32(tokens[1], &component) || component == 0U ||
      component > 256U) {
    return invalid_error(__func__, "invalid candidate component");
  }
  candidate.component = component;
  candidate.transport = lower_ascii(tokens[2]);
  if (candidate.transport != "udp" && candidate.transport != "tcp") {
    return invalid_error(__func__, "invalid candidate transport");
  }
  if (!parse_u32(tokens[3], &candidate.priority)) {
    return invalid_error(__func__, "invalid candidate priority");
  }
  candidate.address = std::string(tokens[4]);
  if (candidate.address.empty()) {
    return invalid_error(__func__, "candidate address is empty");
  }
  std::uint32_t port = 0U;
  if (!parse_u32(tokens[5], &port) || port > 65535U) {
    return invalid_error(__func__, "invalid candidate port");
  }
  candidate.port = static_cast<std::uint16_t>(port);
  if (lower_ascii(tokens[6]) != "typ") {
    return invalid_error(__func__, "candidate missing typ");
  }
  candidate.type = lower_ascii(tokens[7]);
  if (candidate.type != "host" && candidate.type != "srflx" &&
      candidate.type != "prflx" && candidate.type != "relay") {
    return invalid_error(__func__, "invalid candidate type");
  }
  std::size_t index = 8U;
  while (index < tokens.size()) {
    if (index + 1U >= tokens.size()) {
      return invalid_error(__func__, "candidate extension key without value");
    }
    const std::string key = lower_ascii(tokens[index]);
    const std::string_view extension = tokens[index + 1U];
    if (key == "raddr") {
      candidate.related_address = std::string(extension);
    } else if (key == "rport") {
      std::uint32_t related_port = 0U;
      if (!parse_u32(extension, &related_port) || related_port > 65535U) {
        return invalid_error(__func__, "invalid candidate rport");
      }
      candidate.related_port = static_cast<std::uint16_t>(related_port);
    } else if (key == "tcptype") {
      candidate.tcptype = lower_ascii(extension);
    }
    index += 2U;
  }
  return candidate;
}

std::string encode_sdp_candidate(const SdpIceCandidate& candidate) {
  std::string out = candidate.foundation + " " +
                    std::to_string(candidate.component) + " " +
                    (candidate.transport.empty()
                         ? std::string("udp")
                         : lower_ascii(candidate.transport)) +
                    " " + std::to_string(candidate.priority) + " " +
                    candidate.address + " " + std::to_string(candidate.port) +
                    " typ " +
                    (candidate.type.empty() ? std::string("host")
                                            : lower_ascii(candidate.type));
  if (!candidate.related_address.empty()) {
    out += " raddr " + candidate.related_address;
    if (candidate.related_port != 0U) {
      out += " rport " + std::to_string(candidate.related_port);
    }
  }
  if (!candidate.tcptype.empty()) {
    out += " tcptype " + lower_ascii(candidate.tcptype);
  }
  return out;
}

Result<SdpRtpMap> parse_sdp_rtpmap(std::string_view value) {
  const std::vector<std::string_view> tokens = split_tokens(trim(value));
  if (tokens.size() != 2U) {
    return invalid_error(__func__, "rtpmap needs payload type and codec");
  }
  std::uint32_t payload_type = 0U;
  if (!parse_u32(tokens[0], &payload_type) || payload_type > 127U) {
    return invalid_error(__func__, "invalid rtpmap payload type");
  }
  SdpRtpMap map;
  map.payload_type = static_cast<int>(payload_type);
  const std::string_view codec = tokens[1];
  const std::size_t first_slash = codec.find('/');
  if (first_slash == std::string_view::npos) {
    return invalid_error(__func__, "rtpmap needs encoding/clock");
  }
  map.encoding = std::string(codec.substr(0U, first_slash));
  if (map.encoding.empty()) {
    return invalid_error(__func__, "rtpmap encoding is empty");
  }
  const std::size_t second_slash = codec.find('/', first_slash + 1U);
  const std::string_view clock =
      second_slash == std::string_view::npos
          ? codec.substr(first_slash + 1U)
          : codec.substr(first_slash + 1U, second_slash - first_slash - 1U);
  if (!parse_u32(clock, &map.clock_rate) || map.clock_rate == 0U) {
    return invalid_error(__func__, "invalid rtpmap clock rate");
  }
  if (second_slash != std::string_view::npos) {
    std::uint32_t channels = 0U;
    if (!parse_u32(codec.substr(second_slash + 1U), &channels) ||
        channels == 0U) {
      return invalid_error(__func__, "invalid rtpmap channels");
    }
    map.channels = static_cast<int>(channels);
  }
  return map;
}

std::string encode_sdp_rtpmap(const SdpRtpMap& map) {
  std::string out = std::to_string(map.payload_type) + " " + map.encoding +
                    "/" + std::to_string(map.clock_rate);
  if (map.channels > 0) out += "/" + std::to_string(map.channels);
  return out;
}

Result<SdpDescription> parse_sdp(std::string_view sdp) {
  SdpDescription parsed;
  bool version_seen = false;
  std::size_t offset = 0U;
  while (offset <= sdp.size()) {
    const std::size_t newline = sdp.find('\n', offset);
    const std::string_view raw =
        newline == std::string_view::npos
            ? sdp.substr(offset)
            : sdp.substr(offset, newline - offset);
    offset = newline == std::string_view::npos ? sdp.size() + 1U
                                               : newline + 1U;
    const std::string_view line = trim(raw);
    if (line.empty()) continue;
    if (line.size() < 2U || line[1U] != '=') {
      return invalid_error(__func__, "SDP line is not <key>=<value>");
    }
    const char key = line[0];
    const std::string_view value = trim(line.substr(2U));
    if (key == 'v') {
      if (value != "0") {
        return invalid_error(__func__, "only SDP version 0 is supported");
      }
      version_seen = true;
    } else if (key == 'o') {
      parsed.origin = std::string(value);
    } else if (key == 's') {
      parsed.session_name = std::string(value);
    } else if (key == 'c') {
      auto address = parse_connection_address(value);
      if (!address) return address.error();
      if (parsed.media.empty()) {
        parsed.connection_address = address.value();
      } else {
        parsed.media.back().connection_address = address.value();
      }
    } else if (key == 'm') {
      const std::vector<std::string_view> tokens = split_tokens(value);
      if (tokens.size() < 4U) {
        return invalid_error(__func__, "malformed SDP m= line");
      }
      SdpMediaDescription media;
      media.type = std::string(tokens[0]);
      if (!parse_port(tokens[1], &media.port)) {
        return invalid_error(__func__, "malformed SDP media port");
      }
      media.protocol = std::string(tokens[2]);
      for (std::size_t i = 3U; i < tokens.size(); ++i) {
        media.formats.emplace_back(tokens[i]);
      }
      parsed.media.push_back(std::move(media));
    } else if (key == 'a') {
      constexpr std::string_view kFingerprint = "fingerprint:";
      constexpr std::string_view kSetup = "setup:";
      constexpr std::string_view kMid = "mid:";
      constexpr std::string_view kIceUfrag = "ice-ufrag:";
      constexpr std::string_view kIcePwd = "ice-pwd:";
      constexpr std::string_view kGroup = "group:";
      constexpr std::string_view kRtpmap = "rtpmap:";
      constexpr std::string_view kFmtp = "fmtp:";
      constexpr std::string_view kRtcpFb = "rtcp-fb:";
      constexpr std::string_view kCandidate = "candidate:";
      if (value.substr(0U, kFingerprint.size()) == kFingerprint) {
        auto fingerprint =
            parse_sdp_fingerprint(value.substr(kFingerprint.size()));
        if (!fingerprint) return fingerprint.error();
        if (parsed.media.empty()) {
          parsed.fingerprint = std::move(fingerprint).take();
        } else {
          parsed.media.back().fingerprint = std::move(fingerprint).take();
        }
      } else if (value.substr(0U, kSetup.size()) == kSetup) {
        const auto setup = sdp_setup_from_string(value.substr(kSetup.size()));
        if (!setup.has_value()) {
          return invalid_error(__func__, "unknown SDP setup role");
        }
        if (parsed.media.empty()) {
          parsed.setup = setup;
        } else {
          parsed.media.back().setup = setup;
        }
      } else if (value.substr(0U, kMid.size()) == kMid) {
        if (parsed.media.empty()) {
          return invalid_error(__func__, "SDP mid appears before any media");
        }
        parsed.media.back().mid =
            std::string(trim(value.substr(kMid.size())));
      } else if (value.substr(0U, kIceUfrag.size()) == kIceUfrag) {
        std::string ufrag(trim(value.substr(kIceUfrag.size())));
        if (ufrag.empty()) {
          return invalid_error(__func__, "SDP ice-ufrag is empty");
        }
        if (parsed.media.empty()) {
          parsed.ice_ufrag = std::move(ufrag);
        } else {
          parsed.media.back().ice_ufrag = std::move(ufrag);
        }
      } else if (value.substr(0U, kIcePwd.size()) == kIcePwd) {
        std::string pwd(trim(value.substr(kIcePwd.size())));
        if (pwd.empty()) {
          return invalid_error(__func__, "SDP ice-pwd is empty");
        }
        if (parsed.media.empty()) {
          parsed.ice_pwd = std::move(pwd);
        } else {
          parsed.media.back().ice_pwd = std::move(pwd);
        }
      } else if (value.substr(0U, kGroup.size()) == kGroup) {
        const std::vector<std::string_view> tokens =
            split_tokens(value.substr(kGroup.size()));
        if (tokens.empty()) {
          return invalid_error(__func__, "SDP group attribute is empty");
        }
        if (lower_ascii(tokens[0]) == "bundle") {
          if (tokens.size() < 2U) {
            return invalid_error(__func__, "BUNDLE group needs at least one mid");
          }
          for (std::size_t i = 1U; i < tokens.size(); ++i) {
            parsed.bundle.emplace_back(tokens[i]);
          }
        }
        // Other group semantics (e.g. LS) are ignored.
      } else if (value.substr(0U, kRtpmap.size()) == kRtpmap) {
        auto map = parse_sdp_rtpmap(value.substr(kRtpmap.size()));
        if (!map) return map.error();
        if (parsed.media.empty()) {
          parsed.rtpmaps.push_back(std::move(map).take());
        } else {
          parsed.media.back().rtpmaps.push_back(std::move(map).take());
        }
      } else if (value.substr(0U, kFmtp.size()) == kFmtp) {
        std::string entry(trim(value.substr(kFmtp.size())));
        if (entry.empty()) {
          return invalid_error(__func__, "SDP fmtp is empty");
        }
        if (parsed.media.empty()) {
          parsed.fmtp.push_back(std::move(entry));
        } else {
          parsed.media.back().fmtp.push_back(std::move(entry));
        }
      } else if (value.substr(0U, kRtcpFb.size()) == kRtcpFb) {
        std::string entry(trim(value.substr(kRtcpFb.size())));
        if (entry.empty()) {
          return invalid_error(__func__, "SDP rtcp-fb is empty");
        }
        if (parsed.media.empty()) {
          parsed.rtcp_fb.push_back(std::move(entry));
        } else {
          parsed.media.back().rtcp_fb.push_back(std::move(entry));
        }
      } else if (value.substr(0U, kCandidate.size()) == kCandidate) {
        if (parsed.media.empty()) {
          return invalid_error(__func__,
                               "SDP candidate appears before any media");
        }
        auto candidate = parse_sdp_candidate(value.substr(kCandidate.size()));
        if (!candidate) return candidate.error();
        parsed.media.back().candidates.push_back(std::move(candidate).take());
      } else if (value == "rtcp-mux") {
        if (!parsed.media.empty()) parsed.media.back().rtcp_mux = true;
      } else if (value == "sendrecv" || value == "sendonly" ||
                 value == "recvonly" || value == "inactive") {
        if (parsed.media.empty()) {
          parsed.direction = std::string(value);
        } else {
          parsed.media.back().direction = std::string(value);
        }
      }
    }
  }
  if (!version_seen) {
    return invalid_error(__func__, "SDP is missing v=0");
  }
  if (parsed.media.empty()) {
    return invalid_error(__func__, "SDP has no media description");
  }
  return parsed;
}

std::string encode_sdp(const SdpDescription& sdp) {
  std::string out;
  auto add_line = [&out](const std::string& line) {
    out += line;
    out += "\r\n";
  };
  add_line("v=0");
  add_line("o=" + (sdp.origin.empty() ? std::string("- 0 0 IN IP4 127.0.0.1")
                                      : sdp.origin));
  add_line("s=" + (sdp.session_name.empty() ? std::string("apparch")
                                            : sdp.session_name));
  add_line(connection_line(sdp.connection_address.empty()
                               ? std::string_view("127.0.0.1")
                               : std::string_view(sdp.connection_address)));
  add_line("t=0 0");
  if (!sdp.bundle.empty()) {
    add_line("a=group:BUNDLE " + join_formats(sdp.bundle));
  }
  if (!sdp.ice_ufrag.empty()) add_line("a=ice-ufrag:" + sdp.ice_ufrag);
  if (!sdp.ice_pwd.empty()) add_line("a=ice-pwd:" + sdp.ice_pwd);
  if (!sdp.direction.empty()) add_line("a=" + sdp.direction);
  for (const SdpRtpMap& map : sdp.rtpmaps) {
    add_line("a=rtpmap:" + encode_sdp_rtpmap(map));
  }
  for (const std::string& entry : sdp.fmtp) add_line("a=fmtp:" + entry);
  for (const std::string& entry : sdp.rtcp_fb) {
    add_line("a=rtcp-fb:" + entry);
  }
  if (sdp.fingerprint.has_value()) {
    add_line("a=fingerprint:" + sdp.fingerprint->algorithm + " " +
             sdp.fingerprint->value);
  }
  if (sdp.setup.has_value()) {
    add_line(std::string("a=setup:") + sdp_setup_name(*sdp.setup));
  }
  for (const SdpMediaDescription& media : sdp.media) {
    std::string mline = "m=" + media.type + " " +
                        std::to_string(media.port) + " " + media.protocol;
    if (!media.formats.empty()) {
      mline += " " + join_formats(media.formats);
    }
    add_line(mline);
    if (!media.connection_address.empty()) {
      add_line(connection_line(media.connection_address));
    }
    if (!media.mid.empty()) add_line("a=mid:" + media.mid);
    if (!media.ice_ufrag.empty()) {
      add_line("a=ice-ufrag:" + media.ice_ufrag);
    }
    if (!media.ice_pwd.empty()) add_line("a=ice-pwd:" + media.ice_pwd);
    if (media.rtcp_mux) add_line("a=rtcp-mux");
    if (!media.direction.empty()) add_line("a=" + media.direction);
    for (const SdpRtpMap& map : media.rtpmaps) {
      add_line("a=rtpmap:" + encode_sdp_rtpmap(map));
    }
    for (const std::string& entry : media.fmtp) {
      add_line("a=fmtp:" + entry);
    }
    for (const std::string& entry : media.rtcp_fb) {
      add_line("a=rtcp-fb:" + entry);
    }
    for (const SdpIceCandidate& candidate : media.candidates) {
      add_line("a=candidate:" + encode_sdp_candidate(candidate));
    }
    if (media.setup.has_value()) {
      add_line(std::string("a=setup:") + sdp_setup_name(*media.setup));
    }
    if (media.fingerprint.has_value()) {
      add_line("a=fingerprint:" + media.fingerprint->algorithm + " " +
               media.fingerprint->value);
    }
  }
  return out;
}

Result<SdpCodecMatch> sdp_negotiate_codec(
    const SdpMediaDescription& local, const SdpMediaDescription& remote) {
  for (const std::string& format : local.formats) {
    std::uint32_t payload_type = 0U;
    if (!parse_u32(format, &payload_type) || payload_type > 127U) continue;
    if (std::find(remote.formats.begin(), remote.formats.end(), format) ==
        remote.formats.end()) {
      continue;
    }
    std::string local_encoding;
    std::string remote_encoding;
    std::uint32_t local_clock = 0U;
    std::uint32_t remote_clock = 0U;
    int local_channels = 0;
    int remote_channels = 0;
    if (!effective_codec(local, static_cast<int>(payload_type),
                         &local_encoding, &local_clock, &local_channels) ||
        !effective_codec(remote, static_cast<int>(payload_type),
                         &remote_encoding, &remote_clock, &remote_channels)) {
      continue;
    }
    if (lower_ascii(local_encoding) != lower_ascii(remote_encoding) ||
        local_clock != remote_clock ||
        effective_channels(local_channels) != effective_channels(remote_channels)) {
      continue;
    }
    SdpCodecMatch match;
    match.payload_type = static_cast<int>(payload_type);
    match.encoding = local_encoding;
    match.clock_rate = local_clock;
    match.channels = local_channels;
    return match;
  }
  return Error(ErrorCode::kNotFound, "SDP: no common codec");
}

Result<std::string> sdp_bundle_mid(const SdpDescription& sdp) {
  if (sdp.bundle.empty()) {
    return Error(ErrorCode::kNotFound, "SDP: no a=group:BUNDLE");
  }
  for (const std::string& mid : sdp.bundle) {
    bool found = false;
    for (const SdpMediaDescription& media : sdp.media) {
      if (media.mid == mid) {
        found = true;
        break;
      }
    }
    if (!found) {
      return invalid_error(__func__, "BUNDLE references unknown mid: " + mid);
    }
  }
  return sdp.bundle.front();
}

}  // namespace apparch::platform
