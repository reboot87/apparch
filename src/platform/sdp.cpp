#include "platform/sdp.hpp"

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

}  // namespace apparch::platform
