#include "platform/webrtc.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <deque>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "foundation/system/random.hpp"
#include "platform/dtls.hpp"

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

constexpr std::size_t kMaxUfragLen = 64U;

Error invalid_error(const char* function, std::string text) {
  return Error(ErrorCode::kInvalidArgument,
               std::string(function) + ": " + std::move(text));
}

Error state_error(const char* function, std::string text) {
  return Error(ErrorCode::kInvalidState,
               std::string(function) + ": " + std::move(text));
}

std::int64_t steady_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::string origin_line(const std::string& address) {
  return std::string("- 0 0 IN ") +
         (address.find(':') == std::string::npos ? "IP4 " : "IP6 ") + address;
}

std::string random_alnum(std::size_t length) {
  static constexpr char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  std::string out;
  out.reserve(length);
  while (out.size() < length) {
    auto bytes = foundation::secure_random_bytes(length * 2U);
    if (!bytes || bytes.value().empty()) return std::string();
    for (std::uint8_t byte : bytes.value()) {
      out.push_back(kAlphabet[byte % 62U]);
      if (out.size() == length) break;
    }
  }
  return out;
}

bool parse_u32_strict(std::string_view text, std::uint32_t* out) {
  if (text.empty() || text.size() > 10U) return false;
  std::uint32_t value = 0U;
  for (char ch : text) {
    if (ch < '0' || ch > '9') return false;
    const std::uint32_t next = value * 10U + static_cast<std::uint32_t>(ch - '0');
    if (next < value) return false;
    value = next;
  }
  *out = value;
  return true;
}

bool valid_direction_name(std::string_view direction) {
  return direction.empty() || direction == "sendrecv" ||
         direction == "sendonly" || direction == "recvonly" ||
         direction == "inactive";
}

std::string normalized_direction(std::string_view direction) {
  return direction.empty() ? std::string("sendrecv") : std::string(direction);
}

std::string effective_direction(const SdpDescription& sdp,
                                const SdpMediaDescription& media) {
  if (!media.direction.empty()) return media.direction;
  return normalized_direction(sdp.direction);
}

// Intersects directions from the local perspective: result describes what
// local may send (send flag) and receive (recv flag).
std::string intersect_direction(std::string_view local_dir,
                                std::string_view remote_dir) {
  const std::string l = normalized_direction(local_dir);
  const std::string r = normalized_direction(remote_dir);
  const bool local_send = l != "recvonly" && l != "inactive";
  const bool local_recv = l != "sendonly" && l != "inactive";
  const bool remote_recv = r != "sendonly" && r != "inactive";
  const bool remote_send = r != "recvonly" && r != "inactive";
  const bool can_send = local_send && remote_recv;
  const bool can_recv = local_recv && remote_send;
  if (can_send && can_recv) return "sendrecv";
  if (can_send) return "sendonly";
  if (can_recv) return "recvonly";
  return "inactive";
}

std::vector<std::string> section_formats(const WebRtcMediaSection& section) {
  if (!section.formats.empty()) return section.formats;
  std::vector<std::string> out;
  for (const SdpRtpMap& codec : section.codecs) {
    out.push_back(std::to_string(codec.payload_type));
  }
  return out;
}

Result<void> validate_section(const WebRtcMediaSection& section) {
  if (section.mid.empty() || section.mid.size() > 64U) {
    return invalid_error(__func__, "media section needs a non-empty mid");
  }
  if (section.type.empty()) {
    return invalid_error(__func__, "media section type is empty");
  }
  if (section.codecs.empty()) {
    return invalid_error(__func__, "media section has no codecs");
  }
  if (!valid_direction_name(section.direction)) {
    return invalid_error(__func__, "invalid media direction: " +
                                      section.direction);
  }
  std::set<int> pt_set;
  for (const SdpRtpMap& codec : section.codecs) {
    if (codec.payload_type < 0 || codec.payload_type > 127 ||
        codec.encoding.empty() || codec.clock_rate == 0U) {
      return invalid_error(__func__, "invalid codec in media section");
    }
    if (!pt_set.insert(codec.payload_type).second) {
      return invalid_error(__func__, "duplicate codec payload type");
    }
  }
  std::set<std::string> format_seen;
  for (const std::string& fmt : section_formats(section)) {
    std::uint32_t pt = 0U;
    if (!parse_u32_strict(fmt, &pt) || pt > 127U || pt_set.count(static_cast<int>(pt)) == 0) {
      return invalid_error(__func__, "formats lists a PT not in codecs: " + fmt);
    }
    if (!format_seen.insert(fmt).second) {
      return invalid_error(__func__, "duplicate format PT: " + fmt);
    }
  }
  return {};
}

Result<void> validate_sections(
    const std::vector<WebRtcMediaSection>& sections) {
  if (sections.empty()) {
    return invalid_error(__func__, "need at least one media section");
  }
  std::set<std::string> mids;
  for (const WebRtcMediaSection& section : sections) {
    auto ok = validate_section(section);
    if (!ok) return ok.error();
    if (!mids.insert(section.mid).second) {
      return invalid_error(__func__, "duplicate mid: " + section.mid);
    }
  }
  return {};
}

std::string ice_type_string(IceCandidateType type) {
  switch (type) {
    case IceCandidateType::kHost:
      return "host";
    case IceCandidateType::kServerReflexive:
      return "srflx";
    case IceCandidateType::kPeerReflexive:
      return "prflx";
    case IceCandidateType::kRelay:
      return "relay";
  }
  return "host";
}

std::vector<SdpIceCandidate> to_sdp_candidates(
    const std::vector<IceCandidate>& candidates) {
  std::vector<SdpIceCandidate> out;
  for (const IceCandidate& candidate : candidates) {
    if (candidate.endpoint.host.empty() || candidate.endpoint.port == 0U) {
      continue;
    }
    SdpIceCandidate sdp_c;
    sdp_c.foundation = candidate.foundation.empty()
                           ? std::string("1")
                           : candidate.foundation;
    sdp_c.component = static_cast<std::uint32_t>(
        candidate.component < 1 ? 1 : candidate.component);
    sdp_c.transport = "udp";
    sdp_c.priority = candidate.priority != 0U
                         ? candidate.priority
                         : ice_candidate_priority(candidate.type, 65535U,
                                                  candidate.component);
    sdp_c.address = candidate.endpoint.host;
    sdp_c.port = candidate.endpoint.port;
    sdp_c.type = ice_type_string(candidate.type);
    if (candidate.type != IceCandidateType::kHost &&
        candidate.base.port != 0U && !candidate.base.host.empty()) {
      sdp_c.related_address = candidate.base.host;
      sdp_c.related_port = candidate.base.port;
    }
    out.push_back(std::move(sdp_c));
  }
  return out;
}

const SdpFingerprint* effective_fingerprint(const SdpDescription& sdp,
                                            const SdpMediaDescription& media) {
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

std::string effective_ufrag(const SdpDescription& sdp,
                            const SdpMediaDescription& media) {
  return media.ice_ufrag.empty() ? sdp.ice_ufrag : media.ice_ufrag;
}

std::string effective_pwd(const SdpDescription& sdp,
                          const SdpMediaDescription& media) {
  return media.ice_pwd.empty() ? sdp.ice_pwd : media.ice_pwd;
}

// Media carrying transport parameters (BUNDLE primary or first media line).
const SdpMediaDescription* transport_media(const SdpDescription& sdp) {
  if (sdp.media.empty()) return nullptr;
  if (!sdp.bundle.empty()) {
    for (const SdpMediaDescription& media : sdp.media) {
      if (media.mid == sdp.bundle.front() && media.port != 0U) return &media;
    }
  }
  for (const SdpMediaDescription& media : sdp.media) {
    if (media.port != 0U) return &media;
  }
  return &sdp.media.front();
}

Result<void> check_ice_and_dtls_remote(const SdpDescription& remote) {
  const SdpMediaDescription* media = transport_media(remote);
  if (media == nullptr) {
    return invalid_error(__func__, "remote SDP has no media");
  }
  if (effective_ufrag(remote, *media).empty() ||
      effective_pwd(remote, *media).empty()) {
    return invalid_error(__func__, "remote SDP is missing ICE credentials");
  }
  if (effective_ufrag(remote, *media).size() > kMaxUfragLen) {
    return invalid_error(__func__, "remote ICE ufrag is too long");
  }
  const SdpFingerprint* fingerprint = effective_fingerprint(remote, *media);
  if (fingerprint == nullptr || fingerprint->algorithm != "sha-256" ||
      fingerprint->value.empty()) {
    return invalid_error(__func__, "remote SDP lacks a sha-256 fingerprint");
  }
  return {};
}

SdpMediaDescription section_media_base(const WebRtcMediaSection& section) {
  SdpMediaDescription media;
  media.type = section.type;
  media.protocol = kWebrtcMediaProtocol;
  media.mid = section.mid;
  media.formats = section_formats(section);
  media.rtpmaps = section.codecs;
  media.fmtp = section.fmtp;
  media.rtcp_fb = section.rtcp_fb;
  media.direction = normalized_direction(section.direction);
  return media;
}

std::vector<std::string> filter_by_pt(
    const std::vector<std::string>& entries,
    const std::vector<std::string>& allowed_pts) {
  std::vector<std::string> out;
  for (const std::string& entry : entries) {
    const std::size_t space = entry.find_first_of(" \t");
    const std::string pt = entry.substr(0U, space);
    if (std::find(allowed_pts.begin(), allowed_pts.end(), pt) !=
        allowed_pts.end()) {
      out.push_back(entry);
    }
  }
  return out;
}

std::string endpoint_key(const Endpoint& endpoint) {
  return describe_endpoint(endpoint);
}

std::uint32_t read_be32(const char* data) {
  const auto* b = reinterpret_cast<const std::uint8_t*>(data);
  return (static_cast<std::uint32_t>(b[0]) << 24U) |
         (static_cast<std::uint32_t>(b[1]) << 16U) |
         (static_cast<std::uint32_t>(b[2]) << 8U) |
         static_cast<std::uint32_t>(b[3]);
}

bool same_endpoint_addr(const Endpoint& a, const Endpoint& b) {
  return a.host == b.host && a.port == b.port;
}

// Same DTLS setup role resolution as dtls_srtp.cpp (returns nullopt when
// roles cannot be combined into a client/server pair).
std::optional<bool> resolve_dtls_client_role(SdpSetup local, SdpSetup remote) {
  if (local == SdpSetup::kHoldconn || remote == SdpSetup::kHoldconn) {
    return std::nullopt;
  }
  if (local == SdpSetup::kActive &&
      (remote == SdpSetup::kPassive || remote == SdpSetup::kActpass)) {
    return true;
  }
  if (local == SdpSetup::kPassive &&
      (remote == SdpSetup::kActive || remote == SdpSetup::kActpass)) {
    return false;
  }
  if (local == SdpSetup::kActpass && remote == SdpSetup::kActive) return false;
  if (local == SdpSetup::kActpass && remote == SdpSetup::kPassive) return true;
  return std::nullopt;
}

}  // namespace

Result<IceLocalCredentials> webrtc_generate_ice_credentials() {
  for (int attempt = 0; attempt < 4; ++attempt) {
    IceLocalCredentials credentials;
    credentials.ufrag = random_alnum(8U);
    credentials.password = random_alnum(24U);
    if (!credentials.ufrag.empty() && !credentials.password.empty()) {
      return credentials;
    }
  }
  return Error(ErrorCode::kIo, "cannot generate random ICE credentials");
}

Result<void> rtp_set_mid_extension(RtpPacket& packet,
                                   std::uint8_t extension_id,
                                   std::string_view mid) {
  if (extension_id == 0U || extension_id > 14U) {
    return invalid_error(__func__, "MID extension id must be in 1..14");
  }
  if (mid.empty() || mid.size() > 15U) {
    return invalid_error(__func__, "MID must be 1..15 bytes for one-byte extension");
  }
  if ((packet.has_extension || !packet.extension.empty() ||
       packet.extension_profile != 0U) &&
      packet.extension_profile != 0U &&
      packet.extension_profile != kRtpOneByteExtensionProfile) {
    return invalid_error(__func__,
                         "RTP packet uses a two-byte/other extension profile");
  }
  // Rebuild the extension body without an older item carrying the same id,
  // so replacing MID never leaves a shadowed duplicate ahead of the new one.
  auto existing = rtp_parse_extensions(packet);
  if (!existing) return existing.error();
  std::vector<RtpExtensionItem> items;
  for (RtpExtensionItem& item : existing.value()) {
    if (item.id != extension_id) items.push_back(std::move(item));
  }
  items.push_back(RtpExtensionItem{extension_id, std::string(mid)});
  packet.extension_profile = kRtpOneByteExtensionProfile;
  return rtp_write_extensions(packet, items);
}

Result<std::optional<std::string>> rtp_mid_extension(
    const RtpPacket& packet, std::uint8_t extension_id) {
  if (packet.extension_profile != kRtpOneByteExtensionProfile ||
      packet.extension.empty()) {
    return std::optional<std::string>(std::nullopt);
  }
  auto items = rtp_parse_extensions(packet);
  if (!items) return items.error();
  for (const RtpExtensionItem& item : items.value()) {
    if (item.id == extension_id) {
      if (item.value.empty()) {
        return std::optional<std::string>(std::nullopt);
      }
      return std::optional<std::string>(item.value);
    }
  }
  return std::optional<std::string>(std::nullopt);
}

Result<std::string> webrtc_make_offer(
    const std::vector<WebRtcMediaSection>& sections,
    const WebRtcSdpOptions& options) {
  auto valid = validate_sections(sections);
  if (!valid) return valid.error();
  if (options.connection_address.empty()) {
    return invalid_error(__func__, "connection_address is empty");
  }
  if (options.offer_setup != SdpSetup::kActpass &&
      options.offer_setup != SdpSetup::kActive &&
      options.offer_setup != SdpSetup::kPassive) {
    return invalid_error(__func__, "offer setup must be actpass/active/passive");
  }
  std::string ufrag = options.ice_ufrag;
  std::string password = options.ice_password;
  if (ufrag.empty() || password.empty()) {
    auto generated = webrtc_generate_ice_credentials();
    if (!generated) return generated.error();
    if (ufrag.empty()) ufrag = generated.value().ufrag;
    if (password.empty()) password = generated.value().password;
  }
  auto fingerprint = dtls_certificate_fingerprint_sha256(options.dtls);
  if (!fingerprint) return fingerprint.error();

  SdpDescription sdp;
  sdp.origin = origin_line(options.connection_address);
  sdp.session_name = "apparch";
  sdp.connection_address = options.connection_address;
  const auto sdp_candidates = to_sdp_candidates(options.local_candidates);
  for (const WebRtcMediaSection& section : sections) {
    if (section.bundled) sdp.bundle.push_back(section.mid);
    SdpMediaDescription media = section_media_base(section);
    media.port = options.port;
    media.setup = options.offer_setup;
    media.fingerprint =
        SdpFingerprint{"sha-256", fingerprint.value()};
    media.ice_ufrag = ufrag;
    media.ice_pwd = password;
    media.candidates = sdp_candidates;
    media.rtcp_mux = options.rtcp_mux;
    sdp.media.push_back(std::move(media));
  }
  return encode_sdp(sdp);
}

Result<std::string> webrtc_make_answer(
    std::string_view offer_sdp,
    const std::vector<WebRtcMediaSection>& local_sections,
    const WebRtcSdpOptions& options) {
  auto valid = validate_sections(local_sections);
  if (!valid) return valid.error();
  if (options.connection_address.empty()) {
    return invalid_error(__func__, "connection_address is empty");
  }
  if (options.answer_setup != SdpSetup::kActive &&
      options.answer_setup != SdpSetup::kPassive) {
    return invalid_error(__func__, "answer setup must be active or passive");
  }
  auto offer = parse_sdp(offer_sdp);
  if (!offer) return offer.error();
  const SdpDescription& offer_value = offer.value();
  if (const SdpMediaDescription* tm = transport_media(offer_value)) {
    if (effective_ufrag(offer_value, *tm).empty() ||
        effective_pwd(offer_value, *tm).empty()) {
      return invalid_error(__func__, "offer is missing ICE credentials");
    }
  }

  std::string ufrag = options.ice_ufrag;
  std::string password = options.ice_password;
  if (ufrag.empty() || password.empty()) {
    auto generated = webrtc_generate_ice_credentials();
    if (!generated) return generated.error();
    if (ufrag.empty()) ufrag = generated.value().ufrag;
    if (password.empty()) password = generated.value().password;
  }
  auto fingerprint = dtls_certificate_fingerprint_sha256(options.dtls);
  if (!fingerprint) return fingerprint.error();

  SdpDescription answer;
  answer.origin = origin_line(options.connection_address);
  answer.session_name = "apparch";
  answer.connection_address = options.connection_address;
  const auto sdp_candidates = to_sdp_candidates(options.local_candidates);

  for (std::size_t index = 0U; index < offer_value.media.size(); ++index) {
    const SdpMediaDescription& offered = offer_value.media[index];
    const WebRtcMediaSection* matched_section = nullptr;
    for (const WebRtcMediaSection& section : local_sections) {
      if (!offered.mid.empty() && section.mid == offered.mid) {
        matched_section = &section;
        break;
      }
    }
    if (matched_section == nullptr && offered.mid.empty() &&
        index < local_sections.size()) {
      matched_section = &local_sections[index];
    }

    // Default to a rejected m= line (port=0, kept in offered m= order).
    SdpMediaDescription media;
    media.type = offered.type;
    media.port = 0U;
    media.protocol = offered.protocol;
    media.formats = offered.formats;
    media.rtpmaps = offered.rtpmaps;
    media.mid = offered.mid;
    media.direction = "inactive";

    bool accept = matched_section != nullptr && offered.port != 0U;
    SdpSetup chosen_setup = SdpSetup::kActive;
    if (accept) {
      const SdpSetup* offer_setup =
          effective_setup(offer_value, offered);
      if (offer_setup == nullptr || *offer_setup == SdpSetup::kHoldconn) {
        return invalid_error(__func__,
                             "offer lacks usable a=setup on m= line");
      }
      if (*offer_setup == SdpSetup::kActive) {
        chosen_setup = SdpSetup::kPassive;
      } else if (*offer_setup == SdpSetup::kPassive) {
        chosen_setup = SdpSetup::kActive;
      } else {
        chosen_setup = options.answer_setup;
      }
      // Check setup compatibility also applies to explicit active/passive offer.
      if (*offer_setup == SdpSetup::kActive &&
          chosen_setup != SdpSetup::kPassive) {
        accept = false;
      }
    }

    std::vector<std::string> common_formats;
    if (accept) {
      const std::vector<std::string> local_formats =
          section_formats(*matched_section);
      for (const std::string& fmt : offered.formats) {
        if (std::find(local_formats.begin(), local_formats.end(), fmt) ==
            local_formats.end()) {
          continue;
        }
        SdpMediaDescription single_local;
        single_local.formats = {fmt};
        single_local.rtpmaps = matched_section->codecs;
        if (sdp_negotiate_codec(single_local, offered).ok()) {
          common_formats.push_back(fmt);
        }
      }
      if (common_formats.empty()) accept = false;
    }

    if (!accept) {
      answer.media.push_back(std::move(media));
      continue;
    }

    media.port = options.port;
    media.formats = common_formats;
    media.rtpmaps.clear();
    for (const SdpRtpMap& codec : matched_section->codecs) {
      if (std::find(common_formats.begin(), common_formats.end(),
                    std::to_string(codec.payload_type)) !=
          common_formats.end()) {
        media.rtpmaps.push_back(codec);
      }
    }
    media.fmtp = filter_by_pt(matched_section->fmtp, common_formats);
    media.rtcp_fb =
        filter_by_pt(matched_section->rtcp_fb, common_formats);
    media.direction = intersect_direction(
        normalized_direction(matched_section->direction),
        effective_direction(offer_value, offered));
    media.setup = chosen_setup;
    media.fingerprint = SdpFingerprint{"sha-256", fingerprint.value()};
    media.ice_ufrag = ufrag;
    media.ice_pwd = password;
    media.candidates = sdp_candidates;
    media.rtcp_mux = offered.rtcp_mux && options.rtcp_mux;

    const bool offer_bundled =
        std::find(offer_value.bundle.begin(), offer_value.bundle.end(),
                  media.mid) != offer_value.bundle.end();
    if (offer_bundled && matched_section->bundled && !media.mid.empty()) {
      answer.bundle.push_back(media.mid);
    }
    answer.media.push_back(std::move(media));
  }
  return encode_sdp(answer);
}

Result<std::vector<WebRtcNegotiatedMedia>> webrtc_negotiated_media(
    std::string_view local_sdp, std::string_view remote_sdp) {
  auto local = parse_sdp(local_sdp);
  if (!local) return local.error();
  auto remote = parse_sdp(remote_sdp);
  if (!remote) return remote.error();

  std::vector<WebRtcNegotiatedMedia> out;
  for (std::size_t i = 0U; i < local.value().media.size(); ++i) {
    const SdpMediaDescription& lm = local.value().media[i];
    if (lm.port == 0U) continue;
    const SdpMediaDescription* rm = nullptr;
    if (!lm.mid.empty()) {
      for (const SdpMediaDescription& candidate : remote.value().media) {
        if (candidate.mid == lm.mid) {
          rm = &candidate;
          break;
        }
      }
    } else if (i < remote.value().media.size()) {
      rm = &remote.value().media[i];
    }
    if (rm == nullptr || rm->port == 0U) continue;
    auto codec = sdp_negotiate_codec(lm, *rm);
    if (!codec.ok()) continue;
    const std::string direction = intersect_direction(
        effective_direction(local.value(), lm),
        effective_direction(remote.value(), *rm));
    if (direction == "inactive") continue;

    WebRtcNegotiatedMedia item;
    item.mid = lm.mid;
    item.type = lm.type;
    item.payload_type = codec.value().payload_type;
    item.encoding = codec.value().encoding;
    item.clock_rate = codec.value().clock_rate;
    item.channels = codec.value().channels;
    item.direction = direction;
    item.bundled =
        !item.mid.empty() &&
        std::find(local.value().bundle.begin(), local.value().bundle.end(),
                  item.mid) != local.value().bundle.end() &&
        std::find(remote.value().bundle.begin(), remote.value().bundle.end(),
                  item.mid) != remote.value().bundle.end();
    out.push_back(std::move(item));
  }
  if (out.empty()) {
    return invalid_error(__func__, "no active negotiated media lines");
  }
  return out;
}

Result<bool> webrtc_can_reuse_transport(
    std::string_view old_local_sdp, std::string_view old_remote_sdp,
    std::string_view new_local_sdp, std::string_view new_remote_sdp) {
  auto parse_all = [](std::string_view a, std::string_view b,
                      std::string_view c, std::string_view d,
                      std::array<SdpDescription, 4>* out) -> Result<void> {
    const std::string_view texts[4] = {a, b, c, d};
    for (std::size_t i = 0U; i < 4U; ++i) {
      auto parsed = parse_sdp(texts[i]);
      if (!parsed) return parsed.error();
      (*out)[i] = std::move(parsed).take();
    }
    return {};
  };
  std::array<SdpDescription, 4> sdps;
  auto parsed = parse_all(old_local_sdp, old_remote_sdp, new_local_sdp,
                          new_remote_sdp, &sdps);
  if (!parsed) return parsed.error();

  auto same_transport = [](const SdpDescription& left,
                           const SdpDescription& right) {
    const SdpMediaDescription* lm = transport_media(left);
    const SdpMediaDescription* rm = transport_media(right);
    if (lm == nullptr || rm == nullptr) return false;
    if (effective_ufrag(left, *lm) != effective_ufrag(right, *rm) ||
        effective_pwd(left, *lm) != effective_pwd(right, *rm)) {
      return false;
    }
    const SdpFingerprint* lf = effective_fingerprint(left, *lm);
    const SdpFingerprint* rf = effective_fingerprint(right, *rm);
    if (lf == nullptr || rf == nullptr) {
      return lf == nullptr && rf == nullptr;
    }
    return lf->algorithm == rf->algorithm && lf->value == rf->value;
  };
  return same_transport(sdps[0], sdps[2]) &&
         same_transport(sdps[1], sdps[3]);
}

// ---------------------------------------------------------------------------
// WebRtcSession
// ---------------------------------------------------------------------------

struct WebRtcSession::Impl {
  explicit Impl(const WebRtcSessionOptions& opts) : options(opts) {}

  WebRtcSessionOptions options;
  std::unique_ptr<UdpSocket> socket;
  std::unique_ptr<TurnSession> owned_turn;
  TurnSession* turn = nullptr;  // non-owning; owned_turn or attach_turn_session
  bool selected_via_relay_flag = false;
  IceLocalCredentials local_ice;
  std::vector<IceCandidate> local_candidates;
  std::string local_sdp;
  std::string remote_sdp;
  bool has_local = false;
  bool has_remote = false;
  bool connected = false;
  bool controlling = true;
  std::uint64_t tie_breaker = 1U;
  Endpoint selected_remote;
  IceCredentials ice_credentials;

  std::unique_ptr<DtlsSrtpSession> srtp_session;
  std::vector<WebRtcNegotiatedMedia> negotiated;
  std::map<std::string, std::size_t> mid_index;
  std::map<int, std::vector<std::string>> pt_mids;
  std::map<std::uint32_t, std::string> remote_ssrc_mid;
  std::map<std::string, std::uint32_t> local_default_ssrc;

  std::map<std::uint32_t, SrtpContext> send_rtp_ctxs;
  std::map<std::uint32_t, SrtpContext> recv_rtp_ctxs;
  std::unique_ptr<SrtpContext> rtcp_send_ctx;
  std::unique_ptr<SrtpContext> rtcp_recv_ctx;

  struct CachedRtp {
    std::string mid;
    RtpPacket packet;  // encoded RTP before SRTP, with MID extension
  };
  std::map<std::uint32_t, std::deque<CachedRtp>> retransmit_cache;
  std::map<std::string, std::uint32_t> local_rtx_ssrcs;
  std::map<std::uint32_t, std::uint16_t> local_rtx_seq;
  std::map<std::uint32_t, std::uint32_t> remote_rtx_to_primary;
  std::set<std::string> keyframe_requests;
  std::uint64_t retransmitted_packets = 0U;

  std::uint32_t allocate_unique_ssrc() const {
    for (int attempt = 0; attempt < 16; ++attempt) {
      auto bytes = foundation::secure_random_bytes(4U);
      if (bytes && bytes.value().size() == 4U) {
        const std::uint32_t value =
            read_be32(reinterpret_cast<const char*>(bytes.value().data()));
        if (value == 0U) continue;
        bool used = local_rtx_seq.find(value) != local_rtx_seq.end();
        for (const auto& entry : local_default_ssrc) {
          if (entry.second == value) used = true;
        }
        for (const auto& entry : local_rtx_ssrcs) {
          if (entry.second == value) used = true;
        }
        if (!used) return value;
      }
    }
    return 0x70000000U +
           static_cast<std::uint32_t>(local_rtx_ssrcs.size() + 1U);
  }

  Result<void> add_relay_candidate_from_turn() {
    if (turn == nullptr) {
      return state_error(__func__, "no TURN session attached");
    }
    if (turn->allocation().relay_transport != TurnRelayTransport::kUdp) {
      return invalid_error(__func__,
                           "WebRTC TURN relay requires a UDP allocation");
    }
    const Endpoint& relayed = turn->allocation().relayed;
    if (relayed.host.empty() || relayed.port == 0U) {
      return invalid_error(__func__, "TURN allocation has no relayed address");
    }
    for (const IceCandidate& candidate : local_candidates) {
      if (candidate.type == IceCandidateType::kRelay) return {};
    }
    IceCandidate relay_candidate;
    relay_candidate.type = IceCandidateType::kRelay;
    relay_candidate.foundation = "2";
    relay_candidate.component = 1;
    relay_candidate.endpoint = relayed;
    relay_candidate.base = local_candidates.empty()
                              ? Endpoint{options.bind_address,
                                         socket->port()}
                              : local_candidates.front().endpoint;
    relay_candidate.priority =
        ice_candidate_priority(IceCandidateType::kRelay, 65535U, 1);
    local_candidates.push_back(std::move(relay_candidate));
    return {};
  }

  Result<void> send_leg(const Endpoint& to, std::string_view data,
                        bool via_relay) {
    if (via_relay) {
      if (turn == nullptr) {
        return state_error(__func__, "relay leg requested without TURN");
      }
      return turn->send_channel(to, data);
    }
    auto sent = socket->send_to(to, data.data(), data.size());
    if (!sent) return sent.error();
    if (sent.value() != data.size()) {
      return Error(ErrorCode::kIo, "short datagram write");
    }
    return {};
  }

  Result<void> send_media(std::string_view data) {
    return send_leg(selected_remote, data, selected_via_relay_flag);
  }

  // Retransmits one cached RTP packet over its mid's RTX SSRC (RFC 4588).
  // Cache misses are ignored; returns errors from encoding/protection/sending.
  Result<void> retransmit_one(std::uint32_t primary_ssrc,
                              std::uint16_t original_seq) {
    const auto cache = retransmit_cache.find(primary_ssrc);
    if (cache == retransmit_cache.end()) return {};
    const CachedRtp* found = nullptr;
    for (const CachedRtp& entry : cache->second) {
      if (entry.packet.sequence == original_seq) {
        found = &entry;
        break;
      }
    }
    if (found == nullptr) return {};
    const auto rtx = local_rtx_ssrcs.find(found->mid);
    if (rtx == local_rtx_ssrcs.end()) return {};
    const std::uint32_t rtx_ssrc = rtx->second;

    RtpPacket packet = found->packet;
    packet.ssrc = rtx_ssrc;
    packet.sequence = local_rtx_seq[rtx_ssrc]++;
    std::string payload;
    payload.reserve(2U + found->packet.payload.size());
    payload.push_back(static_cast<char>(original_seq >> 8U));
    payload.push_back(static_cast<char>(original_seq & 0xFFU));
    payload.append(found->packet.payload);
    packet.payload = std::move(payload);

    auto wire = encode_rtp(packet);
    if (!wire) return wire.error();
    auto inserted = send_rtp_ctxs.try_emplace(
        rtx_ssrc, srtp_session->send_keys, srtp_session->suite);
    auto protected_packet =
        inserted.first->second.protect_rtp(wire.value());
    if (!protected_packet) return protected_packet.error();
    auto sent = send_media(protected_packet.value());
    if (!sent) return sent.error();
    ++retransmitted_packets;
    return {};
  }

  std::string default_mid() const {
    for (const WebRtcNegotiatedMedia& media : negotiated) {
      if (media.bundled) return media.mid;
    }
    return negotiated.empty() ? std::string() : negotiated.front().mid;
  }

  const WebRtcNegotiatedMedia* media_for_mid(const std::string& mid) const {
    const auto it = mid_index.find(mid);
    if (it == mid_index.end()) return nullptr;
    return &negotiated[it->second];
  }

  void rebuild_maps() {
    mid_index.clear();
    pt_mids.clear();
    for (std::size_t i = 0U; i < negotiated.size(); ++i) {
      const WebRtcNegotiatedMedia& media = negotiated[i];
      if (!media.mid.empty()) mid_index[media.mid] = i;
      pt_mids[media.payload_type].push_back(media.mid);
    }
    for (auto it = remote_ssrc_mid.begin(); it != remote_ssrc_mid.end();) {
      if (media_for_mid(it->second) == nullptr) {
        it = remote_ssrc_mid.erase(it);
      } else {
        ++it;
      }
    }
    for (auto it = remote_rtx_to_primary.begin();
         it != remote_rtx_to_primary.end();) {
      if (remote_ssrc_mid.find(it->second) == remote_ssrc_mid.end()) {
        it = remote_rtx_to_primary.erase(it);
      } else {
        ++it;
      }
    }
  }

  void load_ice_credentials_from_remote() {
    auto remote = parse_sdp(remote_sdp);
    ice_credentials.local_ufrag = local_ice.ufrag;
    ice_credentials.local_password = local_ice.password;
    ice_credentials.remote_ufrag.clear();
    ice_credentials.remote_password.clear();
    if (remote && !remote.value().media.empty()) {
      const SdpMediaDescription* tm = transport_media(remote.value());
      if (tm != nullptr) {
        ice_credentials.remote_ufrag = effective_ufrag(remote.value(), *tm);
        ice_credentials.remote_password = effective_pwd(remote.value(), *tm);
      }
    }
  }

  foundation::Result<std::vector<Endpoint>> collect_remote_endpoints() const {
    auto remote = parse_sdp(remote_sdp);
    if (!remote) return remote.error();
    std::vector<Endpoint> endpoints;
    std::set<std::string> seen;
    auto add = [&](const Endpoint& ep) {
      if (ep.host.empty() || ep.port == 0U) return;
      const std::string key = endpoint_key(ep);
      if (seen.insert(key).second) endpoints.push_back(ep);
    };
    for (const SdpMediaDescription& media : remote.value().media) {
      if (media.port == 0U) continue;
      for (const SdpIceCandidate& candidate : media.candidates) {
        if (candidate.transport != "udp") continue;
        add({candidate.address, candidate.port});
      }
    }
    if (endpoints.empty()) {
      for (const SdpMediaDescription& media : remote.value().media) {
        if (media.port == 0U) continue;
        const std::string address = media.connection_address.empty()
                                        ? remote.value().connection_address
                                        : media.connection_address;
        add({address, media.port});
      }
    }
    return endpoints;
  }

  foundation::Result<void> run_ice() {
    auto endpoints = collect_remote_endpoints();
    if (!endpoints) return endpoints.error();
    if (endpoints.value().empty()) {
      return invalid_error(__func__,
                           "remote SDP has no usable ICE candidates");
    }
    auto local_parsed = parse_sdp(local_sdp);
    if (!local_parsed) return local_parsed.error();
    if (!ice_credentials.local_ufrag.empty() &&
        effective_ufrag(local_parsed.value(), local_parsed.value().media.front()) !=
            ice_credentials.local_ufrag) {
      return invalid_error(__func__, "local SDP ICE credentials mismatch");
    }

    struct ActiveCheck {
      Endpoint remote;
      std::array<std::uint8_t, 12> txid{};
      bool in_flight = false;
      bool nomination = false;
      bool valid = false;
      bool via_relay = false;
      std::uint32_t local_priority = 0U;
      std::int64_t next_send_ms = 0U;
    };

    std::vector<ActiveCheck> checks;
    const std::int64_t start = steady_ms();
    const int ta_ms = std::max(1, options.ice_ta_ms);
    const int rto_ms = std::max(20, options.ice_rto_ms);
    const std::int64_t deadline =
        start + std::max(200, options.ice_timeout_ms);
    for (const Endpoint& remote : endpoints.value()) {
      for (const IceCandidate& lc : local_candidates) {
        if (lc.type != IceCandidateType::kHost &&
            lc.type != IceCandidateType::kRelay) {
          continue;
        }
        if (lc.type == IceCandidateType::kRelay && turn == nullptr) continue;
        ActiveCheck check;
        check.remote = remote;
        check.via_relay = (lc.type == IceCandidateType::kRelay);
        check.local_priority =
            lc.priority != 0U
                ? lc.priority
                : ice_candidate_priority(lc.type, 65535U, 1);
        check.next_send_ms =
            start + static_cast<std::int64_t>(checks.size()) * ta_ms;
        checks.push_back(check);
      }
    }

    IceCredentials creds = ice_credentials;
    bool is_controlling = options.controlling;
    ActiveCheck nomination;
    bool nomination_in_flight = false;

    std::optional<Endpoint> chosen;
    bool chosen_via_relay = false;

    auto reset_for_role_flip = [&]() {
      is_controlling = !is_controlling;
      nomination_in_flight = false;
      nomination.in_flight = false;
      for (ActiveCheck& check : checks) {
        check.in_flight = false;
        check.nomination = false;
        check.valid = false;
        check.next_send_ms = steady_ms();
      }
    };

    auto send_check = [&](ActiveCheck& check,
                          bool use_candidate) -> Result<void> {
      IceCheckOptions check_options;
      check_options.controlling = is_controlling;
      check_options.tie_breaker = tie_breaker;
      check_options.use_candidate = use_candidate;
      auto packet = ice_build_binding_request_packet(
          check.local_priority, creds, check_options, &check.txid);
      if (!packet) return packet.error();
      auto sent = send_leg(check.remote, packet.value(), check.via_relay);
      if (!sent) return sent.error();
      check.in_flight = true;
      check.nomination = use_candidate;
      check.next_send_ms = steady_ms() + rto_ms;
      return Result<void>();
    };

    auto handle_datagram = [&](std::string_view datagram, const Endpoint& from,
                               bool via_relay) -> Result<void> {
      if (!ice_is_stun(datagram)) return {};
      auto inbound = ice_process_binding_datagram(
          datagram, from, creds, is_controlling, tie_breaker);
      if (!inbound) return inbound.error();
      if (inbound.value().has_value()) {
        const IceBindingPacket& packet = inbound.value().value();
        auto replied = send_leg(packet.inbound.from, packet.reply, via_relay);
        if (!replied) return replied.error();
        if (packet.inbound.role_flip) reset_for_role_flip();
        if (packet.inbound.use_candidate && !is_controlling &&
            !packet.inbound.role_flip) {
          chosen = packet.inbound.from;
          chosen_via_relay = via_relay;
        }
        return {};
      }
      bool role_flipped = false;
      for (ActiveCheck& check : checks) {
        if (!check.in_flight || check.via_relay != via_relay) continue;
        auto classified = ice_classify_binding_response_packet(
            datagram, from, check.remote, check.txid, creds);
        if (!classified || !classified.value().has_value()) continue;
        const IceCheckResult& result = classified.value().value();
        if (result.role_conflict) {
          reset_for_role_flip();
          role_flipped = true;
          break;
        }
        if (result.succeeded) {
          check.valid = true;
          check.in_flight = false;
          if (check.nomination && is_controlling) {
            chosen = check.remote;
            chosen_via_relay = via_relay;
          }
        }
        break;
      }
      if (role_flipped || !nomination_in_flight ||
          nomination.via_relay != via_relay) {
        return {};
      }
      auto nom_classified = ice_classify_binding_response_packet(
          datagram, from, nomination.remote, nomination.txid, creds);
      if (nom_classified && nom_classified.value().has_value()) {
        const IceCheckResult& result = nom_classified.value().value();
        if (result.role_conflict) {
          reset_for_role_flip();
        } else if (result.succeeded && is_controlling) {
          chosen = nomination.remote;
          chosen_via_relay = nomination.via_relay;
        }
      }
      return {};
    };

    while (!chosen.has_value() && steady_ms() < deadline) {
      const std::int64_t now = steady_ms();

      // 1. Retransmit or start outgoing checks.
      if (!nomination_in_flight) {
        for (ActiveCheck& check : checks) {
          if (check.valid) continue;
          if (now < check.next_send_ms) continue;
          const bool use_cand =
              is_controlling && options.aggressive_nomination;
          auto sent = send_check(check, use_cand);
          if (!sent) return sent.error();
        }
      }
      if (is_controlling && !options.aggressive_nomination &&
          !nomination_in_flight) {
        for (const ActiveCheck& check : checks) {
          if (!check.valid) continue;
          nomination = ActiveCheck{};
          nomination.remote = check.remote;
          nomination.via_relay = check.via_relay;
          nomination.local_priority = check.local_priority;
          nomination.next_send_ms = now;
          nomination_in_flight = true;
          break;
        }
      }
      if (nomination_in_flight) {
        if (now >= nomination.next_send_ms) {
          auto sent = send_check(nomination, true);
          if (!sent) return sent.error();
        }
      }

      // 2. Read one datagram from either the direct socket or TURN relay.
      const std::int64_t remaining = deadline - steady_ms();
      if (remaining <= 0) break;
      const int wait_ms = static_cast<int>(std::min<std::int64_t>(remaining, 5));
      std::array<char, 65536> buffer{};
      Endpoint from;
      if (turn == nullptr) {
        const IoResult received = socket->receive_from(
            buffer.data(), buffer.size(), wait_ms, &from);
        if (received.status == IoStatus::kOk && received.bytes > 0U) {
          auto handled = handle_datagram(
              std::string_view(buffer.data(), received.bytes), from, false);
          if (!handled) return handled.error();
        }
      } else {
        const IoResult received = socket->receive_from(
            buffer.data(), buffer.size(), 0, &from);
        if (received.status == IoStatus::kOk && received.bytes > 0U) {
          auto handled = handle_datagram(
              std::string_view(buffer.data(), received.bytes), from, false);
          if (!handled) return handled.error();
        }
        if (!chosen.has_value()) {
          auto relayed = turn->receive(std::max(1, wait_ms));
          if (!relayed) return relayed.error();
          if (relayed.value().has_value() &&
              !relayed.value()->payload.empty()) {
            auto handled = handle_datagram(
                relayed.value()->payload, relayed.value()->peer, true);
            if (!handled) return handled.error();
          }
        }
      }
    }

    if (!chosen.has_value()) {
      return Error(ErrorCode::kIo,
                   "WebRtcSession::connect: ICE nomination timed out");
    }
    this->controlling = is_controlling;
    selected_remote = *chosen;
    selected_via_relay_flag = chosen_via_relay;
    return {};
  }

  foundation::Result<void> run_dtls_and_keys() {
    if (!dtls_available()) {
      return Error(ErrorCode::kNotConfigured,
                   "WebRtcSession requires an OpenSSL DTLS backend");
    }
    DtlsOptions dtls_options = options.dtls;
    if (dtls_options.handshake_timeout_ms <= 0) {
      dtls_options.handshake_timeout_ms = 5000;
    }
    foundation::Result<DtlsSrtpSession> negotiated_dtls =
        Error(ErrorCode::kNotConfigured, "uninitialized DTLS handshake");
    if (selected_via_relay_flag) {
      if (turn == nullptr) {
        return state_error(__func__, "relay pair selected without TURN");
      }
      DtlsDatagramTransport transport;
      transport.send = [this](const Endpoint& to,
                              std::string_view data) -> Result<void> {
        return turn->send_channel(to, data);
      };
      transport.receive = [this](int timeout_ms)
          -> Result<std::optional<std::pair<std::string, Endpoint>>> {
        auto received = turn->receive(timeout_ms);
        if (!received) return received.error();
        if (!received.value().has_value()) {
          return std::optional<std::pair<std::string, Endpoint>>{};
        }
        return std::optional<std::pair<std::string, Endpoint>>{
            std::make_pair(std::move(received.value()->payload),
                           received.value()->peer)};
      };
      negotiated_dtls = dtls_srtp_handshake(
          transport, selected_remote, local_sdp, remote_sdp, dtls_options,
          options.srtp_suites);
    } else {
      negotiated_dtls = dtls_srtp_handshake(
          *socket, selected_remote, local_sdp, remote_sdp, dtls_options,
          options.srtp_suites);
    }
    if (!negotiated_dtls) return negotiated_dtls.error();
    DtlsSrtpSession session = std::move(negotiated_dtls).take();
    const Endpoint dtls_peer = session.dtls.peer();
    if (!same_endpoint_addr(dtls_peer, selected_remote)) {
      return invalid_error(__func__,
                           "DTLS peer endpoint differs from selected ICE remote");
    }
    auto media = webrtc_negotiated_media(local_sdp, remote_sdp);
    if (!media) return media.error();

    srtp_session =
        std::make_unique<DtlsSrtpSession>(std::move(session));
    negotiated = std::move(media).take();
    rebuild_maps();
    rtcp_send_ctx = std::make_unique<SrtpContext>(
        srtp_session->send_keys, srtp_session->suite);
    rtcp_recv_ctx = std::make_unique<SrtpContext>(
        srtp_session->receive_keys, srtp_session->suite);
    load_ice_credentials_from_remote();
    connected = true;
    return {};
  }
};

WebRtcSession::WebRtcSession() = default;
WebRtcSession::~WebRtcSession() = default;
WebRtcSession::WebRtcSession(WebRtcSession&&) noexcept = default;
WebRtcSession& WebRtcSession::operator=(WebRtcSession&&) noexcept = default;

Result<WebRtcSession> WebRtcSession::create(
    const WebRtcSessionOptions& options) {
  if (options.bind_address.empty()) {
    return invalid_error(__func__, "bind_address is empty");
  }
  if (options.mid_extension_id > 14U) {
    return invalid_error(__func__,
                         "mid_extension_id must be 0..14 (15 is reserved)");
  }
  auto bound = UdpSocket::bind({options.bind_address, 0U});
  if (!bound) return bound.error();

  WebRtcSession session;
  session.impl_ = std::make_unique<Impl>(options);
  session.impl_->socket = std::move(bound).take();
  session.impl_->controlling = options.controlling;
  session.impl_->tie_breaker = ice_random_tie_breaker();
  if (session.impl_->tie_breaker == 0U) session.impl_->tie_breaker = 1U;

  auto credentials = webrtc_generate_ice_credentials();
  if (!credentials) return credentials.error();
  session.impl_->local_ice = std::move(credentials).take();

  std::string advertise_host = options.bind_address;
  if (advertise_host == "0.0.0.0" || advertise_host == "::" ||
      advertise_host.empty()) {
    advertise_host.clear();
    auto interfaces = local_interfaces();
    if (interfaces && !interfaces.value().empty()) {
      advertise_host = interfaces.value().front().host;
    } else {
      advertise_host = "127.0.0.1";
    }
  }
  IceCandidate host_candidate;
  host_candidate.type = IceCandidateType::kHost;
  host_candidate.foundation = "1";
  host_candidate.component = 1;
  host_candidate.endpoint = {advertise_host, session.impl_->socket->port()};
  host_candidate.base = {options.bind_address,
                         session.impl_->socket->port()};
  host_candidate.priority =
      ice_candidate_priority(IceCandidateType::kHost, 65535U, 1);
  if (!options.relay_only) {
    session.impl_->local_candidates.push_back(std::move(host_candidate));
  }
  if (options.turn_server.port != 0U &&
      !options.turn_options.username.empty()) {
    if (options.turn_options.relay_transport != TurnRelayTransport::kUdp) {
      return invalid_error(__func__,
                           "WebRTC TURN relay requires a UDP allocation");
    }
    auto allocated = TurnSession::allocate(options.turn_server,
                                           options.turn_options);
    if (!allocated) return allocated.error();
    session.impl_->owned_turn =
        std::make_unique<TurnSession>(std::move(allocated).take());
    session.impl_->turn = session.impl_->owned_turn.get();
    auto added = session.impl_->add_relay_candidate_from_turn();
    if (!added) return added.error();
  }
  return session;
}

Result<std::string> WebRtcSession::create_offer(
    const std::vector<WebRtcMediaSection>& sections,
    const WebRtcSdpOptions& sdp_options) {
  if (impl_->has_local) {
    return state_error(__func__, "local offer was already created");
  }
  if (impl_->options.relay_only && impl_->turn == nullptr) {
    return state_error(__func__, "relay_only requires a TURN session");
  }
  if (impl_->local_candidates.empty()) {
    return state_error(__func__, "no local ICE candidates available");
  }
  WebRtcSdpOptions opts = sdp_options;
  opts.dtls = sdp_options.dtls;
  opts.local_candidates = impl_->local_candidates;
  opts.ice_ufrag = impl_->local_ice.ufrag;
  opts.ice_password = impl_->local_ice.password;
  if (opts.connection_address.empty()) {
    opts.connection_address = impl_->local_candidates.front().endpoint.host;
  }
  // Advertise the actual bound socket port (BUNDLE transport port).
  opts.port = impl_->options.relay_only
                  ? impl_->local_candidates.front().endpoint.port
                  : impl_->socket->port();
  auto offer = webrtc_make_offer(sections, opts);
  if (!offer) return offer.error();
  impl_->local_sdp = offer.value();
  impl_->has_local = true;
  return offer;
}

Result<std::string> WebRtcSession::create_answer(
    std::string_view offer_sdp,
    const std::vector<WebRtcMediaSection>& local_sections,
    const WebRtcSdpOptions& sdp_options) {
  if (impl_->has_local) {
    return state_error(__func__, "local description was already created");
  }
  if (impl_->options.relay_only && impl_->turn == nullptr) {
    return state_error(__func__, "relay_only requires a TURN session");
  }
  if (impl_->local_candidates.empty()) {
    return state_error(__func__, "no local ICE candidates available");
  }
  WebRtcSdpOptions opts = sdp_options;
  opts.dtls = sdp_options.dtls;
  opts.answer_setup = impl_->options.answer_setup;
  opts.local_candidates = impl_->local_candidates;
  opts.ice_ufrag = impl_->local_ice.ufrag;
  opts.ice_password = impl_->local_ice.password;
  if (opts.connection_address.empty()) {
    opts.connection_address = impl_->local_candidates.front().endpoint.host;
  }
  opts.port = impl_->options.relay_only
                  ? impl_->local_candidates.front().endpoint.port
                  : impl_->socket->port();
  auto answer = webrtc_make_answer(offer_sdp, local_sections, opts);
  if (!answer) return answer.error();

  impl_->local_sdp = answer.value();
  impl_->remote_sdp = std::string(offer_sdp);
  impl_->has_local = true;
  impl_->has_remote = true;
  impl_->load_ice_credentials_from_remote();
  return answer;
}

Result<void> WebRtcSession::set_remote_description(
    std::string_view remote_sdp) {
  if (!impl_->has_local || impl_->local_sdp.empty()) {
    return state_error(__func__, "create_offer() must run first");
  }
  if (impl_->connected) {
    return state_error(__func__, "session is already connected");
  }
  auto remote = parse_sdp(remote_sdp);
  if (!remote) return remote.error();
  auto ready = check_ice_and_dtls_remote(remote.value());
  if (!ready) return ready.error();
  auto media = webrtc_negotiated_media(impl_->local_sdp, remote_sdp);
  if (!media) return media.error();
  impl_->remote_sdp = std::string(remote_sdp);
  impl_->has_remote = true;
  impl_->load_ice_credentials_from_remote();
  return {};
}

Result<void> WebRtcSession::connect() {
  if (impl_->connected) return {};
  if (!impl_->has_local || !impl_->has_remote) {
    return state_error(__func__,
                       "both local and remote descriptions are required");
  }
  if (!dtls_available()) {
    return Error(ErrorCode::kNotConfigured,
                 "WebRtcSession requires an OpenSSL DTLS backend");
  }
  if (impl_->ice_credentials.remote_ufrag.empty()) {
    impl_->load_ice_credentials_from_remote();
  }
  if (impl_->ice_credentials.remote_ufrag.empty() ||
      impl_->ice_credentials.remote_password.empty()) {
    return invalid_error(__func__, "remote ICE credentials are incomplete");
  }
  if (impl_->options.relay_only && impl_->turn == nullptr) {
    return state_error(__func__, "relay_only requires a TURN session");
  }
  auto ice = impl_->run_ice();
  if (!ice) return ice.error();
  return impl_->run_dtls_and_keys();
}

foundation::Result<void> WebRtcSession::attach_turn_session(
    TurnSession& turn) {
  if (impl_->connected || impl_->has_local) {
    return state_error(__func__,
                       "attach_turn_session must run before SDP creation");
  }
  if (turn.allocation().relay_transport != TurnRelayTransport::kUdp) {
    return invalid_error(__func__,
                         "WebRTC TURN relay requires a UDP allocation");
  }
  impl_->turn = &turn;
  return impl_->add_relay_candidate_from_turn();
}

bool WebRtcSession::selected_via_relay() const noexcept {
  return impl_->selected_via_relay_flag;
}

bool WebRtcSession::connected() const noexcept { return impl_->connected; }

bool WebRtcSession::ice_controlling() const noexcept {
  return impl_->controlling;
}

SrtpSuite WebRtcSession::srtp_suite() const noexcept {
  return impl_->srtp_session ? impl_->srtp_session->suite
                             : SrtpSuite::kAes128CmSha1_80;
}

std::uint16_t WebRtcSession::local_port() const noexcept {
  return impl_->socket ? impl_->socket->port() : 0U;
}

Endpoint WebRtcSession::local_candidate_endpoint() const {
  return impl_->local_candidates.empty()
             ? Endpoint{}
             : impl_->local_candidates.front().endpoint;
}

Endpoint WebRtcSession::selected_remote() const {
  return impl_->selected_remote;
}

const std::vector<IceCandidate>& WebRtcSession::local_candidates() const {
  return impl_->local_candidates;
}

const std::string& WebRtcSession::local_ice_ufrag() const {
  return impl_->local_ice.ufrag;
}

const std::string& WebRtcSession::local_ice_password() const {
  return impl_->local_ice.password;
}

Result<void> WebRtcSession::set_remote_ssrc(const std::string& mid,
                                           std::uint32_t ssrc) {
  if (ssrc == 0U) {
    return invalid_error(__func__, "SSRC must be non-zero");
  }
  if (impl_->media_for_mid(mid) == nullptr) {
    return invalid_error(__func__, "mid is not a negotiated media line: " + mid);
  }
  impl_->remote_ssrc_mid[ssrc] = mid;
  return {};
}

Result<void> WebRtcSession::set_remote_rtx_ssrc(const std::string& mid,
                                                std::uint32_t primary_ssrc,
                                                std::uint32_t rtx_ssrc) {
  if (!impl_->options.enable_rtx) {
    return state_error(__func__, "RTX is not enabled");
  }
  if (primary_ssrc == 0U || rtx_ssrc == 0U || primary_ssrc == rtx_ssrc) {
    return invalid_error(__func__, "primary and RTX SSRCs must be distinct");
  }
  if (impl_->media_for_mid(mid) == nullptr) {
    return invalid_error(__func__, "mid is not a negotiated media line: " + mid);
  }
  impl_->remote_rtx_to_primary[rtx_ssrc] = primary_ssrc;
  impl_->remote_ssrc_mid[primary_ssrc] = mid;
  return {};
}

std::uint32_t WebRtcSession::local_rtx_ssrc(const std::string& mid) const {
  const auto found = impl_->local_rtx_ssrcs.find(mid);
  return found == impl_->local_rtx_ssrcs.end() ? 0U : found->second;
}

Result<void> WebRtcSession::send_nack(
    const std::string& mid, std::uint32_t media_ssrc,
    const std::vector<std::uint16_t>& lost_sequences) {
  if (!impl_->connected) {
    return state_error(__func__, "session is not connected");
  }
  if (impl_->media_for_mid(mid) == nullptr) {
    return invalid_error(__func__, "unknown negotiated mid: " + mid);
  }
  auto fci = rtcp_build_nack_fci(lost_sequences);
  if (!fci) return fci.error();
  RtcpPacket packet;
  packet.packet_type = kRtcpTypeRtpfb;
  packet.subtype_or_fmt = kRtcpFmtNack;
  const auto sender = impl_->local_default_ssrc.find(mid);
  packet.ssrc = sender != impl_->local_default_ssrc.end() ? sender->second : 0U;
  packet.media_ssrc = media_ssrc;
  packet.fci = std::move(fci).take();
  auto wire = encode_rtcp_packet(packet);
  if (!wire) return wire.error();
  return send_rtcp(mid, wire.value());
}

Result<void> WebRtcSession::send_pli(const std::string& mid,
                                     std::uint32_t media_ssrc) {
  if (!impl_->connected) {
    return state_error(__func__, "session is not connected");
  }
  if (impl_->media_for_mid(mid) == nullptr) {
    return invalid_error(__func__, "unknown negotiated mid: " + mid);
  }
  RtcpPacket packet;
  packet.packet_type = kRtcpTypePsfb;
  packet.subtype_or_fmt = kRtcpFmtPli;
  const auto sender = impl_->local_default_ssrc.find(mid);
  packet.ssrc = sender != impl_->local_default_ssrc.end() ? sender->second : 0U;
  packet.media_ssrc = media_ssrc;
  auto wire = encode_rtcp_packet(packet);
  if (!wire) return wire.error();
  return send_rtcp(mid, wire.value());
}

Result<void> WebRtcSession::send_fir(const std::string& mid,
                                     std::uint32_t media_ssrc,
                                     std::uint8_t sequence_number) {
  if (!impl_->connected) {
    return state_error(__func__, "session is not connected");
  }
  if (impl_->media_for_mid(mid) == nullptr) {
    return invalid_error(__func__, "unknown negotiated mid: " + mid);
  }
  auto fci = rtcp_build_fir_fci({{media_ssrc, sequence_number}});
  if (!fci) return fci.error();
  RtcpPacket packet;
  packet.packet_type = kRtcpTypePsfb;
  packet.subtype_or_fmt = kRtcpFmtFir;
  const auto sender = impl_->local_default_ssrc.find(mid);
  packet.ssrc = sender != impl_->local_default_ssrc.end() ? sender->second : 0U;
  packet.media_ssrc = media_ssrc;
  packet.fci = std::move(fci).take();
  auto wire = encode_rtcp_packet(packet);
  if (!wire) return wire.error();
  return send_rtcp(mid, wire.value());
}

bool WebRtcSession::keyframe_requested(const std::string& mid) const {
  if (mid.empty()) return !impl_->keyframe_requests.empty();
  return impl_->keyframe_requests.find(mid) != impl_->keyframe_requests.end();
}

std::vector<std::string> WebRtcSession::take_keyframe_requests() {
  std::vector<std::string> result(impl_->keyframe_requests.begin(),
                                  impl_->keyframe_requests.end());
  impl_->keyframe_requests.clear();
  return result;
}

std::uint64_t WebRtcSession::retransmitted_packets() const noexcept {
  return impl_->retransmitted_packets;
}

Result<void> WebRtcSession::send_rtp(const std::string& mid, RtpPacket packet) {
  if (!impl_->connected) {
    return state_error(__func__, "session is not connected");
  }
  const WebRtcNegotiatedMedia* media = impl_->media_for_mid(mid);
  if (media == nullptr) {
    return invalid_error(__func__, "unknown negotiated mid: " + mid);
  }
  if (media->direction == "recvonly") {
    return state_error(__func__, "media direction recvonly cannot send RTP");
  }
  packet.payload_type = static_cast<std::uint8_t>(media->payload_type);
  if (packet.ssrc == 0U) {
    auto found = impl_->local_default_ssrc.find(mid);
    if (found == impl_->local_default_ssrc.end()) {
      std::uint32_t generated = 0U;
      for (int attempt = 0; attempt < 8; ++attempt) {
        auto bytes = foundation::secure_random_bytes(4U);
        if (bytes && bytes.value().size() == 4U) {
          generated = read_be32(
              reinterpret_cast<const char*>(bytes.value().data()));
        }
        if (generated != 0U) break;
      }
      if (generated == 0U) {
        generated = 0x10000000U +
                    static_cast<std::uint32_t>(impl_->local_default_ssrc.size()) +
                    1U;
      }
      found = impl_->local_default_ssrc.emplace(mid, generated).first;
    }
    packet.ssrc = found->second;
  }
  if (impl_->options.mid_extension_id != 0U) {
    auto mid_ext = rtp_set_mid_extension(
        packet, impl_->options.mid_extension_id, mid);
    if (!mid_ext) return mid_ext.error();
  }
  auto wire = encode_rtp(packet);
  if (!wire) return wire.error();
  if (impl_->options.enable_rtx &&
      impl_->options.retransmission_cache_size > 0U) {
    auto rtx = impl_->local_rtx_ssrcs.find(mid);
    if (rtx == impl_->local_rtx_ssrcs.end()) {
      const std::uint32_t generated = impl_->allocate_unique_ssrc();
      if (generated == 0U) {
        return state_error(__func__, "cannot allocate an RTX SSRC");
      }
      rtx = impl_->local_rtx_ssrcs.emplace(mid, generated).first;
      impl_->local_rtx_seq.emplace(generated, std::uint16_t{1U});
    }
    auto& cache = impl_->retransmit_cache[packet.ssrc];
    cache.push_back(Impl::CachedRtp{mid, packet});
    while (cache.size() > impl_->options.retransmission_cache_size) {
      cache.pop_front();
    }
  }
  auto inserted = impl_->send_rtp_ctxs.try_emplace(
      packet.ssrc, impl_->srtp_session->send_keys, impl_->srtp_session->suite);
  auto protected_packet = inserted.first->second.protect_rtp(wire.value());
  if (!protected_packet) return protected_packet.error();
  return impl_->send_media(protected_packet.value());
}

Result<void> WebRtcSession::send_rtcp(std::string_view mid,
                                     std::string_view plain_rtcp) {
  if (!impl_->connected) {
    return state_error(__func__, "session is not connected");
  }
  if (impl_->media_for_mid(std::string(mid)) == nullptr) {
    return invalid_error(__func__, "unknown negotiated mid: " +
                                      std::string(mid));
  }
  if (plain_rtcp.empty()) {
    return invalid_error(__func__, "empty RTCP packet");
  }
  auto protected_packet = impl_->rtcp_send_ctx->protect_rtcp(plain_rtcp);
  if (!protected_packet) return protected_packet.error();
  return impl_->send_media(protected_packet.value());
}

Result<std::optional<WebRtcInboundPacket>> WebRtcSession::receive(
    int timeout_ms) {
  if (!impl_->connected) {
    return state_error(__func__, "session is not connected");
  }
  const std::int64_t deadline = steady_ms() + std::max(0, timeout_ms);
  std::vector<char> buffer(65536U);
  std::string relay_storage;
  for (;;) {
    const std::int64_t remaining = deadline - steady_ms();
    const int wait_ms =
        timeout_ms <= 0
            ? 0
            : (remaining <= 0 ? 0
                              : static_cast<int>(
                                    std::min<std::int64_t>(remaining, 60000)));
    Endpoint from;
    std::string_view datagram;
    if (impl_->selected_via_relay_flag && impl_->turn != nullptr) {
      auto relayed = impl_->turn->receive(wait_ms);
      if (!relayed) return relayed.error();
      if (!relayed.value().has_value() ||
          relayed.value()->payload.size() < 2U) {
        if (timeout_ms <= 0 || steady_ms() >= deadline) {
          return std::optional<WebRtcInboundPacket>(std::nullopt);
        }
        continue;
      }
      relay_storage = std::move(relayed.value()->payload);
      from = relayed.value()->peer;
      datagram = relay_storage;
    } else {
      const IoResult received = impl_->socket->receive_from(
          buffer.data(), buffer.size(), wait_ms, &from);
      if (received.status != IoStatus::kOk) {
        return std::optional<WebRtcInboundPacket>(std::nullopt);
      }
      if (received.bytes < 2U) {
        if (timeout_ms <= 0) {
          return std::optional<WebRtcInboundPacket>(std::nullopt);
        }
        continue;
      }
      datagram = std::string_view(buffer.data(), received.bytes);
    }
    const std::uint8_t b0 = static_cast<std::uint8_t>(datagram[0]);
    const std::uint8_t b1 = static_cast<std::uint8_t>(datagram[1]);

    if (ice_is_stun(datagram)) {
      auto inbound = ice_process_binding_datagram(
          datagram, from, impl_->ice_credentials, impl_->controlling,
          impl_->tie_breaker);
      if (inbound && inbound.value().has_value()) {
        const IceBindingPacket& packet = inbound.value().value();
        auto replied = impl_->send_leg(
            packet.inbound.from, packet.reply, impl_->selected_via_relay_flag);
        if (!replied) return replied.error();
        if (packet.inbound.role_flip) impl_->controlling = !impl_->controlling;
      }
      continue;
    }

    if ((b0 & 0xC0U) != 0x80U) {
      // DTLS records or other non-media packets on the shared socket.
      continue;
    }

    if (b1 >= 192U && b1 <= 223U) {
      auto plain = impl_->rtcp_recv_ctx->unprotect_rtcp(datagram);
      if (!plain) return plain.error();
      auto rtcp = decode_rtcp_compound(plain.value());
      if (!rtcp) return rtcp.error();
      WebRtcInboundPacket packet;
      packet.type = WebRtcInboundType::kRtcp;
      packet.rtcp = std::move(rtcp).take();
      for (const RtcpPacket& sub : packet.rtcp) {
        const auto found = impl_->remote_ssrc_mid.find(sub.ssrc);
        if (found != impl_->remote_ssrc_mid.end()) {
          packet.mid = found->second;
          break;
        }
      }
      if (packet.mid.empty()) packet.mid = impl_->default_mid();
      for (const RtcpPacket& sub : packet.rtcp) {
        if (sub.packet_type == kRtcpTypeRtpfb &&
            sub.subtype_or_fmt == kRtcpFmtNack &&
            impl_->options.enable_rtx) {
          auto pairs = rtcp_parse_nack_fci(sub.fci);
          if (!pairs) return pairs.error();
          for (const RtcpNackPair& pair : pairs.value()) {
            for (std::uint16_t seq : rtcp_nack_pair_sequences(pair)) {
              auto resent = impl_->retransmit_one(sub.media_ssrc, seq);
              if (!resent) return resent.error();
            }
          }
        } else if (sub.packet_type == kRtcpTypePsfb &&
                   (sub.subtype_or_fmt == kRtcpFmtPli ||
                    sub.subtype_or_fmt == kRtcpFmtFir) &&
                   !packet.mid.empty()) {
          impl_->keyframe_requests.insert(packet.mid);
        }
      }
      return std::optional<WebRtcInboundPacket>(std::move(packet));
    }

    if (datagram.size() < kRtpFixedHeaderBytes) {
      if (timeout_ms == 0) return std::optional<WebRtcInboundPacket>(std::nullopt);
      continue;
    }
    const std::uint32_t ssrc = read_be32(datagram.data() + 8U);
    auto inserted = impl_->recv_rtp_ctxs.try_emplace(
        ssrc, impl_->srtp_session->receive_keys, impl_->srtp_session->suite);
    auto plain = inserted.first->second.unprotect_rtp(datagram);
    if (!plain) return plain.error();

    auto rtp = decode_rtp(plain.value());
    if (!rtp) return rtp.error();

    std::uint32_t media_ssrc = ssrc;
    bool retransmitted = false;
    if (impl_->options.enable_rtx) {
      const auto rtx = impl_->remote_rtx_to_primary.find(ssrc);
      if (rtx != impl_->remote_rtx_to_primary.end()) {
        // RFC 4588: first two payload octets carry the original sequence number.
        if (rtp.value().payload.size() < 2U) {
          if (timeout_ms == 0) {
            return std::optional<WebRtcInboundPacket>(std::nullopt);
          }
          continue;
        }
        const std::uint16_t osn = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(
                 static_cast<std::uint8_t>(rtp.value().payload[0])) << 8U) |
            static_cast<std::uint8_t>(rtp.value().payload[1]));
        rtp.value().payload.erase(0U, 2U);
        rtp.value().sequence = osn;
        rtp.value().ssrc = rtx->second;
        media_ssrc = rtx->second;
        retransmitted = true;
      }
    }

    std::string mid;
    if (impl_->options.mid_extension_id != 0U) {
      auto ext_mid = rtp_mid_extension(rtp.value(),
                                       impl_->options.mid_extension_id);
      if (!ext_mid) return ext_mid.error();
      if (ext_mid.value().has_value()) {
        const std::string candidate_mid = *ext_mid.value();
        if (impl_->media_for_mid(candidate_mid) == nullptr) {
          // BUNDLE packets addressed to an unknown m= line are discarded.
          if (timeout_ms == 0) {
            return std::optional<WebRtcInboundPacket>(std::nullopt);
          }
          continue;
        }
        mid = candidate_mid;
      }
    }
    if (mid.empty()) {
      const auto known = impl_->remote_ssrc_mid.find(media_ssrc);
      if (known != impl_->remote_ssrc_mid.end()) mid = known->second;
    }
    if (mid.empty()) {
      const auto by_pt = impl_->pt_mids.find(rtp.value().payload_type);
      if (by_pt != impl_->pt_mids.end() && !by_pt->second.empty()) {
        mid = by_pt->second.front();
      }
    }
    if (mid.empty()) mid = impl_->default_mid();
    if (!mid.empty()) impl_->remote_ssrc_mid[media_ssrc] = mid;

    WebRtcInboundPacket packet;
    packet.type = WebRtcInboundType::kRtp;
    packet.mid = std::move(mid);
    packet.retransmitted = retransmitted;
    packet.rtp = std::move(rtp).take();
    return std::optional<WebRtcInboundPacket>(std::move(packet));
  }
}

Result<void> WebRtcSession::renegotiate(std::string_view new_local_sdp,
                                       std::string_view new_remote_sdp) {
  if (!impl_->connected) {
    return state_error(__func__, "session is not connected");
  }
  auto reusable = webrtc_can_reuse_transport(impl_->local_sdp, impl_->remote_sdp,
                                             new_local_sdp, new_remote_sdp);
  if (!reusable) return reusable.error();
  if (!reusable.value()) {
    return state_error(__func__,
                       "ICE credentials or DTLS fingerprint changed; "
                       "create a new session instead");
  }
  auto media = webrtc_negotiated_media(new_local_sdp, new_remote_sdp);
  if (!media) return media.error();

  auto new_local = parse_sdp(new_local_sdp);
  if (!new_local) return new_local.error();
  auto new_remote = parse_sdp(new_remote_sdp);
  if (!new_remote) return new_remote.error();
  const SdpMediaDescription* lm = transport_media(new_local.value());
  const SdpMediaDescription* rm = transport_media(new_remote.value());
  if (lm != nullptr && rm != nullptr) {
    const SdpSetup* ls = effective_setup(new_local.value(), *lm);
    const SdpSetup* rs = effective_setup(new_remote.value(), *rm);
    if (ls != nullptr && rs != nullptr) {
      const auto role = resolve_dtls_client_role(*ls, *rs);
      if (role.has_value() && *role != impl_->srtp_session->client) {
        return invalid_error(__func__,
                             "renegotiation cannot flip the DTLS client role");
      }
    }
  }

  impl_->local_sdp = std::string(new_local_sdp);
  impl_->remote_sdp = std::string(new_remote_sdp);
  impl_->negotiated = std::move(media).take();
  impl_->rebuild_maps();
  return {};
}

}  // namespace apparch::platform
