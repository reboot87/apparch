#include "domain/net/fragment.hpp"

#include <algorithm>
#include <chrono>
#include <limits>

#include "foundation/text/checksum.hpp"

namespace apparch::domain {
namespace {

constexpr std::size_t kMaxGroups = 64U;
constexpr std::size_t kMaxGroupBytes = 4U * 1024U * 1024U;

std::int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

int hex_value(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool parse_dec(std::string_view text, std::uint64_t* out) {
  if (out == nullptr || text.empty()) return false;
  std::uint64_t value = 0;
  for (const char c : text) {
    if (c < '0' || c > '9') return false;
    value = value * 10U + static_cast<std::uint64_t>(c - '0');
    if (value > static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max())) {
      return false;
    }
  }
  *out = value;
  return true;
}

std::uint32_t payload_id(std::string_view payload) {
  const std::string digest = foundation::sha256_hex(payload);
  std::uint32_t value = 0;
  for (std::size_t index = 0; index < 8U; ++index) {
    value = (value << 4U) | static_cast<std::uint32_t>(hex_value(digest[index]));
  }
  return value;
}

std::string make_header(std::uint32_t id, std::uint16_t index,
                        std::uint16_t count, std::size_t total_size) {
  static const char digits[] = "0123456789abcdef";
  std::string header = "AF1 ";
  for (int shift = 28; shift >= 0; shift -= 4) {
    header.push_back(digits[(id >> shift) & 0x0FU]);
  }
  header.push_back(' ');
  header += std::to_string(index);
  header.push_back('/');
  header += std::to_string(count);
  header.push_back(' ');
  header += std::to_string(total_size);
  header.push_back('\n');
  return header;
}

foundation::Error format_error(std::string_view text) {
  return foundation::Error(foundation::ErrorCode::kFormat,
                           "decode_fragment: " + std::string(text));
}

}  // namespace

bool is_fragment_datagram(std::string_view datagram) noexcept {
  return datagram.size() >= 4U && datagram.compare(0U, 4U, "AF1 ") == 0;
}

std::vector<std::string> fragment_datagram(std::string_view payload,
                                           std::size_t max_datagram_bytes) {
  std::vector<std::string> out;
  if (max_datagram_bytes <= kFragmentHeaderBudget) return out;
  if (payload.size() <= max_datagram_bytes) {
    out.emplace_back(payload);
    return out;
  }
  const std::size_t capacity = max_datagram_bytes - kFragmentHeaderBudget;
  const std::size_t count = (payload.size() - 1U) / capacity + 1U;
  if (count == 0U || count > 65535U) return out;

  const std::uint32_t id = payload_id(payload);
  for (std::size_t index = 0U; index < count; ++index) {
    const std::size_t begin = index * capacity;
    const std::size_t length = std::min(capacity, payload.size() - begin);
    std::string datagram =
        make_header(id, static_cast<std::uint16_t>(index),
                    static_cast<std::uint16_t>(count), payload.size());
    datagram.append(payload.substr(begin, length));
    if (datagram.size() > max_datagram_bytes) return {};
    out.push_back(std::move(datagram));
  }
  return out;
}

foundation::Result<FragmentEnvelope> decode_fragment(std::string_view datagram) {
  if (!is_fragment_datagram(datagram)) {
    return foundation::Error(foundation::ErrorCode::kInvalidArgument,
                             "decode_fragment: not a fragment datagram");
  }
  const std::size_t newline = datagram.find('\n');
  if (newline == std::string_view::npos) {
    return format_error("missing header terminator");
  }
  const std::string_view header = datagram.substr(4U, newline - 4U);
  if (header.size() < 10U) return format_error("header is too short");

  std::uint32_t id = 0;
  for (std::size_t index = 0U; index < 8U; ++index) {
    const int nibble = hex_value(header[index]);
    if (nibble < 0) return format_error("invalid fragment id");
    id = (id << 4U) | static_cast<std::uint32_t>(nibble);
  }
  std::size_t cursor = 8U;
  if (header[cursor] != ' ') return format_error("invalid header separator");
  ++cursor;
  const std::size_t slash = header.find('/', cursor);
  if (slash == std::string_view::npos) return format_error("missing fragment index");
  const std::size_t space = header.find(' ', slash + 1U);
  if (space == std::string_view::npos) return format_error("missing fragment count");

  std::uint64_t index = 0;
  std::uint64_t count = 0;
  std::uint64_t total = 0;
  if (!parse_dec(header.substr(cursor, slash - cursor), &index) ||
      !parse_dec(header.substr(slash + 1U, space - slash - 1U), &count) ||
      !parse_dec(header.substr(space + 1U), &total)) {
    return format_error("invalid numeric field");
  }
  if (count == 0U || index >= count || count > 65535U) {
    return format_error("invalid fragment index or count");
  }

  FragmentEnvelope envelope;
  envelope.id = id;
  envelope.index = static_cast<std::uint16_t>(index);
  envelope.count = static_cast<std::uint16_t>(count);
  envelope.total_size = static_cast<std::uint32_t>(total);
  envelope.payload = std::string(datagram.substr(newline + 1U));
  if (envelope.payload.size() > envelope.total_size) {
    return format_error("fragment exceeds total size");
  }
  return envelope;
}

std::optional<std::string> FragmentReassembler::add(std::string_view datagram) {
  if (!is_fragment_datagram(datagram)) return std::nullopt;
  auto decoded = decode_fragment(datagram);
  if (!decoded) return std::nullopt;
  const FragmentEnvelope& envelope = decoded.value();

  auto found = pending_.find(envelope.id);
  if (found == pending_.end()) {
    if (pending_.size() >= kMaxGroups) return std::nullopt;
    Group group;
    group.count = envelope.count;
    group.total_size = envelope.total_size;
    group.first_seen_ms = now_ms();
    found = pending_.emplace(envelope.id, std::move(group)).first;
  }
  Group& group = found->second;
  if (group.count != envelope.count ||
      group.total_size != envelope.total_size) {
    pending_.erase(found);
    return std::nullopt;
  }
  if (group.parts.find(envelope.index) == group.parts.end()) {
    if (group.bytes + envelope.payload.size() > kMaxGroupBytes) {
      pending_.erase(found);
      return std::nullopt;
    }
    group.parts.emplace(envelope.index, envelope.payload);
    group.bytes += envelope.payload.size();
  }
  if (group.parts.size() < group.count) return std::nullopt;

  std::string result;
  result.reserve(group.total_size);
  for (const auto& part : group.parts) result += part.second;
  if (result.size() != group.total_size) {
    pending_.erase(found);
    return std::nullopt;
  }
  pending_.erase(found);
  return result;
}

void FragmentReassembler::prune(std::int64_t now_ms, std::int64_t timeout_ms) {
  if (timeout_ms < 0) return;
  for (auto it = pending_.begin(); it != pending_.end();) {
    if (now_ms - it->second.first_seen_ms > timeout_ms) {
      it = pending_.erase(it);
    } else {
      ++it;
    }
  }
}

}  // namespace apparch::domain
