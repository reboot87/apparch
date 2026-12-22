#include "platform/http2_hpack.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>

#include "platform/detail/http2_hpack_tables.hpp"

namespace apparch::platform {
namespace {

using detail::kHpackHuffmanTable;
using detail::kHpackStaticTable;
using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

constexpr std::size_t kStaticCount = 61U;
constexpr std::size_t kEntryOverhead = 32U;

std::size_t entry_size(std::string_view name, std::string_view value) {
  return name.size() + value.size() + kEntryOverhead;
}

struct HuffNode {
  int child[2] = {-1, -1};
  int symbol = -1;  // -1 = internal, 0..255 = leaf, 256 = EOS (invalid)
};

const std::array<HuffNode, 1024>& huffman_tree() {
  static const std::array<HuffNode, 1024> tree = [] {
    std::array<HuffNode, 1024> nodes{};
    int count = 1;  // root at 0
    for (int sym = 0; sym < 257; ++sym) {
      const std::uint32_t code = kHpackHuffmanTable[sym].code;
      const int bits = kHpackHuffmanTable[sym].bits;
      int node = 0;
      for (int i = bits - 1; i >= 0; --i) {
        const int bit = static_cast<int>((code >> i) & 1U);
        if (nodes[node].child[bit] < 0) {
          nodes[node].child[bit] = count++;
        }
        node = nodes[node].child[bit];
      }
      nodes[node].symbol = sym;
    }
    return nodes;
  }();
  return tree;
}

}  // namespace

std::string hpack_encode_integer(std::uint64_t value, unsigned prefix_bits,
                                 unsigned char prefix) {
  if (prefix_bits < 1U || prefix_bits > 8U) return {};
  const std::uint64_t mask = (1ULL << prefix_bits) - 1ULL;
  std::string out;
  if (value < mask) {
    out.push_back(static_cast<char>(prefix | static_cast<unsigned char>(value)));
    return out;
  }
  out.push_back(static_cast<char>(prefix | static_cast<unsigned char>(mask)));
  value -= mask;
  while (value >= 128ULL) {
    out.push_back(static_cast<char>((value & 0x7FULL) | 0x80ULL));
    value >>= 7;
  }
  out.push_back(static_cast<char>(value));
  return out;
}

Result<std::pair<std::uint64_t, std::size_t>> hpack_decode_integer(
    std::string_view data, std::size_t pos, unsigned prefix_bits) {
  if (prefix_bits < 1U || prefix_bits > 8U || pos >= data.size()) {
    return Error(ErrorCode::kInvalidArgument, "HPACK integer: bad prefix");
  }
  const std::uint64_t mask = (1ULL << prefix_bits) - 1ULL;
  const unsigned char first = static_cast<unsigned char>(data[pos]);
  std::uint64_t value = first & static_cast<unsigned char>(mask);
  std::size_t consumed = 1U;
  if (value < mask) return std::make_pair(value, consumed);
  unsigned shift = 0U;
  for (;;) {
    if (pos + consumed >= data.size()) {
      return Error(ErrorCode::kInvalidArgument,
                   "HPACK integer: truncated continuation");
    }
    const unsigned char byte =
        static_cast<unsigned char>(data[pos + consumed]);
    ++consumed;
    if (shift > 63U) {
      return Error(ErrorCode::kInvalidArgument, "HPACK integer: overflow");
    }
    const std::uint64_t add =
        (static_cast<std::uint64_t>(byte & 0x7FU) << shift);
    if (value > std::numeric_limits<std::uint64_t>::max() - add) {
      return Error(ErrorCode::kInvalidArgument, "HPACK integer: overflow");
    }
    value += add;
    if ((byte & 0x80U) == 0U) break;
    shift += 7U;
  }
  return std::make_pair(value, consumed);
}

std::string hpack_huffman_encode(std::string_view data) {
  std::string out;
  out.reserve(data.size() * 2U);
  unsigned char accumulator = 0U;
  unsigned bits = 0U;
  for (unsigned char byte : data) {
    const std::uint32_t code = kHpackHuffmanTable[byte].code;
    const unsigned len = kHpackHuffmanTable[byte].bits;
    for (int i = static_cast<int>(len) - 1; i >= 0; --i) {
      accumulator = static_cast<unsigned char>(
          (accumulator << 1) | ((code >> i) & 1U));
      ++bits;
      if (bits == 8U) {
        out.push_back(static_cast<char>(accumulator));
        accumulator = 0U;
        bits = 0U;
      }
    }
  }
  if (bits > 0U) {
    // Pad with the most significant bits of EOS (all ones).
    accumulator = static_cast<unsigned char>(
        (accumulator << (8U - bits)) | ((1U << (8U - bits)) - 1U));
    out.push_back(static_cast<char>(accumulator));
  }
  return out;
}

Result<std::string> hpack_huffman_decode(std::string_view data) {
  const auto& tree = huffman_tree();
  std::string out;
  out.reserve(data.size() * 2U);
  int node = 0;
  int partial_bits = 0;
  bool partial_all_ones = true;
  for (unsigned char byte : data) {
    for (int shift = 7; shift >= 0; --shift) {
      const int bit = (byte >> shift) & 1U;
      const int next = tree[static_cast<std::size_t>(node)].child[bit];
      if (next < 0) {
        return Error(ErrorCode::kInvalidArgument, "HPACK Huffman: bad code");
      }
      node = next;
      ++partial_bits;
      if (bit == 0) partial_all_ones = false;
      const int sym = tree[static_cast<std::size_t>(node)].symbol;
      if (sym >= 0) {
        if (sym == 256) {
          return Error(ErrorCode::kInvalidArgument,
                       "HPACK Huffman: EOS symbol in string");
        }
        out.push_back(static_cast<char>(sym));
        node = 0;
        partial_bits = 0;
        partial_all_ones = true;
      }
    }
  }
  if (partial_bits > 0 &&
      (partial_bits > 7 || !partial_all_ones)) {
    return Error(ErrorCode::kInvalidArgument,
                 "HPACK Huffman: invalid padding");
  }
  return out;
}

std::string hpack_encode_string(std::string_view text, bool huffman) {
  const std::string payload = huffman ? hpack_huffman_encode(text)
                                      : std::string(text);
  std::string out = hpack_encode_integer(
      payload.size(), 7U, huffman ? 0x80U : 0x00U);
  out.append(payload);
  return out;
}

Result<std::pair<std::string, std::size_t>> hpack_decode_string(
    std::string_view data, std::size_t pos) {
  if (pos >= data.size()) {
    return Error(ErrorCode::kInvalidArgument, "HPACK string: empty input");
  }
  const bool huffman = (static_cast<unsigned char>(data[pos]) & 0x80U) != 0U;
  auto length = hpack_decode_integer(data, pos, 7U);
  if (!length) return length.error();
  const std::uint64_t size = length.value().first;
  const std::size_t header_bytes = length.value().second;
  const std::size_t body = pos + header_bytes;
  if (size > data.size() - body) {
    return Error(ErrorCode::kInvalidArgument,
                 "HPACK string: truncated payload");
  }
  std::string_view slice = data.substr(body, static_cast<std::size_t>(size));
  if (!huffman) {
    return std::make_pair(std::string(slice), header_bytes + static_cast<std::size_t>(size));
  }
  auto decoded = hpack_huffman_decode(slice);
  if (!decoded) return decoded.error();
  return std::make_pair(std::move(decoded.value()),
                        header_bytes + static_cast<std::size_t>(size));
}

// ------------------------------- Encoder --------------------------------

HpackEncoder::HpackEncoder(std::size_t max_table_size)
    : max_table_size_(max_table_size) {}

void HpackEncoder::set_max_table_size(std::size_t size) {
  max_table_size_ = size;
  pending_size_update_ = true;
  evict();
}

std::size_t HpackEncoder::dynamic_table_size() const noexcept {
  std::size_t total = 0U;
  for (const Entry& e : dynamic_) total += e.size;
  return total;
}

int HpackEncoder::find(const std::string& name,
                       const std::string& value) const {
  for (std::size_t i = 0; i < kStaticCount; ++i) {
    if (kHpackStaticTable[i].name == name &&
        kHpackStaticTable[i].value == value) {
      return static_cast<int>(i + 1U);
    }
  }
  // RFC 7541: index 62 is the newest dynamic entry, 61 + size the oldest.
  for (std::size_t k = 1U; k <= dynamic_.size(); ++k) {
    const Entry& e = dynamic_[dynamic_.size() - k];
    if (e.name == name && e.value == value) {
      return static_cast<int>(kStaticCount + k);
    }
  }
  return 0;
}

void HpackEncoder::evict() {
  while (dynamic_table_size() > max_table_size_ && !dynamic_.empty()) {
    dynamic_.erase(dynamic_.begin());
  }
}

void HpackEncoder::add(const std::string& name, const std::string& value) {
  const std::size_t size = entry_size(name, value);
  if (size > max_table_size_) {
    dynamic_.clear();
    return;
  }
  dynamic_.push_back(Entry{name, value, size});
  evict();
}

std::string HpackEncoder::encode(const std::vector<HpackHeader>& headers) {
  std::string out;
  if (pending_size_update_) {
    out += hpack_encode_integer(max_table_size_, 5U, 0x20U);
    pending_size_update_ = false;
  }
  for (const HpackHeader& header : headers) {
    const int exact = find(header.name, header.value);
    if (exact > 0) {
      out += hpack_encode_integer(static_cast<std::uint64_t>(exact), 7U, 0x80U);
      continue;
    }
    int name_index = 0;
    for (std::size_t i = 0; i < kStaticCount; ++i) {
      if (kHpackStaticTable[i].name == header.name) {
        name_index = static_cast<int>(i + 1U);
        break;
      }
    }
    if (name_index == 0) {
      for (std::size_t k = 1U; k <= dynamic_.size(); ++k) {
        if (dynamic_[dynamic_.size() - k].name == header.name) {
          name_index = static_cast<int>(kStaticCount + k);
          break;
        }
      }
    }
    if (name_index > 0) {
      out += hpack_encode_integer(static_cast<std::uint64_t>(name_index),
                                  6U, 0x40U);
    } else {
      out.push_back(static_cast<char>(0x40U));
      out += hpack_encode_string(header.name);
    }
    out += hpack_encode_string(header.value);
    add(header.name, header.value);
  }
  return out;
}

// ------------------------------- Decoder --------------------------------

HpackDecoder::HpackDecoder(std::size_t max_table_size)
    : max_table_size_(max_table_size), dynamic_limit_(max_table_size) {}

void HpackDecoder::set_max_table_size(std::size_t size) {
  max_table_size_ = size;
  set_dynamic_limit(size);
}

void HpackDecoder::set_dynamic_limit(std::size_t size) {
  dynamic_limit_ = size;
  evict();
}

std::size_t HpackDecoder::dynamic_table_size() const noexcept {
  std::size_t total = 0U;
  for (const Entry& e : dynamic_) total += e.size;
  return total;
}

void HpackDecoder::evict() {
  while (dynamic_table_size() > dynamic_limit_ && !dynamic_.empty()) {
    dynamic_.erase(dynamic_.begin());
  }
}

void HpackDecoder::add(std::string name, std::string value) {
  const std::size_t size = entry_size(name, value);
  if (size > dynamic_limit_) {
    dynamic_.clear();
    return;
  }
  dynamic_.push_back(Entry{std::move(name), std::move(value), size});
  evict();
}

Result<HpackHeader> HpackDecoder::indexed(std::uint64_t index) const {
  if (index == 0U) {
    return Error(ErrorCode::kInvalidArgument, "HPACK: index 0 is invalid");
  }
  if (index <= kStaticCount) {
    const auto& e = kHpackStaticTable[index - 1U];
    return HpackHeader{e.name, e.value};
  }
  const std::uint64_t dyn = index - kStaticCount;
  if (dyn > dynamic_.size()) {
    return Error(ErrorCode::kInvalidArgument, "HPACK: index out of range");
  }
  const Entry& e = dynamic_[dynamic_.size() - static_cast<std::size_t>(dyn)];
  return HpackHeader{e.name, e.value};
}

Result<std::vector<HpackHeader>> HpackDecoder::decode(std::string_view block) {
  std::vector<HpackHeader> headers;
  std::size_t pos = 0U;
  while (pos < block.size()) {
    const unsigned char first = static_cast<unsigned char>(block[pos]);
    enum class Form { kIndexed, kIncremental, kSizeUpdate, kLiteral };
    Form form;
    unsigned prefix_bits = 0U;
    if ((first & 0x80U) != 0U) {
      form = Form::kIndexed;
      prefix_bits = 7U;
    } else if ((first & 0x40U) != 0U) {
      form = Form::kIncremental;
      prefix_bits = 6U;
    } else if ((first & 0x20U) != 0U) {
      form = Form::kSizeUpdate;
      prefix_bits = 5U;
    } else {
      form = Form::kLiteral;
      prefix_bits = 4U;
    }
    auto integer = hpack_decode_integer(block, pos, prefix_bits);
    if (!integer) return integer.error();
    const std::uint64_t index = integer.value().first;
    pos += integer.value().second;

    if (form == Form::kIndexed) {
      auto header = indexed(index);
      if (!header) return header.error();
      headers.push_back(std::move(header.value()));
      continue;
    }
    if (form == Form::kSizeUpdate) {
      if (index > max_table_size_) {
        return Error(ErrorCode::kInvalidArgument,
                     "HPACK: dynamic table size update exceeds maximum");
      }
      set_dynamic_limit(static_cast<std::size_t>(index));
      continue;
    }
    // Literal header field: 01xx incremental, 0001 never, 0000 without.
    std::string name;
    if (index > 0U) {
      auto header = indexed(index);
      if (!header) return header.error();
      name = std::move(header.value().name);
    } else {
      auto decoded = hpack_decode_string(block, pos);
      if (!decoded) return decoded.error();
      name = std::move(decoded.value().first);
      pos += decoded.value().second;
    }
    auto decoded = hpack_decode_string(block, pos);
    if (!decoded) return decoded.error();
    std::string value = std::move(decoded.value().first);
    pos += decoded.value().second;
    if (form == Form::kIncremental) {
      add(name, value);
    }
    headers.push_back(HpackHeader{std::move(name), std::move(value)});
  }
  return headers;
}

}  // namespace apparch::platform
