#include "platform/qpack.hpp"

#include <algorithm>
#include <array>
#include <deque>
#include <limits>

namespace apparch::platform {

namespace {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

struct StaticRow {
  const char* name;
  const char* value;
};

// RFC 9204 Appendix A, Table 4 (indices 0..98).
constexpr std::array<StaticRow, kQpackStaticTableSize> kStaticTable = {{
    {":authority", ""},
    {":path", "/"},
    {"age", "0"},
    {"content-disposition", ""},
    {"content-length", "0"},
    {"cookie", ""},
    {"date", ""},
    {"etag", ""},
    {"if-modified-since", ""},
    {"if-none-match", ""},
    {"last-modified", ""},
    {"link", ""},
    {"location", ""},
    {"referer", ""},
    {"set-cookie", ""},
    {":method", "CONNECT"},
    {":method", "DELETE"},
    {":method", "GET"},
    {":method", "HEAD"},
    {":method", "OPTIONS"},
    {":method", "POST"},
    {":method", "PUT"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "103"},
    {":status", "200"},
    {":status", "304"},
    {":status", "404"},
    {":status", "503"},
    {"accept", "*/*"},
    {"accept", "application/dns-message"},
    {"accept-encoding", "gzip, deflate, br"},
    {"accept-ranges", "bytes"},
    {"access-control-allow-headers", "cache-control"},
    {"access-control-allow-headers", "content-type"},
    {"access-control-allow-origin", "*"},
    {"cache-control", "max-age=0"},
    {"cache-control", "max-age=2592000"},
    {"cache-control", "max-age=604800"},
    {"cache-control", "no-cache"},
    {"cache-control", "no-store"},
    {"cache-control", "public, max-age=31536000"},
    {"content-encoding", "br"},
    {"content-encoding", "gzip"},
    {"content-type", "application/dns-message"},
    {"content-type", "application/javascript"},
    {"content-type", "application/json"},
    {"content-type", "application/x-www-form-urlencoded"},
    {"content-type", "image/gif"},
    {"content-type", "image/jpeg"},
    {"content-type", "image/png"},
    {"content-type", "text/css"},
    {"content-type", "text/html; charset=utf-8"},
    {"content-type", "text/plain"},
    {"content-type", "text/plain;charset=utf-8"},
    {"range", "bytes=0-"},
    {"strict-transport-security", "max-age=31536000"},
    {"strict-transport-security", "max-age=31536000; includesubdomains"},
    {"strict-transport-security",
     "max-age=31536000; includesubdomains; preload"},
    {"vary", "accept-encoding"},
    {"vary", "origin"},
    {"x-content-type-options", "nosniff"},
    {"x-xss-protection", "1; mode=block"},
    {":status", "100"},
    {":status", "204"},
    {":status", "206"},
    {":status", "302"},
    {":status", "400"},
    {":status", "403"},
    {":status", "421"},
    {":status", "425"},
    {":status", "500"},
    {"accept-language", ""},
    {"access-control-allow-credentials", "FALSE"},
    {"access-control-allow-credentials", "TRUE"},
    {"access-control-allow-headers", "*"},
    {"access-control-allow-methods", "get"},
    {"access-control-allow-methods", "get, post, options"},
    {"access-control-allow-methods", "options"},
    {"access-control-expose-headers", "content-length"},
    {"access-control-request-headers", "content-type"},
    {"access-control-request-method", "get"},
    {"access-control-request-method", "post"},
    {"alt-svc", "clear"},
    {"authorization", ""},
    {"content-security-policy",
     "script-src 'none'; object-src 'none'; base-uri 'none'"},
    {"early-data", "1"},
    {"expect-ct", ""},
    {"forwarded", ""},
    {"if-range", ""},
    {"origin", ""},
    {"purpose", "prefetch"},
    {"server", ""},
    {"timing-allow-origin", "*"},
    {"upgrade-insecure-requests", "1"},
    {"user-agent", ""},
    {"x-forwarded-for", ""},
    {"x-frame-options", "deny"},
    {"x-frame-options", "sameorigin"},
}};

// Chooses the shorter of Huffman and raw encoding (ties prefer raw), matching
// the RFC 9204 Appendix B.1 example where "/index.html" is sent as a literal.
std::string encode_string_literal(std::string_view text, bool huffman) {
  const std::string raw(text);
  const std::string coded = hpack_huffman_encode(text);
  const bool use_huffman = huffman && coded.size() < raw.size();
  const std::string& payload = use_huffman ? coded : raw;
  return hpack_encode_integer(payload.size(), 7U,
                              use_huffman ? 0x80U : 0x00U) +
         payload;
}

}  // namespace

Result<QpackStaticEntry> qpack_static_table_entry(std::size_t index) {
  if (index >= kStaticTable.size()) {
    return Error(ErrorCode::kInvalidArgument, "QPACK: static index out of range");
  }
  return QpackStaticEntry{kStaticTable[index].name, kStaticTable[index].value};
}

std::string qpack_encode_prefixed_int(std::uint64_t value,
                                      unsigned prefix_bits,
                                      unsigned char prefix) {
  return hpack_encode_integer(value, prefix_bits, prefix);
}

Result<std::pair<std::uint64_t, std::size_t>> qpack_decode_prefixed_int(
    std::string_view data, std::size_t pos, unsigned prefix_bits) {
  return hpack_decode_integer(data, pos, prefix_bits);
}

std::string qpack_encode_string(std::string_view text, bool huffman) {
  return encode_string_literal(text, huffman);
}

Result<std::pair<std::string, std::size_t>> qpack_decode_string(
    std::string_view data, std::size_t pos) {
  return hpack_decode_string(data, pos);
}

Result<std::string> qpack_encode_field_section(
    const std::vector<HpackHeader>& headers) {
  // Prefix: Required Insert Count = 0 (8-bit prefix), Base = 0 (S=0, 7-bit).
  std::string out;
  out.push_back('\0');
  out.push_back('\0');
  for (const auto& header : headers) {
    // Prefer an exact static-table match (Indexed Field Line, T=1).
    std::size_t exact = kStaticTable.size();
    std::size_t name_only = kStaticTable.size();
    for (std::size_t i = 0U; i < kStaticTable.size(); ++i) {
      if (header.name == kStaticTable[i].name) {
        if (name_only == kStaticTable.size()) name_only = i;
        if (header.value == kStaticTable[i].value) {
          exact = i;
          break;
        }
      }
    }
    if (exact < kStaticTable.size()) {
      out.append(hpack_encode_integer(exact, 6U, 0xC0U));
      continue;
    }
    if (name_only < kStaticTable.size()) {
      // Literal Field Line with Name Reference (N=0, T=1, 4-bit prefix).
      out.append(hpack_encode_integer(name_only, 4U, 0x50U));
      out.append(encode_string_literal(header.value, true));
      continue;
    }
    // Literal Field Line with Literal Name (N=0, 3-bit prefix).
    const std::string raw_name(header.name);
    const std::string coded_name = hpack_huffman_encode(header.name);
    const bool name_huffman = coded_name.size() < raw_name.size();
    const std::string& name = name_huffman ? coded_name : raw_name;
    out.append(hpack_encode_integer(name.size(), 3U,
                                    name_huffman ? 0x28U : 0x20U));
    out.append(name);
    out.append(encode_string_literal(header.value, true));
  }
  return out;
}

Result<std::vector<HpackHeader>> qpack_decode_field_section(
    std::string_view data) {
  if (data.size() < 2U) {
    return Error(ErrorCode::kFormat, "QPACK: truncated field section prefix");
  }
  auto req = qpack_decode_prefixed_int(data, 0U, 8U);
  if (!req) return req.error();
  if (req.value().first != 0U) {
    return Error(ErrorCode::kUnsupported,
                 "QPACK: dynamic table not supported");
  }
  const std::size_t base_offset = req.value().second;
  if (base_offset >= data.size()) {
    return Error(ErrorCode::kFormat, "QPACK: truncated Base prefix");
  }
  const bool sign = (static_cast<unsigned char>(data[base_offset]) & 0x80U) != 0U;
  auto delta = qpack_decode_prefixed_int(data, base_offset, 7U);
  if (!delta) return delta.error();
  if (sign || delta.value().first != 0U) {
    return Error(ErrorCode::kUnsupported,
                 "QPACK: dynamic table not supported");
  }
  std::size_t pos = base_offset + delta.value().second;

  std::vector<HpackHeader> headers;
  while (pos < data.size()) {
    const unsigned char first = static_cast<unsigned char>(data[pos]);
    if ((first & 0x80U) != 0U) {
      // Indexed Field Line: 1 T Index(6+).
      const bool static_ref = (first & 0x40U) != 0U;
      auto index = qpack_decode_prefixed_int(data, pos, 6U);
      if (!index) return index.error();
      pos += index.value().second;
      if (!static_ref) {
        return Error(ErrorCode::kUnsupported,
                     "QPACK: dynamic table not supported");
      }
      if (index.value().first >= kStaticTable.size()) {
        return Error(ErrorCode::kFormat, "QPACK: static index out of range");
      }
      const auto& row = kStaticTable[static_cast<std::size_t>(index.value().first)];
      headers.push_back({std::string(row.name), std::string(row.value)});
    } else if ((first & 0xC0U) == 0x40U) {
      // Literal Field Line with Name Reference: 0 1 N T NameIndex(4+).
      const bool static_ref = (first & 0x10U) != 0U;
      auto index = qpack_decode_prefixed_int(data, pos, 4U);
      if (!index) return index.error();
      pos += index.value().second;
      if (!static_ref) {
        return Error(ErrorCode::kUnsupported,
                     "QPACK: dynamic table not supported");
      }
      if (index.value().first >= kStaticTable.size()) {
        return Error(ErrorCode::kFormat, "QPACK: static index out of range");
      }
      auto value = qpack_decode_string(data, pos);
      if (!value) return value.error();
      pos += value.value().second;
      headers.push_back(
          {std::string(kStaticTable[static_cast<std::size_t>(index.value().first)].name),
           std::move(value.value().first)});
    } else if ((first & 0xE0U) == 0x20U) {
      // Literal Field Line with Literal Name: 0 0 1 N H NameLen(3+).
      const bool huffman = (first & 0x08U) != 0U;
      auto length = qpack_decode_prefixed_int(data, pos, 3U);
      if (!length) return length.error();
      pos += length.value().second;
      if (length.value().first > data.size() - pos) {
        return Error(ErrorCode::kFormat, "QPACK: name truncated");
      }
      const std::string encoded = std::string(data.substr(
          pos, static_cast<std::size_t>(length.value().first)));
      pos += static_cast<std::size_t>(length.value().first);
      std::string name = huffman ? std::string{} : encoded;
      if (huffman) {
        auto decoded = hpack_huffman_decode(encoded);
        if (!decoded) return decoded.error();
        name = std::move(decoded.value());
      }
      auto value = qpack_decode_string(data, pos);
      if (!value) return value.error();
      pos += value.value().second;
      headers.push_back({std::move(name), std::move(value.value().first)});
    } else {
      // 0001xxxx (post-base index) or 0000xxxx (post-base name reference).
      return Error(ErrorCode::kUnsupported,
                   "QPACK: dynamic table not supported");
    }
  }
  return headers;
}

// --------------------------- Dynamic table -------------------------------

struct QpackDynamicTable::Impl {
  std::map<std::uint64_t, QpackDynamicEntry> entries;  // abs index -> entry
  std::uint64_t capacity = 0U;
  std::uint64_t size = 0U;
  std::uint64_t insert_count = 0U;

  void evict_to(std::uint64_t target) noexcept {
    while (size > target && !entries.empty()) {
      auto first = entries.begin();
      size -= first->second.size();
      entries.erase(first);
    }
  }
};

QpackDynamicTable::QpackDynamicTable(std::uint64_t capacity)
    : impl_(std::make_unique<Impl>()) {
  impl_->capacity = capacity;
}
QpackDynamicTable::~QpackDynamicTable() = default;
QpackDynamicTable::QpackDynamicTable(QpackDynamicTable&&) noexcept = default;
QpackDynamicTable& QpackDynamicTable::operator=(QpackDynamicTable&&) noexcept =
    default;

void QpackDynamicTable::set_capacity(std::uint64_t capacity) noexcept {
  impl_->capacity = capacity;
  impl_->evict_to(capacity);
}
std::uint64_t QpackDynamicTable::capacity() const noexcept {
  return impl_->capacity;
}
std::uint64_t QpackDynamicTable::size() const noexcept { return impl_->size; }
std::uint64_t QpackDynamicTable::insert_count() const noexcept {
  return impl_->insert_count;
}
std::size_t QpackDynamicTable::entry_count() const noexcept {
  return impl_->entries.size();
}
bool QpackDynamicTable::insert(std::string name, std::string value) {
  QpackDynamicEntry entry{std::move(name), std::move(value)};
  const std::uint64_t entry_size = entry.size();
  if (entry_size > impl_->capacity) return false;
  impl_->evict_to(impl_->capacity - entry_size);
  impl_->entries.emplace(impl_->insert_count++, std::move(entry));
  impl_->size += entry_size;
  return true;
}
const QpackDynamicEntry* QpackDynamicTable::entry(
    std::uint64_t abs_index) const noexcept {
  auto it = impl_->entries.find(abs_index);
  return it == impl_->entries.end() ? nullptr : &it->second;
}
const QpackDynamicEntry* QpackDynamicTable::relative(
    std::uint64_t rel_index) const noexcept {
  if (rel_index >= impl_->insert_count) return nullptr;
  return entry(impl_->insert_count - 1U - rel_index);
}

// --------------------------- Stream instructions -------------------------

namespace {

std::string encode_qpack_string(std::string_view text, bool huffman) {
  const std::string raw(text);
  const std::string coded = hpack_huffman_encode(text);
  const bool use_huffman = huffman && coded.size() < raw.size();
  const std::string& payload = use_huffman ? coded : raw;
  return hpack_encode_integer(payload.size(), 7U,
                              use_huffman ? 0x80U : 0x00U) +
         payload;
}

Result<std::pair<std::string, std::size_t>> decode_qpack_string_at(
    std::string_view data, std::size_t pos) {
  return hpack_decode_string(data, pos);
}

}  // namespace

Result<std::string> qpack_encode_encoder_instruction(
    const QpackEncoderInstruction& instruction) {
  switch (instruction.opcode) {
    case QpackEncoderOpcode::kSetDynamicTableCapacity:
      return hpack_encode_integer(instruction.capacity, 5U, 0x20U);
    case QpackEncoderOpcode::kInsertWithNameReference: {
      // RFC 9204 Figure 6: 1 T NameIndex(6+), T=1 static, T=0 dynamic.
      std::string out = hpack_encode_integer(
          instruction.name_index, 6U, instruction.static_ref ? 0xC0U : 0x80U);
      // RFC 9204 Appendix B.2 emits raw strings (H=0) on the encoder stream.
      out.append(encode_qpack_string(instruction.value, false));
      return out;
    }
    case QpackEncoderOpcode::kInsertWithLiteralName: {
      // 01 H NameLength(5+); H=0 raw string matching RFC 9204 Appendix B.3.
      std::string out =
          hpack_encode_integer(instruction.name.size(), 5U, 0x40U);
      out.append(instruction.name);
      out.append(encode_qpack_string(instruction.value, false));
      return out;
    }
    case QpackEncoderOpcode::kDuplicate:
      return hpack_encode_integer(instruction.name_index, 5U, 0x00U);
  }
  return Error(ErrorCode::kInvalidArgument, "QPACK: unknown encoder opcode");
}

namespace {

enum class ParseStatus { kOk, kIncomplete, kError };

ParseStatus try_prefixed_int(std::string_view data, std::size_t pos,
                             unsigned prefix_bits, std::uint64_t* value,
                             std::size_t* consumed) {
  if (pos >= data.size()) return ParseStatus::kIncomplete;
  const std::uint64_t mask = (1ULL << prefix_bits) - 1ULL;
  const unsigned char first = static_cast<unsigned char>(data[pos]);
  std::uint64_t v = first & static_cast<unsigned char>(mask);
  std::size_t n = 1U;
  if (v < mask) {
    *value = v;
    *consumed = n;
    return ParseStatus::kOk;
  }
  unsigned shift = 0U;
  for (;;) {
    if (pos + n >= data.size()) return ParseStatus::kIncomplete;
    const unsigned char byte = static_cast<unsigned char>(data[pos + n]);
    ++n;
    if (shift > 63U) return ParseStatus::kError;
    const std::uint64_t add =
        (static_cast<std::uint64_t>(byte & 0x7FU) << shift);
    if (v > std::numeric_limits<std::uint64_t>::max() - add) {
      return ParseStatus::kError;
    }
    v += add;
    if ((byte & 0x80U) == 0U) break;
    shift += 7U;
  }
  *value = v;
  *consumed = n;
  return ParseStatus::kOk;
}

ParseStatus try_string(std::string_view data, std::size_t pos,
                       std::string* out, std::size_t* consumed) {
  if (pos >= data.size()) return ParseStatus::kIncomplete;
  const bool huffman = (static_cast<unsigned char>(data[pos]) & 0x80U) != 0U;
  std::uint64_t length = 0U;
  std::size_t int_bytes = 0U;
  const ParseStatus st = try_prefixed_int(data, pos, 7U, &length, &int_bytes);
  if (st != ParseStatus::kOk) return st;
  const std::size_t body = pos + int_bytes;
  if (length > data.size() - body) return ParseStatus::kIncomplete;
  const std::string encoded =
      std::string(data.substr(body, static_cast<std::size_t>(length)));
  if (huffman) {
    auto decoded = hpack_huffman_decode(encoded);
    if (!decoded) return ParseStatus::kError;
    *out = std::move(decoded.value());
  } else {
    *out = encoded;
  }
  *consumed = int_bytes + static_cast<std::size_t>(length);
  return ParseStatus::kOk;
}

ParseStatus try_one_encoder_instruction(std::string_view data,
                                        std::size_t pos,
                                        QpackEncoderInstruction* instruction,
                                        std::size_t* consumed) {
  const unsigned char first = static_cast<unsigned char>(data[pos]);
  std::uint64_t index = 0U;
  std::size_t n = 0U;
  ParseStatus st = ParseStatus::kOk;
  if ((first & 0x80U) != 0U) {
    instruction->opcode = QpackEncoderOpcode::kInsertWithNameReference;
    instruction->static_ref = (first & 0x40U) != 0U;
    st = try_prefixed_int(data, pos, 6U, &index, &n);
    if (st != ParseStatus::kOk) return st;
    pos += n;
    instruction->name_index = index;
    st = try_string(data, pos, &instruction->value, &n);
    if (st != ParseStatus::kOk) return st;
    pos += n;
  } else if ((first & 0xC0U) == 0x40U) {
    instruction->opcode = QpackEncoderOpcode::kInsertWithLiteralName;
    const bool huffman = (first & 0x20U) != 0U;
    st = try_prefixed_int(data, pos, 5U, &index, &n);
    if (st != ParseStatus::kOk) return st;
    pos += n;
    if (index > data.size() - pos) return ParseStatus::kIncomplete;
    const std::string encoded =
        std::string(data.substr(pos, static_cast<std::size_t>(index)));
    pos += static_cast<std::size_t>(index);
    if (huffman) {
      auto decoded = hpack_huffman_decode(encoded);
      if (!decoded) return ParseStatus::kError;
      instruction->name = std::move(decoded.value());
    } else {
      instruction->name = encoded;
    }
    st = try_string(data, pos, &instruction->value, &n);
    if (st != ParseStatus::kOk) return st;
    pos += n;
  } else if ((first & 0xE0U) == 0x20U) {
    instruction->opcode = QpackEncoderOpcode::kSetDynamicTableCapacity;
    st = try_prefixed_int(data, pos, 5U, &instruction->capacity, &n);
    if (st != ParseStatus::kOk) return st;
    pos += n;
  } else {
    instruction->opcode = QpackEncoderOpcode::kDuplicate;
    st = try_prefixed_int(data, pos, 5U, &instruction->name_index, &n);
    if (st != ParseStatus::kOk) return st;
    pos += n;
  }
  *consumed = pos;
  return ParseStatus::kOk;
}

}  // namespace

Result<std::vector<QpackEncoderInstruction>>
qpack_decode_encoder_stream_prefix(std::string_view data,
                                   std::size_t* consumed) {
  std::vector<QpackEncoderInstruction> out;
  std::size_t pos = 0U;
  while (pos < data.size()) {
    QpackEncoderInstruction instruction;
    std::size_t used = 0U;
    const ParseStatus st =
        try_one_encoder_instruction(data, pos, &instruction, &used);
    if (st == ParseStatus::kIncomplete) break;
    if (st == ParseStatus::kError) {
      return Error(ErrorCode::kFormat, "QPACK: malformed encoder instruction");
    }
    out.push_back(std::move(instruction));
    pos = used;
  }
  if (consumed != nullptr) *consumed = pos;
  return out;
}

Result<std::vector<QpackEncoderInstruction>> qpack_decode_encoder_stream(
    std::string_view data) {
  std::size_t consumed = 0U;
  auto out = qpack_decode_encoder_stream_prefix(data, &consumed);
  if (!out) return out.error();
  if (consumed != data.size()) {
    return Error(ErrorCode::kFormat, "QPACK: trailing encoder instruction");
  }
  return out;
}

Result<std::string> qpack_encode_decoder_instruction(
    const QpackDecoderInstruction& instruction) {
  switch (instruction.opcode) {
    case QpackDecoderOpcode::kInsertCountIncrement:
      return hpack_encode_integer(instruction.value, 6U, 0x00U);
    case QpackDecoderOpcode::kSectionAcknowledgment:
      return hpack_encode_integer(instruction.value, 7U, 0x80U);
    case QpackDecoderOpcode::kStreamCancellation:
      return hpack_encode_integer(instruction.value, 6U, 0x40U);
  }
  return Error(ErrorCode::kInvalidArgument, "QPACK: unknown decoder opcode");
}

Result<std::vector<QpackDecoderInstruction>>
qpack_decode_decoder_stream_prefix(std::string_view data,
                                   std::size_t* consumed) {
  std::vector<QpackDecoderInstruction> out;
  std::size_t pos = 0U;
  while (pos < data.size()) {
    const unsigned char first = static_cast<unsigned char>(data[pos]);
    QpackDecoderInstruction instruction;
    unsigned prefix_bits = 6U;
    if ((first & 0x80U) != 0U) {
      instruction.opcode = QpackDecoderOpcode::kSectionAcknowledgment;
      prefix_bits = 7U;
    } else if ((first & 0x40U) != 0U) {
      instruction.opcode = QpackDecoderOpcode::kStreamCancellation;
    } else {
      instruction.opcode = QpackDecoderOpcode::kInsertCountIncrement;
    }
    std::uint64_t value = 0U;
    std::size_t n = 0U;
    const ParseStatus st = try_prefixed_int(data, pos, prefix_bits, &value, &n);
    if (st == ParseStatus::kIncomplete) break;
    if (st == ParseStatus::kError) {
      return Error(ErrorCode::kFormat, "QPACK: malformed decoder instruction");
    }
    instruction.value = value;
    out.push_back(instruction);
    pos += n;
  }
  if (consumed != nullptr) *consumed = pos;
  return out;
}

Result<std::vector<QpackDecoderInstruction>> qpack_decode_decoder_stream(
    std::string_view data) {
  std::size_t consumed = 0U;
  auto out = qpack_decode_decoder_stream_prefix(data, &consumed);
  if (!out) return out.error();
  if (consumed != data.size()) {
    return Error(ErrorCode::kFormat, "QPACK: trailing decoder instruction");
  }
  return out;
}

// --------------------------- Field section prefix ------------------------

Result<QpackFieldSectionPrefix> qpack_decode_field_section_prefix(
    std::string_view data, std::uint64_t max_entries,
    std::uint64_t total_inserts) {
  if (data.empty()) {
    return Error(ErrorCode::kFormat, "QPACK: truncated field section prefix");
  }
  auto encoded_ric = qpack_decode_prefixed_int(data, 0U, 8U);
  if (!encoded_ric) return encoded_ric.error();
  const std::size_t base_offset = encoded_ric.value().second;
  if (base_offset >= data.size()) {
    return Error(ErrorCode::kFormat, "QPACK: truncated Base prefix");
  }
  const bool sign = (static_cast<unsigned char>(data[base_offset]) & 0x80U) != 0U;
  auto delta = qpack_decode_prefixed_int(data, base_offset, 7U);
  if (!delta) return delta.error();

  QpackFieldSectionPrefix prefix;
  prefix.encoded_size = base_offset + delta.value().second;
  const std::uint64_t enc = encoded_ric.value().first;
  if (enc == 0U) {
    prefix.required_insert_count = 0U;
  } else {
    const std::uint64_t full_range = 2U * max_entries;
    if (full_range == 0U || enc > full_range) {
      return Error(ErrorCode::kFormat, "QPACK: invalid Required Insert Count");
    }
    const std::uint64_t max_value = total_inserts + max_entries;
    const std::uint64_t max_wrapped = (max_value / full_range) * full_range;
    std::uint64_t ric = max_wrapped + enc - 1U;
    if (ric > max_value) {
      if (ric <= full_range) {
        return Error(ErrorCode::kFormat, "QPACK: wrapped Insert Count invalid");
      }
      ric -= full_range;
    }
    if (ric == 0U) {
      return Error(ErrorCode::kFormat, "QPACK: zero wrapped Insert Count");
    }
    prefix.required_insert_count = ric;
  }
  if (sign) {
    if (delta.value().first >= prefix.required_insert_count) {
      return Error(ErrorCode::kFormat, "QPACK: negative Base");
    }
    prefix.base =
        prefix.required_insert_count - delta.value().first - 1U;
  } else {
    prefix.base =
        prefix.required_insert_count + delta.value().first;
  }
  return prefix;
}

// --------------------------- Field lines ---------------------------------

namespace {

std::string encode_ric(std::uint64_t required_insert_count,
                       std::uint64_t max_entries) {
  if (required_insert_count == 0U) return std::string(1U, '\0');
  const std::uint64_t full_range = 2U * max_entries;
  const std::uint64_t enc =
      (required_insert_count % full_range) + 1U;
  return hpack_encode_integer(enc, 8U, 0x00U);
}

Result<std::string_view> static_name(std::uint64_t index) {
  if (index >= kStaticTable.size()) {
    return Error(ErrorCode::kFormat, "QPACK: static index out of range");
  }
  return std::string_view(kStaticTable[static_cast<std::size_t>(index)].name);
}

Result<std::pair<std::string, std::string>> resolve_dynamic_entry(
    const QpackDynamicTable& table, std::uint64_t abs_index,
    std::uint64_t total_inserts) {
  if (abs_index >= total_inserts) {
    return Error(ErrorCode::kFormat, "QPACK: unacknowledged dynamic reference");
  }
  const QpackDynamicEntry* entry = table.entry(abs_index);
  if (entry == nullptr) {
    return Error(ErrorCode::kFormat, "QPACK: evicted dynamic reference");
  }
  return std::make_pair(entry->name, entry->value);
}

// Decodes all field lines starting at `pos`. Returns nullopt when blocked on
// an unacknowledged dynamic reference (Required Insert Count not yet reached).
Result<std::optional<std::vector<HpackHeader>>> decode_field_lines(
    std::string_view data, std::size_t pos, const QpackDynamicTable& table,
    std::uint64_t base, std::uint64_t total_inserts,
    std::uint64_t required_insert_count) {
  std::vector<HpackHeader> headers;
  while (pos < data.size()) {
    const unsigned char first = static_cast<unsigned char>(data[pos]);
    if ((first & 0x80U) != 0U) {
      // Indexed Field Line: 1 T Index(6+).
      const bool static_ref = (first & 0x40U) != 0U;
      auto index = qpack_decode_prefixed_int(data, pos, 6U);
      if (!index) return index.error();
      pos += index.value().second;
      if (static_ref) {
        if (index.value().first >= kStaticTable.size()) {
          return Error(ErrorCode::kFormat, "QPACK: static index out of range");
        }
        const auto& row =
            kStaticTable[static_cast<std::size_t>(index.value().first)];
        headers.push_back({std::string(row.name), std::string(row.value)});
      } else {
        if (index.value().first >= base) {
          return Error(ErrorCode::kFormat, "QPACK: dynamic index out of range");
        }
        const std::uint64_t abs = base - 1U - index.value().first;
        if (abs >= required_insert_count) {
          return Error(ErrorCode::kFormat, "QPACK: dynamic index beyond RIC");
        }
        if (abs >= total_inserts) return std::optional<std::vector<HpackHeader>>{};
        auto entry = resolve_dynamic_entry(table, abs, total_inserts);
        if (!entry) return entry.error();
        headers.push_back({std::move(entry.value().first),
                           std::move(entry.value().second)});
      }
    } else if ((first & 0xC0U) == 0x40U) {
      // Literal Field Line with Name Reference: 0 1 N T NameIndex(4+).
      const bool static_ref = (first & 0x10U) != 0U;
      auto index = qpack_decode_prefixed_int(data, pos, 4U);
      if (!index) return index.error();
      pos += index.value().second;
      std::string name;
      if (static_ref) {
        auto ref = static_name(index.value().first);
        if (!ref) return ref.error();
        name.assign(ref.value());
      } else {
        if (index.value().first >= base) {
          return Error(ErrorCode::kFormat, "QPACK: dynamic name index out of range");
        }
        const std::uint64_t abs = base - 1U - index.value().first;
        if (abs >= required_insert_count) {
          return Error(ErrorCode::kFormat, "QPACK: dynamic name beyond RIC");
        }
        if (abs >= total_inserts) return std::optional<std::vector<HpackHeader>>{};
        auto entry = resolve_dynamic_entry(table, abs, total_inserts);
        if (!entry) return entry.error();
        name = std::move(entry.value().first);
      }
      auto value = decode_qpack_string_at(data, pos);
      if (!value) return value.error();
      pos += value.value().second;
      headers.push_back({std::move(name), std::move(value.value().first)});
    } else if ((first & 0xF0U) == 0x10U) {
      // Indexed Field Line with Post-Base Index: 0001 Index(4+).
      auto index = qpack_decode_prefixed_int(data, pos, 4U);
      if (!index) return index.error();
      pos += index.value().second;
      const std::uint64_t abs = base + index.value().first;
      if (abs >= required_insert_count) {
        return Error(ErrorCode::kFormat, "QPACK: post-base index beyond RIC");
      }
      if (abs >= total_inserts) return std::optional<std::vector<HpackHeader>>{};
      auto entry = resolve_dynamic_entry(table, abs, total_inserts);
      if (!entry) return entry.error();
      headers.push_back({std::move(entry.value().first),
                         std::move(entry.value().second)});
    } else if ((first & 0xE0U) == 0x00U) {
      // Literal Field Line with Post-Base Name Reference: 0000 N NameIdx(3+).
      auto index = qpack_decode_prefixed_int(data, pos, 3U);
      if (!index) return index.error();
      pos += index.value().second;
      const std::uint64_t abs = base + index.value().first;
      if (abs >= required_insert_count) {
        return Error(ErrorCode::kFormat, "QPACK: post-base name beyond RIC");
      }
      if (abs >= total_inserts) return std::optional<std::vector<HpackHeader>>{};
      auto entry = resolve_dynamic_entry(table, abs, total_inserts);
      if (!entry) return entry.error();
      auto value = decode_qpack_string_at(data, pos);
      if (!value) return value.error();
      pos += value.value().second;
      headers.push_back({std::move(entry.value().first),
                         std::move(value.value().first)});
    } else if ((first & 0xE0U) == 0x20U) {
      // Literal Field Line with Literal Name: 001 N H NameLen(3+).
      const bool huffman = (first & 0x08U) != 0U;
      auto length = qpack_decode_prefixed_int(data, pos, 3U);
      if (!length) return length.error();
      pos += length.value().second;
      if (length.value().first > data.size() - pos) {
        return Error(ErrorCode::kFormat, "QPACK: name truncated");
      }
      const std::string encoded = std::string(
          data.substr(pos, static_cast<std::size_t>(length.value().first)));
      pos += static_cast<std::size_t>(length.value().first);
      std::string name = encoded;
      if (huffman) {
        auto decoded = hpack_huffman_decode(encoded);
        if (!decoded) return decoded.error();
        name = std::move(decoded.value());
      }
      auto value = decode_qpack_string_at(data, pos);
      if (!value) return value.error();
      pos += value.value().second;
      headers.push_back({std::move(name), std::move(value.value().first)});
    } else {
      return Error(ErrorCode::kFormat, "QPACK: invalid field line prefix");
    }
  }
  return std::optional<std::vector<HpackHeader>>(std::move(headers));
}

}  // namespace

// --------------------------- Stateful encoder ----------------------------

struct QpackEncoder::Impl {
  std::uint64_t max_table_capacity = 0U;
  QpackDynamicTable table;
  std::uint64_t known_received_count = 0U;
  // Unacknowledged field sections with non-zero RIC per stream (oldest first).
  std::map<std::uint64_t, std::deque<std::uint64_t>> outstanding_by_stream;
  std::size_t outstanding_total = 0U;
  // Peer's SETTINGS_QPACK_BLOCKED_STREAMS (unlimited by default).
  std::uint64_t max_blocked_streams = std::numeric_limits<std::uint64_t>::max();

  explicit Impl(std::uint64_t max_capacity)
      : max_table_capacity(max_capacity), table(0U) {}

  std::uint64_t max_entries() const noexcept {
    return max_table_capacity / kQpackEntrySizeOverhead;
  }

  bool stream_is_blocked(std::uint64_t stream_id) const noexcept {
    auto it = outstanding_by_stream.find(stream_id);
    return it != outstanding_by_stream.end() && !it->second.empty() &&
           it->second.front() > known_received_count;
  }

  std::size_t blocked_stream_count() const noexcept {
    std::size_t count = 0U;
    for (const auto& entry : outstanding_by_stream) {
      if (!entry.second.empty() && entry.second.front() > known_received_count) {
        ++count;
      }
    }
    return count;
  }

  bool can_block_stream(std::uint64_t stream_id) const noexcept {
    return stream_is_blocked(stream_id) ||
           blocked_stream_count() < max_blocked_streams;
  }

  // RFC 9204 section 2.1.1: only acknowledged entries may be evicted.
  bool can_insert(std::uint64_t entry_size) const noexcept {
    if (entry_size > table.capacity()) return false;
    const std::uint64_t needed =
        table.size() + entry_size > table.capacity()
            ? table.size() + entry_size - table.capacity()
            : 0U;
    std::uint64_t freed = 0U;
    const std::uint64_t oldest = table.insert_count() - table.entry_count();
    for (std::uint64_t i = 0U; freed < needed; ++i) {
      const std::uint64_t abs = oldest + i;
      if (abs >= known_received_count) return false;
      const QpackDynamicEntry* entry = table.entry(abs);
      if (entry == nullptr) return false;
      freed += entry->size();
    }
    return true;
  }

  static std::size_t find_static_exact(const HpackHeader& header) {
    for (std::size_t i = 0U; i < kStaticTable.size(); ++i) {
      if (header.name == kStaticTable[i].name &&
          header.value == kStaticTable[i].value) {
        return i;
      }
    }
    return kStaticTable.size();
  }
  static std::size_t find_static_name(std::string_view name) {
    for (std::size_t i = 0U; i < kStaticTable.size(); ++i) {
      if (name == kStaticTable[i].name) return i;
    }
    return kStaticTable.size();
  }
  // Returns the absolute index of a matching dynamic table entry.
  std::optional<std::uint64_t> find_dynamic_exact(
      const HpackHeader& header) const {
    const std::uint64_t oldest = table.insert_count() - table.entry_count();
    for (std::uint64_t abs = oldest; abs < table.insert_count(); ++abs) {
      const QpackDynamicEntry* entry = table.entry(abs);
      if (entry != nullptr && entry->name == header.name &&
          entry->value == header.value) {
        return abs;
      }
    }
    return std::nullopt;
  }
  std::optional<std::uint64_t> find_dynamic_name(
      std::string_view name) const {
    const std::uint64_t oldest = table.insert_count() - table.entry_count();
    for (std::uint64_t abs = oldest; abs < table.insert_count(); ++abs) {
      const QpackDynamicEntry* entry = table.entry(abs);
      if (entry != nullptr && entry->name == name) return abs;
    }
    return std::nullopt;
  }
  std::uint64_t relative_of(std::uint64_t abs) const noexcept {
    return table.insert_count() - 1U - abs;
  }
};

QpackEncoder::QpackEncoder(std::uint64_t max_table_capacity)
    : impl_(std::make_unique<Impl>(max_table_capacity)) {}
QpackEncoder::~QpackEncoder() = default;
QpackEncoder::QpackEncoder(QpackEncoder&&) noexcept = default;
QpackEncoder& QpackEncoder::operator=(QpackEncoder&&) noexcept = default;

Result<std::string> QpackEncoder::set_capacity(std::uint64_t capacity) {
  if (capacity > impl_->max_table_capacity) {
    return Error(ErrorCode::kInvalidArgument,
                 "QPACK: capacity exceeds decoder limit");
  }
  impl_->table.set_capacity(capacity);
  QpackEncoderInstruction instruction;
  instruction.opcode = QpackEncoderOpcode::kSetDynamicTableCapacity;
  instruction.capacity = capacity;
  return qpack_encode_encoder_instruction(instruction);
}

Result<void> QpackEncoder::set_max_blocked_streams(
    std::uint64_t max_blocked_streams) {
  impl_->max_blocked_streams = max_blocked_streams;
  return {};
}

Result<QpackEncoder::EncodedSection> QpackEncoder::encode_field_section(
    const std::vector<HpackHeader>& headers,
    std::optional<std::uint64_t> stream_id) {
  // Phase 1: emit encoder-stream insertions and plan each field line. Dynamic
  // references are recorded by absolute index; relative indices are computed
  // in phase 2 once the final Base (Required Insert Count) is known.
  struct LinePlan {
    enum class Kind {
      kIndexedStatic,
      kIndexedDynamic,
      kLiteralStaticName,
      kLiteralDynamicName,
      kLiteralName,
    };
    Kind kind = Kind::kLiteralName;
    std::uint64_t index = 0U;  // static index or dynamic absolute index
    std::string name;
    std::string value;
  };
  EncodedSection result;
  std::vector<LinePlan> plans;
  plans.reserve(headers.size());
  for (const auto& header : headers) {
    const std::size_t static_exact = Impl::find_static_exact(header);
    if (static_exact < kStaticTable.size()) {
      plans.push_back({LinePlan::Kind::kIndexedStatic, static_exact, {}, {}});
      continue;
    }
    const bool pseudo = !header.name.empty() && header.name[0] == ':';
    const auto dynamic_exact =
        pseudo ? std::nullopt : impl_->find_dynamic_exact(header);
    if (dynamic_exact.has_value()) {
      plans.push_back(
          {LinePlan::Kind::kIndexedDynamic, dynamic_exact.value(), {}, {}});
      continue;
    }

    const std::size_t static_name = Impl::find_static_name(header.name);
    const auto dynamic_name =
        pseudo ? std::nullopt : impl_->find_dynamic_name(header.name);
    const std::uint64_t dynamic_name_abs = dynamic_name.value_or(0U);
    if (!pseudo &&
        impl_->can_insert(QpackDynamicEntry{header.name, header.value}.size())) {
      // A newly inserted entry makes RIC exceed Known Received Count, so the
      // section may block its stream. Check the peer's blocked-stream limit
      // before mutating the table or emitting encoder-stream bytes.
      if (stream_id.has_value() &&
          !impl_->can_block_stream(stream_id.value())) {
        return Error(ErrorCode::kInvalidArgument,
                     "QPACK: peer blocked streams limit exceeded");
      }
      QpackEncoderInstruction instruction;
      if (static_name < kStaticTable.size()) {
        instruction.opcode = QpackEncoderOpcode::kInsertWithNameReference;
        instruction.static_ref = true;
        instruction.name_index = static_name;
      } else if (dynamic_name.has_value()) {
        instruction.opcode = QpackEncoderOpcode::kInsertWithNameReference;
        instruction.static_ref = false;
        instruction.name_index = impl_->relative_of(dynamic_name_abs);
      } else {
        instruction.opcode = QpackEncoderOpcode::kInsertWithLiteralName;
        instruction.name = header.name;
      }
      instruction.value = header.value;
      auto encoded = qpack_encode_encoder_instruction(instruction);
      if (!encoded) return encoded.error();
      result.encoder_stream.append(encoded.value());
      impl_->table.insert(header.name, header.value);
      plans.push_back({LinePlan::Kind::kIndexedDynamic,
                       impl_->table.insert_count() - 1U, {}, {}});
      continue;
    }

    if (static_name < kStaticTable.size()) {
      plans.push_back({LinePlan::Kind::kLiteralStaticName, static_name, {},
                       header.value});
    } else if (dynamic_name.has_value()) {
      plans.push_back({LinePlan::Kind::kLiteralDynamicName, dynamic_name_abs,
                       {}, header.value});
    } else {
      plans.push_back(
          {LinePlan::Kind::kLiteralName, 0U, header.name, header.value});
    }
  }

  // Phase 2: exact Required Insert Count = highest referenced absolute index
  // + 1 (0 when no dynamic entry is referenced), Base = RIC (Delta Base = 0),
  // so every dynamic reference uses a pre-base relative index relative to Base.
  bool has_dynamic_ref = false;
  std::uint64_t max_abs = 0U;
  for (const auto& plan : plans) {
    if (plan.kind == LinePlan::Kind::kIndexedDynamic ||
        plan.kind == LinePlan::Kind::kLiteralDynamicName) {
      has_dynamic_ref = true;
      max_abs = std::max(max_abs, plan.index);
    }
  }
  const std::uint64_t ric = has_dynamic_ref ? max_abs + 1U : 0U;
  if (ric != 0U && stream_id.has_value() &&
      ric > impl_->known_received_count &&
      !impl_->can_block_stream(stream_id.value())) {
    return Error(ErrorCode::kInvalidArgument,
                 "QPACK: peer blocked streams limit exceeded");
  }
  const std::uint64_t base = ric;
  result.field_section = encode_ric(ric, impl_->max_entries());
  result.field_section.push_back('\0');  // Sign=0, Delta Base=0
  if (ric != 0U && stream_id.has_value()) {
    impl_->outstanding_by_stream[stream_id.value()].push_back(ric);
    ++impl_->outstanding_total;
  }
  for (const auto& plan : plans) {
    switch (plan.kind) {
      case LinePlan::Kind::kIndexedStatic:
        result.field_section.append(
            hpack_encode_integer(plan.index, 6U, 0xC0U));
        break;
      case LinePlan::Kind::kIndexedDynamic:
        result.field_section.append(hpack_encode_integer(
            base - 1U - plan.index, 6U, 0x80U));
        break;
      case LinePlan::Kind::kLiteralStaticName:
        result.field_section.append(
            hpack_encode_integer(plan.index, 4U, 0x50U));
        result.field_section.append(encode_qpack_string(plan.value, true));
        break;
      case LinePlan::Kind::kLiteralDynamicName:
        result.field_section.append(hpack_encode_integer(
            base - 1U - plan.index, 4U, 0x40U));
        result.field_section.append(encode_qpack_string(plan.value, true));
        break;
      case LinePlan::Kind::kLiteralName: {
        const std::string raw_name(plan.name);
        const std::string coded_name = hpack_huffman_encode(plan.name);
        const bool name_huffman = coded_name.size() < raw_name.size();
        result.field_section.append(hpack_encode_integer(
            (name_huffman ? coded_name.size() : raw_name.size()), 3U,
            name_huffman ? 0x28U : 0x20U));
        result.field_section.append(name_huffman ? coded_name : raw_name);
        result.field_section.append(encode_qpack_string(plan.value, true));
        break;
      }
    }
  }
  return result;
}

Result<void> QpackEncoder::receive_decoder_stream(std::string_view data) {
  auto instructions = qpack_decode_decoder_stream(data);
  if (!instructions) return instructions.error();
  for (const auto& instruction : instructions.value()) {
    if (instruction.opcode == QpackDecoderOpcode::kInsertCountIncrement) {
      if (instruction.value == 0U ||
          instruction.value >
              impl_->table.insert_count() - impl_->known_received_count) {
        return Error(ErrorCode::kFormat,
                     "QPACK: invalid Insert Count Increment");
      }
      impl_->known_received_count += instruction.value;
    } else if (instruction.opcode ==
               QpackDecoderOpcode::kSectionAcknowledgment) {
      // RFC 9204 2.2.2.1/4.4.1: acknowledges the earliest unacknowledged
      // field section with non-zero RIC on the stream and raises KRC to its
      // RIC. Unknown stream / all already acknowledged -> stream error.
      auto it = impl_->outstanding_by_stream.find(instruction.value);
      if (it == impl_->outstanding_by_stream.end() || it->second.empty()) {
        return Error(ErrorCode::kFormat,
                     "QPACK: Section Acknowledgment without outstanding "
                     "field section (QPACK_DECODER_STREAM_ERROR)");
      }
      const std::uint64_t ric = it->second.front();
      it->second.pop_front();
      --impl_->outstanding_total;
      if (it->second.empty()) impl_->outstanding_by_stream.erase(it);
      if (ric > impl_->known_received_count) {
        impl_->known_received_count = ric;
      }
    } else if (instruction.opcode ==
               QpackDecoderOpcode::kStreamCancellation) {
      // RFC 9204 4.4.2: removes outstanding references on the stream without
      // acknowledging table updates (Known Received Count unchanged).
      auto it = impl_->outstanding_by_stream.find(instruction.value);
      if (it != impl_->outstanding_by_stream.end()) {
        impl_->outstanding_total -= it->second.size();
        impl_->outstanding_by_stream.erase(it);
      }
    }
  }
  return {};
}

std::uint64_t QpackEncoder::capacity() const noexcept {
  return impl_->table.capacity();
}
std::uint64_t QpackEncoder::insert_count() const noexcept {
  return impl_->table.insert_count();
}
std::uint64_t QpackEncoder::known_received_count() const noexcept {
  return impl_->known_received_count;
}
std::size_t QpackEncoder::entry_count() const noexcept {
  return impl_->table.entry_count();
}
std::size_t QpackEncoder::outstanding_section_count() const noexcept {
  return impl_->outstanding_total;
}
std::size_t QpackEncoder::blocked_stream_count() const noexcept {
  return impl_->blocked_stream_count();
}

// --------------------------- Stateful decoder ----------------------------

struct QpackDecoder::Impl {
  std::uint64_t max_table_capacity = 0U;
  QpackDynamicTable table;
  std::string pending_decoder_stream;

  explicit Impl(std::uint64_t max_capacity)
      : max_table_capacity(max_capacity), table(0U) {}

  std::uint64_t max_entries() const noexcept {
    return max_table_capacity / kQpackEntrySizeOverhead;
  }
};

QpackDecoder::QpackDecoder(std::uint64_t max_table_capacity)
    : impl_(std::make_unique<Impl>(max_table_capacity)) {}
QpackDecoder::~QpackDecoder() = default;
QpackDecoder::QpackDecoder(QpackDecoder&&) noexcept = default;
QpackDecoder& QpackDecoder::operator=(QpackDecoder&&) noexcept = default;

Result<std::uint64_t> QpackDecoder::receive_encoder_stream(
    std::string_view data) {
  auto instructions = qpack_decode_encoder_stream(data);
  if (!instructions) return instructions.error();
  std::uint64_t insertions = 0U;
  for (const auto& instruction : instructions.value()) {
    switch (instruction.opcode) {
      case QpackEncoderOpcode::kSetDynamicTableCapacity: {
        if (instruction.capacity > impl_->max_table_capacity) {
          return Error(ErrorCode::kFormat,
                       "QPACK: capacity exceeds decoder limit");
        }
        impl_->table.set_capacity(instruction.capacity);
        break;
      }
      case QpackEncoderOpcode::kInsertWithNameReference: {
        std::string name;
        if (instruction.static_ref) {
          auto ref = static_name(instruction.name_index);
          if (!ref) return ref.error();
          name.assign(ref.value());
        } else {
          const QpackDynamicEntry* entry =
              impl_->table.relative(instruction.name_index);
          if (entry == nullptr) {
            return Error(ErrorCode::kFormat,
                         "QPACK: invalid dynamic name reference");
          }
          name = entry->name;
        }
        if (!impl_->table.insert(name, instruction.value)) {
          return Error(ErrorCode::kFormat, "QPACK: entry too large for capacity");
        }
        ++insertions;
        break;
      }
      case QpackEncoderOpcode::kInsertWithLiteralName: {
        if (!impl_->table.insert(instruction.name, instruction.value)) {
          return Error(ErrorCode::kFormat, "QPACK: entry too large for capacity");
        }
        ++insertions;
        break;
      }
      case QpackEncoderOpcode::kDuplicate: {
        const QpackDynamicEntry* entry =
            impl_->table.relative(instruction.name_index);
        if (entry == nullptr) {
          return Error(ErrorCode::kFormat, "QPACK: invalid duplicate index");
        }
        const std::string name = entry->name;
        const std::string value = entry->value;
        if (!impl_->table.insert(name, value)) {
          return Error(ErrorCode::kFormat, "QPACK: duplicate too large");
        }
        ++insertions;
        break;
      }
    }
  }
  return insertions;
}

Result<std::optional<std::vector<HpackHeader>>>
QpackDecoder::decode_field_section(std::string_view data,
                                   std::optional<std::uint64_t> stream_id) {
  auto prefix = qpack_decode_field_section_prefix(
      data, impl_->max_entries(), impl_->table.insert_count());
  if (!prefix) return prefix.error();
  const std::uint64_t ric = prefix.value().required_insert_count;
  if (ric > impl_->table.insert_count()) {
    return std::optional<std::vector<HpackHeader>>{};
  }
  auto lines = decode_field_lines(data, prefix.value().encoded_size,
                                  impl_->table, prefix.value().base,
                                  impl_->table.insert_count(), ric);
  if (!lines) return lines.error();
  if (lines.value().has_value() && ric != 0U && stream_id.has_value()) {
    // RFC 9204 section 4.4.1: emit Section Ack after processing a field
    // section whose declared Required Insert Count is non-zero.
    auto ack = qpack_encode_decoder_instruction(
        {QpackDecoderOpcode::kSectionAcknowledgment, stream_id.value()});
    if (!ack) return ack.error();
    impl_->pending_decoder_stream.append(ack.value());
  }
  return lines;
}

Result<void> QpackDecoder::cancel_stream(std::uint64_t stream_id) {
  auto instruction = qpack_encode_decoder_instruction(
      {QpackDecoderOpcode::kStreamCancellation, stream_id});
  if (!instruction) return instruction.error();
  impl_->pending_decoder_stream.append(instruction.value());
  return {};
}

std::string QpackDecoder::take_decoder_stream() {
  std::string out;
  out.swap(impl_->pending_decoder_stream);
  return out;
}

std::uint64_t QpackDecoder::capacity() const noexcept {
  return impl_->table.capacity();
}
std::uint64_t QpackDecoder::insert_count() const noexcept {
  return impl_->table.insert_count();
}
std::size_t QpackDecoder::entry_count() const noexcept {
  return impl_->table.entry_count();
}

}  // namespace apparch::platform
