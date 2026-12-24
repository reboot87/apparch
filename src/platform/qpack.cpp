#include "platform/qpack.hpp"

#include <algorithm>
#include <array>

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

}  // namespace apparch::platform
