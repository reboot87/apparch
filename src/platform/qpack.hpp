#pragma once

// Minimal RFC 9204 QPACK static-table-only field section codec for HTTP/3.
//
// Uses the 99-entry static table (Appendix A) plus literal field lines, with
// Required Insert Count = 0 and Base = 0. No dynamic table, encoder/decoder
// streams or blocked decoding: references into the dynamic table are rejected
// explicitly rather than silently misdecoded. All wire primitives (prefixed
// integers and Huffman-coded string literals) are shared with HPACK (RFC 7541
// sections 5.1/5.2), which RFC 9204 section 4.1 adopts verbatim.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/http2_hpack.hpp"

namespace apparch::platform {

constexpr std::size_t kQpackStaticTableSize = 99U;

// RFC 9204 Appendix A static table entry (index 0..98).
struct QpackStaticEntry {
  std::string_view name;
  std::string_view value;
};
foundation::Result<QpackStaticEntry> qpack_static_table_entry(
    std::size_t index);

// RFC 9204 section 4.1.1 prefixed integer (prefix_bits 1..8, high bits in
// `prefix`). Returns the value and the number of bytes consumed from `pos`.
std::string qpack_encode_prefixed_int(std::uint64_t value,
                                      unsigned prefix_bits,
                                      unsigned char prefix = 0);
foundation::Result<std::pair<std::uint64_t, std::size_t>>
qpack_decode_prefixed_int(std::string_view data, std::size_t pos,
                          unsigned prefix_bits);

// RFC 9204 section 4.1.2 string literal (H bit + 7-bit prefix length).
std::string qpack_encode_string(std::string_view text, bool huffman = true);
foundation::Result<std::pair<std::string, std::size_t>>
qpack_decode_string(std::string_view data, std::size_t pos);

// Encodes a field section with prefix (Required Insert Count=0, Base=0) and
// field lines chosen from: Indexed Field Line (static), Literal Field Line
// with Static Name Reference, and Literal Field Line with Literal Name.
foundation::Result<std::string> qpack_encode_field_section(
    const std::vector<HpackHeader>& headers);

// Decodes a field section produced by qpack_encode_field_section (or any
// static-table-only encoder). Rejects dynamic table references, nonzero
// Required Insert Count / Base, malformed integers, invalid Huffman strings
// and trailing bytes.
foundation::Result<std::vector<HpackHeader>> qpack_decode_field_section(
    std::string_view data);

}  // namespace apparch::platform
