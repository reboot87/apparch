#pragma once

// RFC 7541 HPACK header compression for HTTP/2. No third-party dependency;
// the static table (Appendix A) and Huffman code (Appendix B) are generated
// from the RFC text into detail/http2_hpack_tables.hpp.
//
// Both the encoder and decoder are stateful: they maintain an RFC 7541 dynamic
// table across successive header blocks on the same HTTP/2 connection. A
// decoder rejects dynamic table size updates exceeding the maximum it was
// configured with (the peer's SETTINGS_HEADER_TABLE_SIZE).

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::platform {

struct HpackHeader {
  std::string name;
  std::string value;
};

// RFC 7541 section 5.1 integer representation. `prefix_bits` is 1..8 and
// `prefix` supplies the high bits of the first byte; the low `prefix_bits`
// carry the integer (or 2^prefix_bits-1 when it overflows into continuation
// bytes). Decoding takes the position just after the first byte and returns
// the value plus the total number of bytes consumed for the integer.
std::string hpack_encode_integer(std::uint64_t value, unsigned prefix_bits,
                                 unsigned char prefix = 0);
foundation::Result<std::pair<std::uint64_t, std::size_t>>
hpack_decode_integer(std::string_view data, std::size_t pos,
                     unsigned prefix_bits);  // ignores the high flag bits

// RFC 7541 section 5.2 / Appendix B. Huffman encoding appends the most
// significant bits of the EOS symbol as padding to reach a byte boundary.
// Decoding rejects the EOS symbol inside a string, over-long padding (>7 bits)
// and padding that is not a prefix of EOS (all ones).
std::string hpack_huffman_encode(std::string_view data);
foundation::Result<std::string> hpack_huffman_decode(std::string_view data);

// RFC 7541 section 5.2 string literal: one H bit, integer length (7-bit
// prefix), then the raw or Huffman-coded bytes.
std::string hpack_encode_string(std::string_view text, bool huffman = true);
foundation::Result<std::pair<std::string, std::size_t>>
hpack_decode_string(std::string_view data, std::size_t pos);

class HpackEncoder final {
 public:
  explicit HpackEncoder(std::size_t max_table_size = 4096);

  // Encodes one header block. Emits a dynamic table size update at the start
  // of the block when set_max_table_size() changed the limit since the last
  // encode(). Inserts literal-with-incremental-indexing entries into the
  // dynamic table subject to the configured size.
  std::string encode(const std::vector<HpackHeader>& headers);

  // Updates the maximum dynamic table size, evicting entries as needed. The
  // new limit is signalled on the next encode().
  void set_max_table_size(std::size_t size);
  std::size_t max_table_size() const noexcept { return max_table_size_; }
  std::size_t dynamic_table_size() const noexcept;

 private:
  struct Entry {
    std::string name;
    std::string value;
    std::size_t size = 0;  // name.size() + value.size() + 32
  };
  int find(const std::string& name, const std::string& value) const;
  void evict();
  void add(const std::string& name, const std::string& value);

  std::size_t max_table_size_;
  bool pending_size_update_ = false;
  std::vector<Entry> dynamic_;  // oldest at front, newest at back
};

class HpackDecoder final {
 public:
  explicit HpackDecoder(std::size_t max_table_size = 4096);

  // Decodes one header block, applying any leading dynamic table size updates
  // and inserting literal-with-incremental-indexing entries. The decoder keeps
  // its dynamic table across calls.
  foundation::Result<std::vector<HpackHeader>> decode(std::string_view block);

  void set_max_table_size(std::size_t size);
  std::size_t max_table_size() const noexcept { return max_table_size_; }
  std::size_t dynamic_table_size() const noexcept;

 private:
  struct Entry {
    std::string name;
    std::string value;
    std::size_t size = 0;
  };
  foundation::Result<HpackHeader> indexed(std::uint64_t index) const;
  void evict();
  void add(std::string name, std::string value);
  void set_dynamic_limit(std::size_t size);

  std::size_t max_table_size_;
  std::size_t dynamic_limit_;
  std::vector<Entry> dynamic_;
};

}  // namespace apparch::platform
