#pragma once

// RFC 9204 QPACK field section codec for HTTP/3.
//
// Includes the 99-entry static table (Appendix A), literal field lines, and
// the dynamic table with encoder/decoder stream instructions, wrapped Required
// Insert Count, signed Delta Base, post-base indexing and blocked decoding.
// The stateless qpack_encode_field_section()/qpack_decode_field_section()
// helpers stay static-table-only (Required Insert Count = 0, Base = 0) for
// backward compatibility; use QpackEncoder/QpackDecoder for dynamic tables.
// Section Acknowledgment / Stream Cancellation update the encoder's Known
// Received Count and outstanding reference tracking (RFC 9204 section 4.4).
// All wire primitives (prefixed integers and Huffman-coded string literals)
// are shared with HPACK (RFC 7541 sections 5.1/5.2), which RFC 9204 section
// 4.1 adopts verbatim.

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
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

// RFC 9204 section 3.2.2: entry size = len(name) + len(value) + 32.
constexpr std::uint64_t kQpackEntrySizeOverhead = 32U;

struct QpackDynamicEntry {
  std::string name;
  std::string value;
  std::uint64_t size() const noexcept {
    return name.size() + value.size() + kQpackEntrySizeOverhead;
  }
};

// RFC 9204 section 4.3 encoder stream instructions.
enum class QpackEncoderOpcode : std::uint8_t {
  kSetDynamicTableCapacity = 0,  // 001
  kInsertWithNameReference,      // 1 T (T=1 static, T=0 dynamic)
  kInsertWithLiteralName,        // 01
  kDuplicate,                    // 000 (relative dynamic index)
};

struct QpackEncoderInstruction {
  QpackEncoderOpcode opcode =
      QpackEncoderOpcode::kSetDynamicTableCapacity;
  std::uint64_t capacity = 0;     // Set Dynamic Table Capacity
  std::uint64_t name_index = 0;   // Insert With Name Reference / Duplicate
  bool static_ref = true;         // Insert With Name Reference T bit
  std::string name;               // Insert With Literal Name
  std::string value;              // Insert With Name Reference / Literal Name
};

foundation::Result<std::string> qpack_encode_encoder_instruction(
    const QpackEncoderInstruction& instruction);
// Parses a complete encoder stream segment; rejects trailing partial bytes.
foundation::Result<std::vector<QpackEncoderInstruction>>
qpack_decode_encoder_stream(std::string_view data);
// Parses as many complete instructions as possible; sets `*consumed` to the
// byte boundary and tolerates a trailing incomplete instruction (for streams
// delivered in QUIC STREAM fragments).
foundation::Result<std::vector<QpackEncoderInstruction>>
qpack_decode_encoder_stream_prefix(std::string_view data,
                                   std::size_t* consumed);

// RFC 9204 section 4.4 decoder stream instructions.
enum class QpackDecoderOpcode : std::uint8_t {
  kInsertCountIncrement = 0,  // 00
  kSectionAcknowledgment,     // 1
  kStreamCancellation,        // 01
};

struct QpackDecoderInstruction {
  QpackDecoderOpcode opcode = QpackDecoderOpcode::kInsertCountIncrement;
  std::uint64_t value = 0;  // increment or stream ID
};

foundation::Result<std::string> qpack_encode_decoder_instruction(
    const QpackDecoderInstruction& instruction);
foundation::Result<std::vector<QpackDecoderInstruction>>
qpack_decode_decoder_stream(std::string_view data);
foundation::Result<std::vector<QpackDecoderInstruction>>
qpack_decode_decoder_stream_prefix(std::string_view data,
                                   std::size_t* consumed);

// RFC 9204 section 3.2 dynamic table indexed by absolute insertion index.
// The first inserted entry has absolute index 0. Eviction removes the lowest
// absolute indices (oldest entries) until the table fits the new capacity.
class QpackDynamicTable final {
 public:
  explicit QpackDynamicTable(std::uint64_t capacity = 0U);
  ~QpackDynamicTable();
  QpackDynamicTable(const QpackDynamicTable&) = delete;
  QpackDynamicTable& operator=(const QpackDynamicTable&) = delete;
  QpackDynamicTable(QpackDynamicTable&&) noexcept;
  QpackDynamicTable& operator=(QpackDynamicTable&&) noexcept;

  void set_capacity(std::uint64_t capacity) noexcept;
  std::uint64_t capacity() const noexcept;
  std::uint64_t size() const noexcept;
  std::uint64_t insert_count() const noexcept;
  std::size_t entry_count() const noexcept;
  // Inserts an entry, evicting oldest entries as needed. Returns false and
  // leaves the table unchanged if `entry.size() > capacity`.
  bool insert(std::string name, std::string value);
  const QpackDynamicEntry* entry(std::uint64_t abs_index) const noexcept;
  // Relative dynamic index: 0 addresses the most recently inserted entry.
  const QpackDynamicEntry* relative(std::uint64_t rel_index) const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// RFC 9204 section 4.5.1 field section prefix (Required Insert Count + Base).
struct QpackFieldSectionPrefix {
  std::uint64_t required_insert_count = 0;
  std::uint64_t base = 0;
  std::size_t encoded_size = 0;
};
// `max_entries` is floor(MaxTableCapacity / 32), used to decode the wrapped
// Required Insert Count; `total_inserts` is the decoder's known insert count.
foundation::Result<QpackFieldSectionPrefix> qpack_decode_field_section_prefix(
    std::string_view data, std::uint64_t max_entries,
    std::uint64_t total_inserts);

// Stateful encoder-side QPACK context (RFC 9204 section 2.1.1 / 3.2 / 4.3).
// Keeps a dynamic table in sync with the peer decoder via encoder stream
// instructions and evicts only entries acknowledged through the decoder
// stream. encode_field_section() returns both the encoder-stream bytes to
// send and the field section for a HEADERS frame.
class QpackEncoder final {
 public:
  explicit QpackEncoder(std::uint64_t max_table_capacity = 0U);
  ~QpackEncoder();
  QpackEncoder(const QpackEncoder&) = delete;
  QpackEncoder& operator=(const QpackEncoder&) = delete;
  QpackEncoder(QpackEncoder&&) noexcept;
  QpackEncoder& operator=(QpackEncoder&&) noexcept;

  struct EncodedSection {
    std::string encoder_stream;
    std::string field_section;
  };

  foundation::Result<std::string> set_capacity(std::uint64_t capacity);
  // Sets the peer's SETTINGS_QPACK_BLOCKED_STREAMS limit (RFC 9204 section
  // 2.1.2). encode_field_section() fails rather than producing a section that
  // would block more streams than allowed. The default is unlimited.
  foundation::Result<void> set_max_blocked_streams(std::uint64_t max_blocked_streams);
  // Encodes with exact Required Insert Count (max referenced absolute index
  // + 1, or 0 for static-only sections) and Base = Required Insert Count.
  // When `stream_id` is provided and RIC != 0, records the section as
  // outstanding for RFC 9204 Section Acknowledgment tracking.
  foundation::Result<EncodedSection> encode_field_section(
      const std::vector<HpackHeader>& headers,
      std::optional<std::uint64_t> stream_id = std::nullopt);
  // Processes Insert Count Increment (increases known_received_count),
  // Section Acknowledgment (acknowledges the earliest outstanding non-zero
  // RIC section on that stream and raises known_received_count to its RIC;
  // errors when none is outstanding) and Stream Cancellation (drops all
  // outstanding references for that stream without changing
  // known_received_count).
  foundation::Result<void> receive_decoder_stream(std::string_view data);

  std::uint64_t capacity() const noexcept;
  std::uint64_t insert_count() const noexcept;
  std::uint64_t known_received_count() const noexcept;
  std::size_t entry_count() const noexcept;
  std::size_t outstanding_section_count() const noexcept;
  // Number of streams with unacknowledged sections whose RIC exceeds the
  // Known Received Count (i.e. streams that may be blocked at the decoder).
  std::size_t blocked_stream_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Stateful decoder-side QPACK context (RFC 9204 section 2.1.1 / 4.5).
// Consumes encoder stream instructions and decodes field sections; a section
// whose Required Insert Count exceeds the current insert count returns
// nullopt (blocked, not an error) so the caller can retry after feeding more
// encoder-stream data.
class QpackDecoder final {
 public:
  explicit QpackDecoder(std::uint64_t max_table_capacity = 0U);
  ~QpackDecoder();
  QpackDecoder(const QpackDecoder&) = delete;
  QpackDecoder& operator=(const QpackDecoder&) = delete;
  QpackDecoder(QpackDecoder&&) noexcept;
  QpackDecoder& operator=(QpackDecoder&&) noexcept;

  // Returns the number of new insertions/duplications processed.
  foundation::Result<std::uint64_t> receive_encoder_stream(
      std::string_view data);
  // Returns nullopt when blocked on Required Insert Count (never an error).
  // On success with declared RIC != 0 and `stream_id` provided, queues a
  // Section Acknowledgment instruction for take_decoder_stream().
  foundation::Result<std::optional<std::vector<HpackHeader>>>
  decode_field_section(std::string_view data,
                       std::optional<std::uint64_t> stream_id = std::nullopt);
  // Queues a Stream Cancellation instruction (RFC 9204 section 4.4.2) for a
  // cancelled request/stream, letting the peer encoder drop outstanding
  // references without changing Known Received Count.
  foundation::Result<void> cancel_stream(std::uint64_t stream_id);
  // Drains and returns queued decoder-stream instructions (Section Ack /
  // Stream Cancellation).
  std::string take_decoder_stream();

  std::uint64_t capacity() const noexcept;
  std::uint64_t insert_count() const noexcept;
  std::size_t entry_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
