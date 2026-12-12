#pragma once

// Fragmentation for the UDP transport. The network console normally puts one
// protocol message in one datagram; this envelope lets an oversized message
// travel as several datagrams without changing the message parser.
//
// A single datagram that already fits is sent unchanged, so older peers keep
// working. Larger payloads use an ASCII header followed by raw bytes:
//
//   AF1 <id:8hex> <index>/<count> <total-size>\n<bytes>
//
// The id is derived from the payload digest, so a retransmission of the same
// message joins the same group and duplicate fragments are harmless.

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::domain {

// Space reserved for the envelope. The real header is shorter; the slack
// keeps fragments safely below the configured datagram limit.
constexpr std::size_t kFragmentHeaderBudget = 64U;

struct FragmentEnvelope {
  std::uint32_t id = 0;
  std::uint16_t index = 0;
  std::uint16_t count = 0;
  std::uint32_t total_size = 0;
  std::string payload;
};

bool is_fragment_datagram(std::string_view datagram) noexcept;

// Returns one string per datagram. An empty vector means the payload cannot
// be fragmented within `max_datagram_bytes`.
std::vector<std::string> fragment_datagram(std::string_view payload,
                                           std::size_t max_datagram_bytes);

foundation::Result<FragmentEnvelope> decode_fragment(std::string_view datagram);

// Collects fragments by id. Groups are bounded in count and total bytes so a
// hostile peer cannot grow memory without sending a complete message.
class FragmentReassembler {
 public:
  // Returns the reassembled payload once every fragment has arrived.
  // Non-fragment or malformed datagrams are ignored.
  std::optional<std::string> add(std::string_view datagram);

  // Drops groups that have been waiting longer than `timeout_ms`.
  void prune(std::int64_t now_ms, std::int64_t timeout_ms);

  void clear() { pending_.clear(); }
  std::size_t pending_count() const noexcept { return pending_.size(); }

 private:
  struct Group {
    std::uint16_t count = 0;
    std::uint32_t total_size = 0;
    std::int64_t first_seen_ms = 0;
    std::size_t bytes = 0;
    std::map<std::uint16_t, std::string> parts;
  };

  std::map<std::uint32_t, Group> pending_;
};

}  // namespace apparch::domain
