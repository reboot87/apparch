#pragma once

// Minimal RFC 8445 ICE: candidate gathering, priority and connectivity checks.
//
// This module strings together the STUN binding, TURN allocation and local
// interface enumeration that already exist in this layer. It gathers
// host / server-reflexive / relay candidates, computes the RFC 8445 candidate
// and pair priorities, and performs short-term-credentialed STUN Binding
// checks (with nomination via USE-CANDIDATE) so a caller can pick a working
// candidate pair instead of managing hole punching and relay by hand.
//
// Boundaries: checks are driven explicitly by the caller (no background
// thread or scheduling timer); there is no trickle ICE, no triggered-check
// state machine, no TCP candidates and no peer-reflexive candidate promotion
// from incoming requests. Role conflicts are surfaced as a result so the
// caller can flip roles; the tie-break value is caller supplied. As with the
// rest of the STUN/TURN code, application payloads are not encrypted here.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/discovery.hpp"
#include "platform/socket.hpp"

namespace apparch::platform {

enum class IceCandidateType {
  kHost,
  kPeerReflexive,
  kServerReflexive,
  kRelay,
};

// Recommended type preferences from RFC 8445 section 5.1.2.1.
std::uint16_t ice_type_preference(IceCandidateType type) noexcept;

// RFC 8445 section 5.1.2.1 candidate priority:
//   (2^24 * type) + (2^8 * local) + (256 - component)
std::uint32_t ice_candidate_priority(IceCandidateType type,
                                     std::uint16_t local_preference,
                                     int component);

struct IceCandidate {
  IceCandidateType type = IceCandidateType::kHost;
  std::string foundation;
  int component = 1;
  Endpoint endpoint;  // transport address advertised to the peer
  Endpoint base;      // host address the candidate was gathered from
  std::uint32_t priority = 0;
};

// RFC 8445 section 6.1.2.3 pair priority. `local_controlling` selects which
// side's priority is "G" in the formula; the result fits in 64 bits.
std::uint64_t ice_pair_priority(std::uint32_t local_priority,
                                std::uint32_t remote_priority,
                                bool local_controlling) noexcept;

struct IceGatherOptions {
  Endpoint stun_server;             // empty host skips server-reflexive
  std::string turn_server_host;     // empty skips relay
  std::uint16_t turn_server_port = 0;
  std::string turn_username;        // both set => gather one relay candidate
  std::string turn_password;
  std::int64_t turn_lifetime_seconds = 600;
  int timeout_ms = 3000;
};

// Gathers candidates in priority order (host, srflx, relay). Host candidates
// come from local_interfaces(); srflx from a STUN Binding exchange; relay from
// a TURN allocation. Failures in an optional source are skipped rather than
// failing the whole gather, so a machine without STUN/TURN still gets host
// candidates. The function errors only when no candidate at all is available.
foundation::Result<std::vector<IceCandidate>> ice_gather_candidates(
    const IceGatherOptions& options);

// Short-term credentials exchanged by signaling before checks start.
struct IceCredentials {
  std::string local_ufrag;
  std::string local_password;
  std::string remote_ufrag;
  std::string remote_password;
};

struct IceCheckOptions {
  bool controlling = true;
  std::uint64_t tie_breaker = 0;  // 0 uses a fresh random value
  bool use_candidate = false;     // nominate this pair on success
  int timeout_ms = 3000;
};

struct IceCheckResult {
  bool succeeded = false;
  // Set when the peer sent 487 (Role Conflict). `peer_claims_controlled`
  // reports which role attribute the peer advertised, for logging; role repair
  // is based on the role this agent advertised (RFC 8445 section 7.2.5.1).
  bool role_conflict = false;
  bool peer_claims_controlled = false;
  Endpoint mapped;  // peer-reflexive address from XOR-MAPPED-ADDRESS
};

// Performs one ICE connectivity check on `socket` (already bound) toward
// `remote`. Sends a STUN Binding Request carrying USERNAME (remote:local),
// PRIORITY, ICE-CONTROLLING/ICE-CONTROLLED and optional USE-CANDIDATE, signed
// with the short-term remote password. A matching, correctly signed success
// response marks the check successful. Malformed, wrongly signed and unrelated
// datagrams are ignored until the timeout.
foundation::Result<IceCheckResult> ice_connectivity_check(
    UdpSocket& socket, const Endpoint& remote, std::uint32_t local_priority,
    const IceCredentials& credentials, const IceCheckOptions& options);

struct IceCandidatePair {
  IceCandidate local;
  IceCandidate remote;
  std::uint64_t priority = 0;
  bool valid = false;
  bool nominated = false;
};

// A lightweight, caller-driven agent: it forms and sorts candidate pairs,
// checks them in priority order, and nominates the highest-priority valid
// pair. No thread is started; every step is an explicit call, which keeps the
// state observable and testable.
class IceAgent final {
 public:
  ~IceAgent();
  IceAgent(IceAgent&&) noexcept;
  IceAgent& operator=(IceAgent&&) noexcept;
  IceAgent(const IceAgent&) = delete;
  IceAgent& operator=(const IceAgent&) = delete;

  static foundation::Result<IceAgent> create(
      std::vector<IceCandidate> local, std::vector<IceCandidate> remote,
      IceCredentials credentials, bool controlling, int timeout_ms = 3000);

  // Checks the next pending pair in priority order. Returns the number of
  // pairs checked so far; call repeatedly until it stops increasing. A role
  // conflict flips this agent's role and retries the same pair once.
  foundation::Result<std::size_t> check_next();

  // Nominates the highest-priority valid pair (controlling role only). The
  // returned pair is also available from selected().
  foundation::Result<IceCandidatePair> nominate();

  const std::vector<IceCandidatePair>& pairs() const;
  std::optional<IceCandidatePair> selected() const;
  bool controlling() const noexcept;

 private:
  IceAgent();
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
