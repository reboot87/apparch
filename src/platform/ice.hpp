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
// thread); IceAgent::step(now_ms) advances an RFC 8445 check state machine
// (Frozen/Waiting/In-Progress/Succeeded/Failed, Ta pacing, triggered checks,
// RTO retransmissions, optional aggressive nomination) when the caller polls
// it at next_due_ms(). Role conflicts flip the agent role and recompute pair
// priorities. Incoming Binding requests are answered with
// ice_handle_binding_request() (UDP) or ice_handle_relay_binding_request()
// (TURN), which also surface the observed peer-reflexive address so the caller
// can promote a candidate via IceAgent::handle_inbound() /
// handle_relay_inbound(). A relay candidate can be made checkable by attaching
// a TurnSession to IceAgent::create_with_relay(); the caller keeps the
// allocation alive and uses it for relayed media once a relay pair is selected.
// No TCP candidates and no automatic nomination from incoming requests. As
// with the rest of the STUN/TURN code, application payloads are not encrypted
// here.

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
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
  // When non-null and relay gathering succeeds, receives the TURN allocation
  // so the caller can keep it alive and pass it to IceAgent::create_with_relay()
  // for relayed connectivity checks and media. Without this the allocation is
  // released at the end of ice_gather_candidates() and the relay candidate is
  // suitable for signaling only.
  TurnSession* turn_session_out = nullptr;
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

// Information extracted from an inbound STUN Binding Request, for promoting a
// peer-reflexive candidate (RFC 8445 section 7.3.1.4) and answering the peer.
struct IceInboundRequest {
  Endpoint from;              // source address observed on the wire
  std::uint32_t priority = 0; // peer's PRIORITY attribute (0 if absent)
  bool use_candidate = false; // peer nominated this pair
  bool peer_controlling = false;
  std::uint64_t peer_tie_breaker = 0;
  // True when the peer declared the same role as us and our tie-breaker is
  // lower, so we must switch roles. The 487 response has already been sent.
  bool role_flip = false;
};

// Reads one datagram from `socket` (already bound) and answers a valid STUN
// Binding Request with a 200 OK carrying XOR-MAPPED-ADDRESS (or a 487 Role
// Conflict when the peer claims the same role and wins the tie-break). The
// request is authenticated with our local_password and USERNAME must be
// "local_ufrag:peer_ufrag" (the peer signed with our password, RFC 8445
// 7.2.2). Malformed, unrelated or wrongly signed datagrams are ignored until
// `timeout_ms`. The returned IceInboundRequest lets the caller promote a
// peer-reflexive candidate from `from` and `priority`.
foundation::Result<IceInboundRequest> ice_handle_binding_request(
    UdpSocket& socket, const IceCredentials& credentials,
    const IceCheckOptions& options);

// Packet-level STUN helpers (RFC 8445 section 7.2) for callers that own a
// shared UDP socket (for example ICE + DTLS + SRTP on one BUNDLE socket) and
// must not let a blocking helper discard unrelated DTLS or SRTP datagrams.
// None of these functions read from or write to a socket.

// True for a STUN message (first two bits 00, >= 20 bytes, magic cookie).
bool ice_is_stun(std::string_view datagram) noexcept;

// Fresh 64-bit tie-breaker for ICE-CONTROLLING / ICE-CONTROLLED.
std::uint64_t ice_random_tie_breaker();

// Serializes one Binding Request and returns its transaction id.
foundation::Result<std::string> ice_build_binding_request_packet(
    std::uint32_t local_priority, const IceCredentials& credentials,
    const IceCheckOptions& options, std::array<std::uint8_t, 12>* txid_out);

// Matches `datagram` against a check transaction's txid, `remote` endpoint
// and `credentials.remote_password`. Returns nullopt for any datagram that
// is not an authenticated 200 OK or 487 response to this transaction.
foundation::Result<std::optional<IceCheckResult>>
ice_classify_binding_response_packet(
    std::string_view datagram, const Endpoint& from, const Endpoint& remote,
    const std::array<std::uint8_t, 12>& txid,
    const IceCredentials& credentials);

struct IceBindingPacket {
  IceInboundRequest inbound;
  std::string reply;  // 200 OK or 487 response to send to inbound.from
};

// Validates one inbound STUN Binding Request signed with local_password and
// builds its reply (200 OK, or 487 on role conflict with role_flip set when we
// must switch roles instead). Returns nullopt when the datagram is not an
// authenticated Binding Request addressed to local_ufrag:remote_ufrag.
foundation::Result<std::optional<IceBindingPacket>>
ice_process_binding_datagram(std::string_view datagram, const Endpoint& from,
                             const IceCredentials& credentials,
                             bool local_controlling,
                             std::uint64_t local_tie_breaker);

// Relay equivalents of the UDP check/inbound helpers: they exchange the same
// STUN Binding messages as TurnData through an existing TURN allocation. The
// response/request is correlated by transaction id and authenticated with the
// short-term credentials; other relayed datagrams are ignored until timeout.
foundation::Result<IceCheckResult> ice_relay_connectivity_check(
    TurnSession& turn, const Endpoint& remote, std::uint32_t local_priority,
    const IceCredentials& credentials, const IceCheckOptions& options);
foundation::Result<IceInboundRequest> ice_handle_relay_binding_request(
    TurnSession& turn, const IceCredentials& credentials,
    const IceCheckOptions& options);

// RFC 8445 section 7.3.1 candidate pair states.
enum class IcePairState {
  kFrozen,
  kWaiting,
  kInProgress,
  kSucceeded,
  kFailed,
};

// Timing parameters for the caller-driven check scheduler (RFC 8445 section 14).
// Defaults follow the RFC (Ta=50ms, RTO>=500ms, 7 retransmits). Use smaller
// values only in tests or when the application supplies its own pacing.
struct IceScheduleOptions {
  int ta_ms = 50;
  int rto_ms = 500;
  int max_retransmits = 7;
  // Aggressive nomination (RFC 8445 section 8.1.1): the controlling agent
  // includes USE-CANDIDATE on every check and selects the first valid pair.
  bool aggressive_nomination = false;
};

struct IceCandidatePair {
  IceCandidate local;
  IceCandidate remote;
  std::uint64_t priority = 0;
  bool valid = false;
  bool nominated = false;
  bool checked = false;  // consumed by an explicit IceAgent::check_next()
  IcePairState state = IcePairState::kWaiting;
  // Set by an inbound Binding request (RFC 8445 7.3.1.4); IceAgent::step()
  // drains triggered pairs before ordinary waiting pairs.
  bool triggered = false;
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
      IceCredentials credentials, bool controlling, int timeout_ms = 3000,
      IceScheduleOptions schedule = {});

  // Like create(), but attaches a TURN allocation so relay candidates can be
  // actively checked and nominated via ice_relay_connectivity_check(). The
  // TurnSession must outlive the IceAgent; the caller keeps ownership and can
  // use it to send/receive relayed media once a relay pair is selected.
  static foundation::Result<IceAgent> create_with_relay(
      std::vector<IceCandidate> local, std::vector<IceCandidate> remote,
      IceCredentials credentials, bool controlling, TurnSession& turn,
      int timeout_ms = 3000, IceScheduleOptions schedule = {});

  // Checks the next pending pair in priority order. Returns the number of
  // pairs checked so far; call repeatedly until it stops increasing. A role
  // conflict flips this agent's role and retries the same pair once.
  foundation::Result<std::size_t> check_next();

  // Advances the RFC 8445 check state machine by one Ta-paced step using the
  // steady clock `now_ms` (milliseconds since an arbitrary epoch, e.g.
  // steady_clock::now()). A step performs at most one check transaction and
  // returns the number of checks performed (0 if nothing was due). Handle the
  // returned pair states via pairs(); call again at or after next_due_ms().
  // Aggressive nomination may select a pair during a step.
  foundation::Result<std::size_t> step(std::int64_t now_ms);

  // Earliest steady-clock time the next step() is due (now_ms when due now).
  // Returns 0 when no checkable work remains.
  std::int64_t next_due_ms(std::int64_t now_ms) const;

  // Nominates the highest-priority valid pair (controlling role only). The
  // returned pair is also available from selected().
  foundation::Result<IceCandidatePair> nominate();

  // Trickle ICE: adds a remote candidate discovered after create() and forms
  // new pairs with all local candidates, keeping pairs sorted by priority.
  // Returns the number of pairs added. A nominated agent rejects new candidates.
  foundation::Result<std::size_t> add_remote_candidate(
      const IceCandidate& candidate);

  // Answers one inbound Binding Request on `socket` (already bound), promoting
  // the observed peer-reflexive address into the candidate pair set (RFC 8445
  // 7.3.1.4) and returning the promoted pair. The new pair is marked valid
  // because the peer reached us from that address; subsequent check_next()
  // calls skip it. If the peer's role claim triggers a tie-break loss, this
  // agent flips its role and recomputes pair priorities before returning. When
  // controlled, a valid request with USE-CANDIDATE also nominates the pair and
  // sets selected() (RFC 8445 6.2.4.2.1). After selection, further calls still
  // answer retransmitted requests and return the selected pair.
  foundation::Result<IceCandidatePair> handle_inbound(
      UdpSocket& socket, int timeout_ms = 3000);

  // Relay equivalent of handle_inbound(): reads one Binding Request from the
  // attached TurnSession, answers it, and promotes the observed peer-reflexive
  // address (RFC 8445 section 7.3.1.4). Requires create_with_relay().
  foundation::Result<IceCandidatePair> handle_relay_inbound(
      int timeout_ms = 3000);

  const std::vector<IceCandidatePair>& pairs() const;
  std::optional<IceCandidatePair> selected() const;
  bool controlling() const noexcept;

 private:
  IceAgent();
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
