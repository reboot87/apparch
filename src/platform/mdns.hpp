#pragma once

// Minimal RFC 6762 / RFC 6763 mDNS + DNS-SD over IPv4.
//
// The existing ServiceDiscovery uses a custom JSON broadcast protocol. This
// module speaks the standard DNS wire format so apparch can be discovered by
// ordinary LAN tools: a PTR record maps a service type to instances, SRV maps
// an instance to host/port, TXT carries key=value attributes and A maps the
// host name to an address. The wire codec is exposed as free functions so it
// can be unit-tested and reused by bridges without opening a socket.
//
// Boundaries: IPv4 multicast group 224.0.0.251:5353 only (no IPv6 ff02::fb),
// no probing or conflict resolution, no cache-flush bit, no legacy unicast
// query handling and no wide-area DNS. Records are cleartext and unauthenticated
// -- use the custom ServiceDiscovery with a shared secret when authentication
// matters. Targets are configurable so callers can bridge across segments or
// point at a loopback peer in tests.

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/discovery.hpp"
#include "platform/socket.hpp"

namespace apparch::platform {

// Record types used by DNS-SD (the values are the IANA DNS TYPE numbers).
enum class MdnsRecordType : std::uint16_t {
  kA = 1U,
  kPtr = 12U,
  kTxt = 16U,
  kAaaa = 28U,
  kSrv = 33U,
  kAny = 255U,
};

// Encodes a dotted DNS name ("_http._tcp.local") into wire labels with a
// terminating zero byte. A trailing dot is accepted and ignored.
std::string mdns_encode_name(std::string_view name);

// Decodes a name at `offset`, following compression pointers. `consumed`
// receives the number of bytes the name occupied at `offset` (not counting
// bytes reached through pointers). Returns the dotted name without trailing
// dot.
foundation::Result<std::string> mdns_decode_name(std::string_view packet,
                                                  std::size_t offset,
                                                  std::size_t* consumed);

struct MdnsQuestion {
  std::string name;
  MdnsRecordType type = MdnsRecordType::kPtr;
};

struct MdnsRecord {
  std::string name;
  MdnsRecordType type = MdnsRecordType::kPtr;
  std::uint32_t ttl = 0U;
  std::string rdata;  // raw RDATA in wire form
};

struct MdnsMessage {
  std::uint16_t id = 0U;
  bool response = false;
  std::vector<MdnsQuestion> questions;
  std::vector<MdnsRecord> answers;
  std::vector<MdnsRecord> additionals;
};

// Pure DNS message codec (RFC 1035 section 4.1). Names are written
// uncompressed; decompression is supported on input. exposed for tests and
// for callers carrying announcements over another transport.
std::string mdns_encode_message(const MdnsMessage& message);
foundation::Result<MdnsMessage> mdns_decode_message(std::string_view packet);

// RDATA helpers (RFC 6763 sections 6-7).
std::string mdns_ptr_rdata(std::string_view target);
foundation::Result<std::string> mdns_decode_ptr_rdata(std::string_view rdata);

struct MdnsSrv {
  std::uint16_t priority = 0U;
  std::uint16_t weight = 0U;
  std::uint16_t port = 0U;
  std::string target;
};
std::string mdns_srv_rdata(const MdnsSrv& srv);
foundation::Result<MdnsSrv> mdns_decode_srv_rdata(std::string_view rdata);

std::string mdns_txt_rdata(const std::vector<ServiceAttribute>& attributes);
foundation::Result<std::vector<ServiceAttribute>> mdns_decode_txt_rdata(
    std::string_view rdata);

std::string mdns_a_rdata(std::string_view ipv4);
foundation::Result<std::string> mdns_decode_a_rdata(std::string_view rdata);

// A DNS-SD service to publish or one discovered from the wire.
struct MdnsServiceInfo {
  std::string instance;  // e.g. "Living Room"
  std::string type;      // e.g. "_apparch._tcp.local"
  Endpoint endpoint;     // where peers connect
  std::vector<ServiceAttribute> attributes;
  std::int64_t expires_at_ms = 0U;  // steady-clock deadline, 0 = local
};

class MdnsDaemon final {
 public:
  ~MdnsDaemon();
  MdnsDaemon(MdnsDaemon&&) noexcept;
  MdnsDaemon& operator=(MdnsDaemon&&) noexcept;
  MdnsDaemon(const MdnsDaemon&) = delete;
  MdnsDaemon& operator=(const MdnsDaemon&) = delete;

  // Binds a UDP socket for mDNS. `multicast_group` empty disables group join
  // (tests use a unicast target instead). `targets` are where queries and
  // announcements are sent; production passes {"224.0.0.251", 5353}.
  static foundation::Result<MdnsDaemon> create(
      const Endpoint& bind, std::vector<Endpoint> targets,
      std::string_view multicast_group = "224.0.0.251");

  void set_targets(std::vector<Endpoint> targets);
  const std::vector<Endpoint>& targets() const;
  std::uint16_t port() const noexcept;

  // Publishes a service: stores it locally and emits an unsolicited PTR/SRV/
  // TXT/A response so peers that are already listening learn it at once.
  foundation::Result<void> announce(const MdnsServiceInfo& service,
                                    int ttl_seconds);

  // Sends a PTR query for `service_type` to all targets.
  foundation::Result<void> browse(std::string_view service_type);

  // Reads one datagram: inbound questions are answered from locally published
  // services, inbound responses are added to the discovery cache. Returns the
  // number of records processed (0 on timeout).
  foundation::Result<std::size_t> poll(int timeout_ms);

  // Removes expired cache entries. A type filter of empty string returns all.
  void expire();
  std::vector<MdnsServiceInfo> services(std::string_view type = {}) const;

 private:
  MdnsDaemon();
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
