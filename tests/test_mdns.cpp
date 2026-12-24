// Standard mDNS/DNS-SD: the DNS wire codec is tested as pure functions, and a
// two-daemon flow checks PTR/SRV/TXT/A/AAAA discovery over loopback unicast
// targets (so CI does not depend on multicast support on the test host). Also
// covers cache-flush, goodbye records and the RFC 6762 section 8.1 probe
// schedule with an injected clock.
#include "support/test_helpers.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "platform/mdns.hpp"
#include "platform/socket.hpp"

namespace {

using apparch::platform::Endpoint;
using apparch::platform::MdnsDaemon;
using apparch::platform::MdnsMessage;
using apparch::platform::MdnsProbeState;
using apparch::platform::MdnsRecord;
using apparch::platform::MdnsRecordType;
using apparch::platform::MdnsServiceInfo;
using apparch::platform::MdnsSrv;
using apparch::platform::ServiceAttribute;
using apparch::platform::UdpSocket;

// poll() reads one datagram; drain all queued datagrams so announcements are
// not hidden behind earlier probe queries.
void drain_mdns(MdnsDaemon& daemon) {
  for (int i = 0; i < 16; ++i) {
    auto processed = daemon.poll(50);
    if (!processed.ok() || processed.value() == 0U) break;
  }
}

}  // namespace

APPARCH_TEST_CASE("mDNS name encoding and decoding round-trip") {
  using apparch::platform::mdns_decode_name;
  using apparch::platform::mdns_encode_name;

  const std::string wire = mdns_encode_name("_apparch._tcp.local");
  // Each label is length-prefixed and the name ends with a zero byte.
  APPARCH_CHECK_EQ(wire.size(), 21U);  // 8 + 6 + 6 + 1
  APPARCH_CHECK_EQ(static_cast<unsigned char>(wire[0]), 8U);
  APPARCH_CHECK_EQ(wire.back(), '\0');

  std::size_t consumed = 0U;
  auto decoded = mdns_decode_name(wire, 0U, &consumed);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value(), std::string("_apparch._tcp.local"));
  APPARCH_CHECK_EQ(consumed, wire.size());

  // Trailing dot is accepted.
  auto dotted = mdns_decode_name(mdns_encode_name("host.local."), 0U,
                                 &consumed);
  APPARCH_CHECK(dotted.ok());
  APPARCH_CHECK_EQ(dotted.value(), std::string("host.local"));
}

APPARCH_TEST_CASE("mDNS name decoding follows compression pointers") {
  using apparch::platform::mdns_decode_name;

  // Packet: "abc.local\0" at offset 0, then a pointer to offset 0.
  std::string packet;
  packet.append("\x03" "abc\x05" "local\x00", 11U);
  const std::size_t pointer_offset = packet.size();
  packet.push_back(static_cast<char>(0xC0));
  packet.push_back('\0');

  std::size_t consumed = 0U;
  auto decoded = mdns_decode_name(packet, pointer_offset, &consumed);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value(), std::string("abc.local"));
  APPARCH_CHECK_EQ(consumed, 2U);  // pointer itself, not the pointed-to bytes
}

APPARCH_TEST_CASE("mDNS message encodes and decodes questions and records") {
  using apparch::platform::mdns_decode_message;
  using apparch::platform::mdns_encode_message;

  MdnsMessage message;
  message.id = 0U;
  message.response = true;
  message.questions.push_back({"_apparch._tcp.local", MdnsRecordType::kPtr});
  MdnsRecord record;
  record.name = "_apparch._tcp.local";
  record.type = MdnsRecordType::kPtr;
  record.ttl = 120U;
  record.rdata = apparch::platform::mdns_ptr_rdata(
      "Living Room._apparch._tcp.local");
  message.answers.push_back(record);

  const std::string wire = mdns_encode_message(message);
  auto decoded = mdns_decode_message(wire);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK(decoded.value().response);
  APPARCH_CHECK_EQ(decoded.value().questions.size(), 1U);
  APPARCH_CHECK_EQ(decoded.value().questions[0].name,
                   std::string("_apparch._tcp.local"));
  APPARCH_CHECK_EQ(decoded.value().answers.size(), 1U);
  APPARCH_CHECK_EQ(decoded.value().answers[0].name,
                   std::string("_apparch._tcp.local"));
  APPARCH_CHECK_EQ(decoded.value().answers[0].ttl, 120U);
  auto target = apparch::platform::mdns_decode_ptr_rdata(
      decoded.value().answers[0].rdata);
  APPARCH_CHECK(target.ok());
  APPARCH_CHECK_EQ(target.value(),
                   std::string("Living Room._apparch._tcp.local"));
}

APPARCH_TEST_CASE("mDNS SRV, TXT and A RDATA round-trip") {
  using apparch::platform::mdns_a_rdata;
  using apparch::platform::mdns_decode_a_rdata;
  using apparch::platform::mdns_decode_srv_rdata;
  using apparch::platform::mdns_decode_txt_rdata;
  using apparch::platform::mdns_encode_name;
  using apparch::platform::mdns_srv_rdata;
  using apparch::platform::mdns_txt_rdata;

  MdnsSrv srv;
  srv.priority = 0U;
  srv.weight = 0U;
  srv.port = 5000U;
  srv.target = "host.local";
  auto decoded_srv = mdns_decode_srv_rdata(mdns_srv_rdata(srv));
  APPARCH_CHECK(decoded_srv.ok());
  APPARCH_CHECK_EQ(decoded_srv.value().port, 5000U);
  APPARCH_CHECK_EQ(decoded_srv.value().target, std::string("host.local"));

  std::vector<ServiceAttribute> attributes = {{"path", "/demo"}, {"ver", "1"}};
  auto decoded_txt = mdns_decode_txt_rdata(mdns_txt_rdata(attributes));
  APPARCH_CHECK(decoded_txt.ok());
  APPARCH_CHECK_EQ(decoded_txt.value().size(), 2U);
  APPARCH_CHECK_EQ(decoded_txt.value()[0].key, std::string("path"));
  APPARCH_CHECK_EQ(decoded_txt.value()[0].value, std::string("/demo"));

  const std::string a = mdns_a_rdata("192.0.2.10");
  APPARCH_CHECK_EQ(a.size(), 4U);
  auto decoded_a = mdns_decode_a_rdata(a);
  APPARCH_CHECK(decoded_a.ok());
  APPARCH_CHECK_EQ(decoded_a.value(), std::string("192.0.2.10"));
}

APPARCH_TEST_CASE("mDNS daemons discover a service over loopback unicast") {
  // Two daemons bind their own sockets. Each target points at the other, so
  // announcements and browse replies flow over loopback unicast; no multicast
  // support is required on the CI host.
  auto publisher = MdnsDaemon::create({"127.0.0.1", 0U}, {}, "");
  auto browser = MdnsDaemon::create({"127.0.0.1", 0U}, {}, "");
  APPARCH_CHECK(publisher.ok());
  APPARCH_CHECK(browser.ok());
  const Endpoint publisher_ep{"127.0.0.1", publisher.value().port()};
  const Endpoint browser_ep{"127.0.0.1", browser.value().port()};
  publisher.value().set_targets({browser_ep});
  browser.value().set_targets({publisher_ep});

  MdnsServiceInfo service;
  service.instance = "Living Room";
  service.type = "_apparch._tcp.local";
  service.endpoint = {"127.0.0.1", 5000U};
  service.attributes = {{"path", "/demo"}};
  auto announced = publisher.value().announce(service, 120);
  APPARCH_CHECK(announced.ok());

  // The unsolicited announcement is a response datagram addressed to the
  // browser daemon; polling it ingests the PTR/SRV/TXT/A records into cache.
  auto learned = browser.value().poll(400);
  APPARCH_CHECK(learned.ok());
  auto found = browser.value().services("_apparch._tcp.local");
  APPARCH_CHECK_EQ(found.size(), 1U);
  if (!found.empty()) {
    APPARCH_CHECK_EQ(found[0].instance, std::string("Living Room"));
    APPARCH_CHECK_EQ(found[0].endpoint.port, 5000U);
    APPARCH_CHECK_EQ(found[0].endpoint.host, std::string("127.0.0.1"));
    APPARCH_CHECK_EQ(found[0].attributes.size(), 1U);
  }
}

APPARCH_TEST_CASE("mDNS browse query is answered from published services") {
  // No announcement this time: only a browse query should trigger a reply.
  auto publisher = MdnsDaemon::create({"127.0.0.1", 0U}, {}, "");
  auto browser = MdnsDaemon::create({"127.0.0.1", 0U}, {}, "");
  APPARCH_CHECK(publisher.ok());
  APPARCH_CHECK(browser.ok());
  const Endpoint publisher_ep{"127.0.0.1", publisher.value().port()};
  const Endpoint browser_ep{"127.0.0.1", browser.value().port()};
  publisher.value().set_targets({browser_ep});
  browser.value().set_targets({publisher_ep});

  MdnsServiceInfo service;
  service.instance = "Studio";
  service.type = "_apparch._tcp.local";
  service.endpoint = {"127.0.0.1", 6001U};
  // Register locally without emitting an announcement (announce with no
  // targets), so the only datagram the browser sees is the browse reply.
  publisher.value().set_targets({});
  APPARCH_CHECK(publisher.value().announce(service, 120).ok());
  publisher.value().set_targets({browser_ep});

  auto browsed = browser.value().browse("_apparch._tcp.local");
  APPARCH_CHECK(browsed.ok());
  auto served = publisher.value().poll(300);
  APPARCH_CHECK(served.ok());
  APPARCH_CHECK(served.value() >= 1U);  // one question answered
  auto reply = browser.value().poll(300);
  APPARCH_CHECK(reply.ok());
  auto found = browser.value().services("_apparch._tcp.local");
  APPARCH_CHECK_EQ(found.size(), 1U);
  if (!found.empty()) {
    APPARCH_CHECK_EQ(found[0].instance, std::string("Studio"));
    APPARCH_CHECK_EQ(found[0].endpoint.port, 6001U);
  }
}

APPARCH_TEST_CASE("mDNS AAAA RDATA round-trip and validation") {
  using apparch::platform::mdns_aaaa_rdata;
  using apparch::platform::mdns_decode_aaaa_rdata;

  const std::string v6 = mdns_aaaa_rdata("2001:db8::1");
  APPARCH_CHECK_EQ(v6.size(), 16U);
  auto decoded = mdns_decode_aaaa_rdata(v6);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value(), std::string("2001:db8::1"));

  auto loopback = mdns_decode_aaaa_rdata(mdns_aaaa_rdata("::1"));
  APPARCH_CHECK(loopback.ok());
  APPARCH_CHECK_EQ(loopback.value(), std::string("::1"));
  auto any = mdns_decode_aaaa_rdata(mdns_aaaa_rdata("::"));
  APPARCH_CHECK(any.ok());
  APPARCH_CHECK_EQ(any.value(), std::string("::"));
  auto full = mdns_decode_aaaa_rdata(
      mdns_aaaa_rdata("2001:0db8:0000:0000:0001:0000:0000:0001"));
  APPARCH_CHECK(full.ok());
  APPARCH_CHECK_EQ(full.value(), std::string("2001:db8::1:0:0:1"));
  auto link_local = mdns_decode_aaaa_rdata(mdns_aaaa_rdata("fe80::1"));
  APPARCH_CHECK(link_local.ok());
  APPARCH_CHECK_EQ(link_local.value(), std::string("fe80::1"));

  APPARCH_CHECK(mdns_aaaa_rdata("1:2:3:4:5:6:7").empty());
  APPARCH_CHECK(mdns_aaaa_rdata("1::2::3").empty());
  APPARCH_CHECK(mdns_aaaa_rdata("zz::1").empty());
  APPARCH_CHECK(mdns_aaaa_rdata("1:2:3:4:5:6:7:8::").empty());
  APPARCH_CHECK(!mdns_decode_aaaa_rdata("short").ok());
}

APPARCH_TEST_CASE("mDNS authority section and cache-flush bit round-trip") {
  using apparch::platform::mdns_decode_message;
  using apparch::platform::mdns_encode_message;

  MdnsMessage message;
  message.response = false;
  message.questions.push_back(
      {"Living Room._apparch._tcp.local", MdnsRecordType::kAny});
  MdnsRecord authority;
  authority.name = "Living Room._apparch._tcp.local";
  authority.type = MdnsRecordType::kSrv;
  authority.ttl = 120U;
  authority.cache_flush = true;
  MdnsSrv srv;
  srv.port = 5000U;
  srv.target = "127.0.0.1";
  authority.rdata = apparch::platform::mdns_srv_rdata(srv);
  message.authorities.push_back(authority);
  MdnsRecord ptr;
  ptr.name = "_apparch._tcp.local";
  ptr.type = MdnsRecordType::kPtr;
  ptr.ttl = 120U;
  ptr.rdata = apparch::platform::mdns_ptr_rdata(
      "Living Room._apparch._tcp.local");
  message.answers.push_back(ptr);

  const std::string wire = mdns_encode_message(message);
  auto decoded = mdns_decode_message(wire);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().authorities.size(), 1U);
  APPARCH_CHECK(decoded.value().authorities[0].cache_flush);
  APPARCH_CHECK_EQ(decoded.value().authorities[0].name,
                   std::string("Living Room._apparch._tcp.local"));
  APPARCH_CHECK_EQ(decoded.value().answers.size(), 1U);
  APPARCH_CHECK(!decoded.value().answers[0].cache_flush);
}

APPARCH_TEST_CASE("mDNS announcements set cache-flush on unique records") {
  using apparch::platform::mdns_decode_message;

  auto peer_socket = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(peer_socket.ok());
  const Endpoint peer_ep{"127.0.0.1", peer_socket.value()->port()};
  auto publisher = MdnsDaemon::create({"127.0.0.1", 0U}, {peer_ep}, "");
  APPARCH_CHECK(publisher.ok());

  MdnsServiceInfo service;
  service.instance = "Desk";
  service.type = "_apparch._tcp.local";
  service.endpoint = {"127.0.0.1", 7001U};
  APPARCH_CHECK(publisher.value().announce(service, 120).ok());

  std::array<char, 4096> buffer{};
  Endpoint from;
  const auto received = peer_socket.value()->receive_from(
      buffer.data(), buffer.size(), 400, &from);
  APPARCH_CHECK(received.status == apparch::platform::IoStatus::kOk);
  auto message = mdns_decode_message(
      std::string_view(buffer.data(), received.bytes));
  APPARCH_CHECK(message.ok());
  bool saw_ptr = false;
  bool saw_srv = false;
  bool saw_txt = false;
  bool saw_a = false;
  for (const MdnsRecord& record : message.value().answers) {
    if (record.type == MdnsRecordType::kPtr) {
      saw_ptr = true;
      APPARCH_CHECK(!record.cache_flush);
    } else if (record.type == MdnsRecordType::kSrv) {
      saw_srv = true;
      APPARCH_CHECK(record.cache_flush);
    } else if (record.type == MdnsRecordType::kTxt) {
      saw_txt = true;
      APPARCH_CHECK(record.cache_flush);
    }
  }
  for (const MdnsRecord& record : message.value().additionals) {
    if (record.type == MdnsRecordType::kA) {
      saw_a = true;
      APPARCH_CHECK(record.cache_flush);
    }
  }
  APPARCH_CHECK(saw_ptr);
  APPARCH_CHECK(saw_srv);
  APPARCH_CHECK(saw_txt);
  APPARCH_CHECK(saw_a);
}

APPARCH_TEST_CASE("mDNS goodbye TTL 0 removes cached service") {
  auto publisher = MdnsDaemon::create({"127.0.0.1", 0U}, {}, "");
  auto browser = MdnsDaemon::create({"127.0.0.1", 0U}, {}, "");
  APPARCH_CHECK(publisher.ok());
  APPARCH_CHECK(browser.ok());
  const Endpoint publisher_ep{"127.0.0.1", publisher.value().port()};
  const Endpoint browser_ep{"127.0.0.1", browser.value().port()};
  publisher.value().set_targets({browser_ep});

  MdnsServiceInfo service;
  service.instance = "Temp";
  service.type = "_apparch._tcp.local";
  service.endpoint = {"127.0.0.1", 7100U};
  APPARCH_CHECK(publisher.value().announce(service, 120).ok());
  APPARCH_CHECK(browser.value().poll(400).ok());
  APPARCH_CHECK_EQ(browser.value().services("_apparch._tcp.local").size(), 1U);

  // A TTL of 0 is a goodbye (RFC 6762 section 10.1).
  APPARCH_CHECK(publisher.value().announce(service, 0).ok());
  APPARCH_CHECK(browser.value().poll(400).ok());
  APPARCH_CHECK_EQ(browser.value().services("_apparch._tcp.local").size(), 0U);
}

APPARCH_TEST_CASE("mDNS PTR cache-flush drops stale instances") {
  using apparch::platform::mdns_encode_message;
  using apparch::platform::mdns_ptr_rdata;

  auto publisher = MdnsDaemon::create({"127.0.0.1", 0U}, {}, "");
  auto browser = MdnsDaemon::create({"127.0.0.1", 0U}, {}, "");
  APPARCH_CHECK(publisher.ok());
  APPARCH_CHECK(browser.ok());
  const Endpoint browser_ep{"127.0.0.1", browser.value().port()};
  publisher.value().set_targets({browser_ep});

  MdnsServiceInfo one;
  one.instance = "One";
  one.type = "_apparch._tcp.local";
  one.endpoint = {"127.0.0.1", 7201U};
  MdnsServiceInfo two;
  two.instance = "Two";
  two.type = "_apparch._tcp.local";
  two.endpoint = {"127.0.0.1", 7202U};
  APPARCH_CHECK(publisher.value().announce(one, 120).ok());
  APPARCH_CHECK(browser.value().poll(400).ok());
  APPARCH_CHECK(publisher.value().announce(two, 120).ok());
  APPARCH_CHECK(browser.value().poll(400).ok());
  APPARCH_CHECK_EQ(browser.value().services("_apparch._tcp.local").size(), 2U);

  // A PTR with cache-flush keeps only the instances listed in the message.
  auto sender = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(sender.ok());
  MdnsMessage message;
  message.response = true;
  MdnsRecord ptr;
  ptr.name = "_apparch._tcp.local";
  ptr.type = MdnsRecordType::kPtr;
  ptr.ttl = 120U;
  ptr.cache_flush = true;
  ptr.rdata = mdns_ptr_rdata("One._apparch._tcp.local");
  message.answers.push_back(ptr);
  const std::string wire = mdns_encode_message(message);
  APPARCH_CHECK(sender.value()
                    ->send_to(browser_ep, wire.data(), wire.size())
                    .ok());
  APPARCH_CHECK(browser.value().poll(400).ok());
  auto remaining = browser.value().services("_apparch._tcp.local");
  APPARCH_CHECK_EQ(remaining.size(), 1U);
  if (!remaining.empty()) {
    APPARCH_CHECK_EQ(remaining[0].instance, std::string("One"));
  }
}

APPARCH_TEST_CASE("mDNS probe claims service after three probes") {
  auto publisher = MdnsDaemon::create({"127.0.0.1", 0U}, {}, "");
  auto browser = MdnsDaemon::create({"127.0.0.1", 0U}, {}, "");
  APPARCH_CHECK(publisher.ok());
  APPARCH_CHECK(browser.ok());
  const Endpoint publisher_ep{"127.0.0.1", publisher.value().port()};
  const Endpoint browser_ep{"127.0.0.1", browser.value().port()};
  publisher.value().set_targets({browser_ep});

  std::int64_t fake_now = 1000000;
  publisher.value().set_clock([&fake_now] { return fake_now; });

  MdnsServiceInfo service;
  service.instance = "Living Room";
  service.type = "_apparch._tcp.local";
  service.endpoint = {"127.0.0.1", 5000U};
  service.attributes = {{"path", "/demo"}};
  APPARCH_CHECK(publisher.value().probe(service, 120).ok());
  auto status = publisher.value().probe_status();
  APPARCH_CHECK(status.state == MdnsProbeState::kProbing);
  APPARCH_CHECK_EQ(status.probes_sent, 1);
  APPARCH_CHECK_EQ(status.instance, std::string("Living Room"));

  // Nothing is published until the three probes complete.
  APPARCH_CHECK_EQ(browser.value().services("_apparch._tcp.local").size(), 0U);

  fake_now += 250;
  APPARCH_CHECK(publisher.value().poll(0).ok());
  APPARCH_CHECK_EQ(publisher.value().probe_status().probes_sent, 2);
  APPARCH_CHECK(publisher.value().probe_status().state ==
                MdnsProbeState::kProbing);

  fake_now += 250;
  APPARCH_CHECK(publisher.value().poll(0).ok());
  APPARCH_CHECK_EQ(publisher.value().probe_status().probes_sent, 3);

  fake_now += 250;
  APPARCH_CHECK(publisher.value().poll(0).ok());
  status = publisher.value().probe_status();
  APPARCH_CHECK(status.state == MdnsProbeState::kClaimed);
  APPARCH_CHECK_EQ(status.conflicts, 0);

  drain_mdns(browser.value());
  auto found = browser.value().services("_apparch._tcp.local");
  APPARCH_CHECK_EQ(found.size(), 1U);
  if (!found.empty()) {
    APPARCH_CHECK_EQ(found[0].instance, std::string("Living Room"));
    APPARCH_CHECK_EQ(found[0].endpoint.port, 5000U);
  }
}

APPARCH_TEST_CASE("mDNS probe conflict renames instance and restarts probing") {
  auto publisher = MdnsDaemon::create({"127.0.0.1", 0U}, {}, "");
  auto peer = MdnsDaemon::create({"127.0.0.1", 0U}, {}, "");
  APPARCH_CHECK(publisher.ok());
  APPARCH_CHECK(peer.ok());
  const Endpoint publisher_ep{"127.0.0.1", publisher.value().port()};
  const Endpoint peer_ep{"127.0.0.1", peer.value().port()};
  publisher.value().set_targets({peer_ep});
  peer.value().set_targets({publisher_ep});

  std::int64_t fake_now = 2000000;
  publisher.value().set_clock([&fake_now] { return fake_now; });

  MdnsServiceInfo service;
  service.instance = "Living Room";
  service.type = "_apparch._tcp.local";
  service.endpoint = {"127.0.0.1", 5000U};
  APPARCH_CHECK(publisher.value().probe(service, 120).ok());

  // Peer already owns the same instance name with a different endpoint.
  MdnsServiceInfo conflicting;
  conflicting.instance = "Living Room";
  conflicting.type = "_apparch._tcp.local";
  conflicting.endpoint = {"127.0.0.1", 9999U};
  APPARCH_CHECK(peer.value().announce(conflicting, 120).ok());

  APPARCH_CHECK(publisher.value().poll(400).ok());
  auto status = publisher.value().probe_status();
  APPARCH_CHECK(status.state == MdnsProbeState::kProbing);
  APPARCH_CHECK_EQ(status.conflicts, 1);
  APPARCH_CHECK_EQ(status.instance, std::string("Living Room (2)"));
  APPARCH_CHECK_EQ(status.probes_sent, 1);

  // Three more conflict-free probes claim the renamed instance.
  for (int round = 0; round < 3; ++round) {
    fake_now += 250;
    APPARCH_CHECK(publisher.value().poll(0).ok());
  }
  status = publisher.value().probe_status();
  APPARCH_CHECK(status.state == MdnsProbeState::kClaimed);
  APPARCH_CHECK_EQ(status.instance, std::string("Living Room (2)"));
  APPARCH_CHECK_EQ(status.conflicts, 1);

  drain_mdns(peer.value());
  bool found_renamed = false;
  for (const MdnsServiceInfo& info : peer.value().services("_apparch._tcp.local")) {
    if (info.instance == "Living Room (2)" && info.endpoint.port == 5000U) {
      found_renamed = true;
    }
  }
  APPARCH_CHECK(found_renamed);
}

APPARCH_TEST_CASE("mDNS IPv6 loopback discovery uses AAAA records") {
  auto publisher = MdnsDaemon::create({"::1", 0U}, {}, "");
  auto browser = MdnsDaemon::create({"::1", 0U}, {}, "");
  APPARCH_CHECK(publisher.ok());
  APPARCH_CHECK(browser.ok());
  if (!publisher.ok() || !browser.ok()) return;
  const Endpoint publisher_ep{"::1", publisher.value().port()};
  const Endpoint browser_ep{"::1", browser.value().port()};
  publisher.value().set_targets({browser_ep});
  browser.value().set_targets({publisher_ep});

  MdnsServiceInfo service;
  service.instance = "V6";
  service.type = "_apparch._tcp.local";
  service.endpoint = {"::1", 7300U};
  APPARCH_CHECK(publisher.value().announce(service, 120).ok());
  APPARCH_CHECK(browser.value().poll(400).ok());
  auto found = browser.value().services("_apparch._tcp.local");
  APPARCH_CHECK_EQ(found.size(), 1U);
  if (!found.empty()) {
    APPARCH_CHECK_EQ(found[0].instance, std::string("V6"));
    APPARCH_CHECK_EQ(found[0].endpoint.host, std::string("::1"));
    APPARCH_CHECK_EQ(found[0].endpoint.port, 7300U);
  }
}
