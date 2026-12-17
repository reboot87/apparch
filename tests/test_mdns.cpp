// Standard mDNS/DNS-SD: the DNS wire codec is tested as pure functions, and a
// two-daemon flow checks PTR/SRV/TXT/A discovery over loopback unicast targets
// (so CI does not depend on multicast support on the test host).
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

namespace {

using apparch::platform::Endpoint;
using apparch::platform::MdnsDaemon;
using apparch::platform::MdnsMessage;
using apparch::platform::MdnsRecord;
using apparch::platform::MdnsRecordType;
using apparch::platform::MdnsServiceInfo;
using apparch::platform::MdnsSrv;
using apparch::platform::ServiceAttribute;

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
  (void)mdns_encode_name;  // already covered above; keep includes honest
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
