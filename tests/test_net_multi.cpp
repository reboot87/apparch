// Multi-transport / multi-channel session manager tests. Kept in a separate
// translation unit so the large socket suite stays small enough to compile on
// memory-constrained build agents.
#include "application/net_console.hpp"
#include "foundation/diagnostics/test.hpp"

#include <chrono>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

using namespace apparch;
using namespace std::chrono_literals;

namespace {

std::uint16_t bound_port(const std::string& text) {
  const std::size_t colon = text.rfind(':');
  if (colon == std::string::npos || colon + 1 >= text.size()) return 0;
  return static_cast<std::uint16_t>(std::stoul(text.substr(colon + 1)));
}

template <typename Predicate>
bool wait_for(Predicate predicate, int timeout_ms) {
  for (int waited = 0; waited <= timeout_ms; waited += 20) {
    if (predicate()) return true;
    std::this_thread::sleep_for(20ms);
  }
  return predicate();
}

bool all_handshaked(const application::NetView& view, std::size_t count) {
  if (view.peers.size() != count) return false;
  for (const auto& peer : view.peers) {
    if (!peer.handshaked) return false;
  }
  return true;
}

}  // namespace

APPARCH_TEST_CASE("server transports coexist and stop independently") {
  application::NetConsole console;
  console.set_name("multi");
  APPARCH_CHECK(console.listen_tcp(0).ok());
  APPARCH_CHECK(wait_for(
      [&console] { return bound_port(console.view().local_text) != 0; }, 2000));
  APPARCH_CHECK(console.bind_udp(0).ok());
  APPARCH_CHECK(wait_for(
      [&console] {
        const auto& view = console.view();
        // The status line names each live listener; the UDP entry is the only
        // one that carries the "UDP" prefix.
        return view.listening &&
               view.status_text.find("UDP") != std::string::npos;
      },
      2000));

  // Both listeners are live and the status line lists each of them.
  application::NetView view = console.view();
  APPARCH_CHECK(view.listening);
  APPARCH_CHECK_EQ(view.transport, application::TransportKind::kTcpServer);
  APPARCH_CHECK(view.status_text.find("监听中") != std::string::npos);
  APPARCH_CHECK(view.status_text.find("UDP") != std::string::npos);

  // Stopping UDP keeps TCP up; the aggregated transport stays kTcpServer.
  console.stop_transport(application::TransportKind::kUdp);
  APPARCH_CHECK(wait_for(
      [&console] {
        const auto& current = console.view();
        return current.status_text.find("UDP") == std::string::npos;
      },
      2000));
  view = console.view();
  APPARCH_CHECK(view.listening);
  APPARCH_CHECK_EQ(view.transport, application::TransportKind::kTcpServer);

  // Stopping the last listener returns to kNone.
  console.stop_transport(application::TransportKind::kTcpServer);
  APPARCH_CHECK(wait_for(
      [&console] { return !console.view().listening; }, 2000));
  APPARCH_CHECK_EQ(console.view().transport, application::TransportKind::kNone);
  console.stop();
}

APPARCH_TEST_CASE("udp-only console reports the udp transport") {
  application::NetConsole console;
  APPARCH_CHECK(console.bind_udp(0).ok());
  APPARCH_CHECK(wait_for(
      [&console] { return console.view().listening; }, 2000));
  APPARCH_CHECK_EQ(console.view().transport, application::TransportKind::kUdp);
  console.stop();
}

APPARCH_TEST_CASE("channel list is normalised and deduplicated") {
  application::NetConsole console;
  console.set_channels({" lobby ", "ops", "lobby", "", "  "});
  APPARCH_CHECK(wait_for(
      [&console] { return console.view().channels.size() == 2; }, 2000));
  const application::NetView view = console.view();
  APPARCH_CHECK_EQ(view.channels.size(), std::size_t{2});
  if (view.channels.size() == 2) {
    APPARCH_CHECK_EQ(view.channels[0], std::string("lobby"));
    APPARCH_CHECK_EQ(view.channels[1], std::string("ops"));
  }
  APPARCH_CHECK_EQ(view.channel_text, std::string("lobby, ops"));

  // An empty list falls back to the default channel instead of no channel.
  console.set_channels({});
  APPARCH_CHECK(wait_for(
      [&console] { return console.view().channels.size() == 1; }, 2000));
  APPARCH_CHECK_EQ(console.view().channel_text, std::string("lobby"));
  console.stop();
}

APPARCH_TEST_CASE("client joins the first channel of a channel list") {
  application::NetConsole server;
  application::NetConsole client;
  server.set_name("server");
  client.set_name("client");
  client.set_channels({"ops", "lobby"});
  APPARCH_CHECK(server.listen_tcp(0).ok());
  APPARCH_CHECK(wait_for(
      [&server] { return bound_port(server.view().local_text) != 0; }, 2000));
  const std::uint16_t port = bound_port(server.view().local_text);

  APPARCH_CHECK(client.connect_tcp("127.0.0.1", port).ok());
  APPARCH_CHECK(wait_for(
      [&] {
        return all_handshaked(server.view(), 1) &&
               all_handshaked(client.view(), 1);
      },
      5000));

  // The protocol carries one channel, so the peer lands in the first one.
  bool landed_in_ops = false;
  for (const auto& peer : server.view().peers) {
    if (peer.name == "client" && peer.channel == "ops") landed_in_ops = true;
  }
  APPARCH_CHECK(landed_in_ops);
  server.stop();
  client.stop();
}
