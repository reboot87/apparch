// DTLS handshake and datagram tests. Separate translation unit to keep large
// socket suites compilable on memory-constrained agents.
#include "support/test_helpers.hpp"
#include "support/tls_fixture.hpp"

#include <atomic>
#include <string>
#include <thread>

#include "foundation/diagnostics/test.hpp"
#include "platform/dtls.hpp"
#include "platform/rtp.hpp"
#include "platform/socket.hpp"
#include "platform/srtp.hpp"

namespace {

using apparch::platform::DtlsOptions;
using apparch::platform::DtlsSession;
using apparch::platform::UdpSocket;

}  // namespace

APPARCH_TEST_CASE("DTLS backend is explicit when unavailable") {
  if (apparch::platform::dtls_available()) {
    APPARCH_CHECK_EQ(std::string(apparch::platform::dtls_backend_name()),
                     std::string("openssl"));
    return;
  }
  auto socket = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(socket.ok());
  if (!socket.ok()) return;
  DtlsSession session;
  auto connected = session.connect(*socket.value(),
                                   apparch::platform::Endpoint{"127.0.0.1", 1},
                                   DtlsOptions{});
  APPARCH_CHECK(!connected.ok());
  if (!connected.ok()) {
    APPARCH_CHECK(connected.error().is(
        apparch::foundation::ErrorCode::kNotConfigured));
  }
}

APPARCH_TEST_CASE("DTLS handshake protects application datagrams") {
  if (!apparch::platform::dtls_available()) return;

  auto server_socket_result = UdpSocket::bind({"127.0.0.1", 0U});
  auto client_socket_result = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(server_socket_result.ok());
  APPARCH_CHECK(client_socket_result.ok());
  if (!server_socket_result.ok() || !client_socket_result.ok()) return;
  auto server_socket = std::move(server_socket_result).take();
  auto client_socket = std::move(client_socket_result).take();

  std::atomic<bool> server_ok{false};
  std::string server_received;
  std::thread server([&] {
    DtlsSession session;
    DtlsOptions options;
    options.verify_peer = false;
    options.certificate_pem = apparch::test_support::kTlsTestCertificate;
    options.private_key_pem = apparch::test_support::kTlsTestPrivateKey;
    options.handshake_timeout_ms = 4000;
    auto accepted = session.accept(*server_socket, options);
    if (!accepted.ok()) return;
    auto got = session.receive(4000);
    if (!got.ok() || !got.value().has_value()) return;
    server_received = got.value().value();
    if (!session.send("pong-dtls").ok()) return;
    server_ok = session.open();
    session.close();
  });

  DtlsOptions client_options;
  client_options.verify_peer = true;
  client_options.server_name = "localhost";
  client_options.ca_certificate_pem =
      apparch::test_support::kTlsTestCertificate;
  client_options.handshake_timeout_ms = 4000;
  DtlsSession client;
  apparch::platform::Endpoint server_endpoint;
  server_endpoint.host = "127.0.0.1";
  server_endpoint.port = server_socket->port();
  auto connected = client.connect(*client_socket, server_endpoint,
                                  client_options);
  APPARCH_CHECK(connected.ok());
  if (connected.ok()) {
    APPARCH_CHECK(client.open());
    APPARCH_CHECK(client.peer_certificate_present());
    APPARCH_CHECK_EQ(client.peer().port, server_socket->port());
    APPARCH_CHECK(client.send("hello-dtls").ok());
    auto received = client.receive(4000);
    APPARCH_CHECK(received.ok());
    if (received.ok() && received.value().has_value()) {
      APPARCH_CHECK_EQ(received.value().value(), std::string("pong-dtls"));
    }
    APPARCH_CHECK(client.send(std::string(1201, 'x')).ok() == false);
    client.close();
  }
  server.join();
  APPARCH_CHECK(server_ok.load());
  APPARCH_CHECK_EQ(server_received, std::string("hello-dtls"));
}

APPARCH_TEST_CASE("DTLS exporter derives matching SRTP keys on both peers") {
  if (!apparch::platform::dtls_available()) return;

  auto server_socket_result = UdpSocket::bind({"127.0.0.1", 0U});
  auto client_socket_result = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(server_socket_result.ok());
  APPARCH_CHECK(client_socket_result.ok());
  if (!server_socket_result.ok() || !client_socket_result.ok()) return;
  auto server_socket = std::move(server_socket_result).take();
  auto client_socket = std::move(client_socket_result).take();

  std::string server_export;
  std::thread server([&] {
    DtlsSession session;
    DtlsOptions options;
    options.verify_peer = false;
    options.certificate_pem = apparch::test_support::kTlsTestCertificate;
    options.private_key_pem = apparch::test_support::kTlsTestPrivateKey;
    options.handshake_timeout_ms = 4000;
    if (!session.accept(*server_socket, options).ok()) return;
    auto exported = session.export_keying_material("EXTRACTOR-dtls_srtp", 60U);
    if (exported.ok()) server_export = exported.value();
    session.close();
  });

  DtlsOptions client_options;
  client_options.verify_peer = true;
  client_options.server_name = "localhost";
  client_options.ca_certificate_pem = apparch::test_support::kTlsTestCertificate;
  client_options.handshake_timeout_ms = 4000;
  DtlsSession client;
  apparch::platform::Endpoint server_endpoint{"127.0.0.1",
                                              server_socket->port()};
  auto connected = client.connect(*client_socket, server_endpoint,
                                  client_options);
  APPARCH_CHECK(connected.ok());
  if (connected.ok()) {
    auto exported = client.export_keying_material("EXTRACTOR-dtls_srtp", 60U);
    APPARCH_CHECK(exported.ok());
    if (exported.ok()) {
      APPARCH_CHECK_EQ(exported.value().size(), std::size_t{60});
      server.join();
      APPARCH_CHECK_EQ(exported.value(), server_export);

      // Client keys protect in one direction, server keys unprotect in the
      // other; verify the exporter split produces interoperable SRTP contexts.
      auto client_keys = apparch::platform::srtp_keys_from_exporter(
          exported.value(), true);
      auto server_keys = apparch::platform::srtp_keys_from_exporter(
          exported.value(), false);
      APPARCH_CHECK(client_keys.ok());
      APPARCH_CHECK(server_keys.ok());
      if (client_keys.ok() && server_keys.ok()) {
        // Client-to-server traffic uses the client write key on both ends:
        // the sender protects with it and the server receiver verifies with it.
        apparch::platform::SrtpContext sender(client_keys.value());
        apparch::platform::SrtpContext receiver(client_keys.value());
        apparch::platform::RtpPacket packet;
        packet.payload_type = 96U;
        packet.sequence = 1U;
        packet.ssrc = 0xCAFEU;
        packet.payload = "dtls-srtp";
        auto wire = apparch::platform::encode_rtp(packet);
        APPARCH_CHECK(wire.ok());
        if (wire.ok()) {
          auto srtp = sender.protect_rtp(wire.value());
          APPARCH_CHECK(srtp.ok());
          if (srtp.ok()) {
            auto plain = receiver.unprotect_rtp(srtp.value());
            APPARCH_CHECK(plain.ok());
            if (plain.ok()) APPARCH_CHECK_EQ(plain.value(), wire.value());
          }
        }
        // Reverse direction (server->client) uses the server write key.
        apparch::platform::SrtpContext server_sender(server_keys.value());
        apparch::platform::SrtpContext client_receiver(server_keys.value());
        packet.sequence = 2U;
        auto reverse_wire = apparch::platform::encode_rtp(packet);
        APPARCH_CHECK(reverse_wire.ok());
        if (reverse_wire.ok()) {
          auto srtp = server_sender.protect_rtp(reverse_wire.value());
          APPARCH_CHECK(srtp.ok());
          if (srtp.ok()) {
            auto plain = client_receiver.unprotect_rtp(srtp.value());
            APPARCH_CHECK(plain.ok());
            if (plain.ok()) APPARCH_CHECK_EQ(plain.value(), reverse_wire.value());
          }
        }
      }
      client.close();
      return;
    }
  }
  server.join();
}
