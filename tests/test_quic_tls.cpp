// QUIC TLS 1.3 handshake integration tests (RFC 9001 + TLS 1.3 over CRYPTO).
// Pure transport parameter codec and non-OpenSSL stub checks run on every
// backend; live TLS 1.3 handshakes run whenever OpenSSL is the TLS backend.

#include "support/test_helpers.hpp"
#include "support/tls_fixture.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "foundation/core/result.hpp"
#include "platform/quic.hpp"
#include "platform/quic_tls.hpp"

namespace {

using namespace apparch::platform;

QuicTlsOptions make_client_options() {
  QuicTlsOptions opts;
  opts.is_server = false;
  opts.dcid = "Initial1";
  opts.scid = "Cscid123";
  opts.tls.verify_peer = false;
  opts.tls.server_name = "localhost";
  opts.tls.alpn_protocols = {"h3"};
  opts.handshake_timeout_ms = 10000;
  opts.initial_pto_ms = 200;
  return opts;
}

QuicTlsOptions make_server_options() {
  QuicTlsOptions opts;
  opts.is_server = true;
  opts.scid = "Sscid123";
  opts.tls.verify_peer = false;
  opts.tls.certificate_pem = apparch::test_support::kTlsTestCertificate;
  opts.tls.private_key_pem = apparch::test_support::kTlsTestPrivateKey;
  opts.tls.alpn_protocols = {"h3"};
  opts.handshake_timeout_ms = 10000;
  opts.initial_pto_ms = 200;
  return opts;
}

void deliver_all(QuicTlsSession& dst, const std::vector<std::string>& packets,
                 std::int64_t now_ms, std::vector<std::string>* produced,
                 bool* ok_flag,
                 QuicEcnCodepoint ecn = QuicEcnCodepoint::kNotEct) {
  for (const std::string& pkt : packets) {
    if (!*ok_flag) return;
    auto r = dst.receive(pkt, now_ms, ecn);
    if (!r.ok()) {
      *ok_flag = false;
      return;
    }
    for (auto& p : r.value()) produced->push_back(std::move(p));
  }
}

// Drives both peers to completion over an in-memory lossless FIFO link.
bool pump_handshake(QuicTlsSession& client, QuicTlsSession& server,
                    std::int64_t start_now_ms,
                    QuicEcnCodepoint c2s_ecn = QuicEcnCodepoint::kNotEct,
                    QuicEcnCodepoint s2c_ecn = QuicEcnCodepoint::kNotEct,
                    std::size_t* coalesced_datagrams = nullptr,
                    std::size_t* max_datagram_size_out = nullptr) {
  const auto observe = [&](const std::vector<std::string>& datagrams) {
    if (max_datagram_size_out != nullptr) {
      for (const auto& d : datagrams) {
        *max_datagram_size_out =
            std::max(*max_datagram_size_out, d.size());
      }
    }
    if (coalesced_datagrams != nullptr) {
      for (const auto& d : datagrams) {
        auto split = quic_split_coalesced_datagram(d, 0U);
        if (split.ok() && split.value().size() > 1U) {
          ++(*coalesced_datagrams);
        }
      }
    }
  };
  std::int64_t now = start_now_ms;
  auto c0 = client.start(now);
  if (!c0.ok()) return false;
  std::vector<std::string> to_client;
  std::vector<std::string> to_server = std::move(c0).take();
  observe(to_server);

  for (int round = 0; round < 80; ++round) {
    now += 5;
    bool ok = true;
    std::vector<std::string> next_to_client;
    std::vector<std::string> next_to_server;
    deliver_all(client, to_client, now, &next_to_server, &ok, s2c_ecn);
    deliver_all(server, to_server, now, &next_to_client, &ok, c2s_ecn);
    if (!ok) return false;
    observe(next_to_server);
    observe(next_to_client);
    to_client = std::move(next_to_client);
    to_server = std::move(next_to_server);
    if (client.connected() && server.connected() && to_client.empty() &&
        to_server.empty()) {
      return true;
    }
    if (to_client.empty() && to_server.empty()) {
      // Flush pending ACKs (e.g. pure ACK of peer's last CRYPTO packet).
      auto ca = client.receive({}, now, s2c_ecn);
      auto sa = server.receive({}, now, c2s_ecn);
      if (!ca.ok() || !sa.ok()) return false;
      for (auto& p : ca.value()) to_server.push_back(std::move(p));
      for (auto& p : sa.value()) to_client.push_back(std::move(p));
      observe(to_server);
      observe(to_client);
      if (to_client.empty() && to_server.empty()) {
        return client.connected() && server.connected();
      }
    }
  }
  return false;
}

// Drives two sessions to completion starting from explicit in-flight packets
// (used when the client already emitted its first Initial before pumping).
bool pump_connected(QuicTlsSession& client, QuicTlsSession& server,
                    std::vector<std::string> to_server,
                    std::vector<std::string> to_client,
                    std::int64_t start_now_ms, int max_rounds = 120) {
  std::int64_t now = start_now_ms;
  for (int round = 0; round < max_rounds; ++round) {
    now += 5;
    bool ok = true;
    std::vector<std::string> next_to_client;
    std::vector<std::string> next_to_server;
    deliver_all(client, to_client, now, &next_to_server, &ok);
    deliver_all(server, to_server, now, &next_to_client, &ok);
    if (!ok) return false;
    to_client = std::move(next_to_client);
    to_server = std::move(next_to_server);
    if (client.connected() && server.connected() && to_client.empty() &&
        to_server.empty()) {
      return true;
    }
    if (to_client.empty() && to_server.empty()) {
      auto ca = client.receive({}, now);
      auto sa = server.receive({}, now);
      if (!ca.ok() || !sa.ok()) return false;
      for (auto& p : ca.value()) to_server.push_back(std::move(p));
      for (auto& p : sa.value()) to_client.push_back(std::move(p));
      if (to_client.empty() && to_server.empty()) {
        return client.connected() && server.connected();
      }
    }
  }
  return false;
}

}  // namespace

APPARCH_TEST_CASE("QUIC transport parameters roundtrip and reject invalid encodings") {
  QuicTransportParameters in;
  in.original_destination_connection_id = std::string("12345678");
  in.initial_source_connection_id = std::string("abcdefgh");
  in.stateless_reset_token = std::string(16, '\x5a');
  in.max_idle_timeout_ms = 45000U;
  in.max_udp_payload_size = 4096U;
  in.initial_max_data = 777777U;
  in.initial_max_streams_bidi = 32U;
  in.ack_delay_exponent = 6U;
  in.max_ack_delay_ms = 40U;
  in.max_datagram_frame_size = 1350U;

  auto encoded = quic_encode_transport_parameters(in);
  APPARCH_CHECK(encoded.ok());
  if (!encoded.ok()) return;
  auto decoded = quic_decode_transport_parameters(encoded.value());
  APPARCH_CHECK(decoded.ok());
  if (!decoded.ok()) return;
  APPARCH_CHECK(decoded.value().original_destination_connection_id ==
                in.original_destination_connection_id);
  APPARCH_CHECK(decoded.value().initial_source_connection_id ==
                in.initial_source_connection_id);
  APPARCH_CHECK(decoded.value().stateless_reset_token ==
                in.stateless_reset_token);
  APPARCH_CHECK_EQ(decoded.value().max_idle_timeout_ms, 45000U);
  APPARCH_CHECK_EQ(decoded.value().max_udp_payload_size, 4096U);
  APPARCH_CHECK_EQ(decoded.value().initial_max_data, 777777U);
  APPARCH_CHECK_EQ(decoded.value().ack_delay_exponent, 6U);
  APPARCH_CHECK_EQ(decoded.value().max_ack_delay_ms, 40U);
  APPARCH_CHECK_EQ(decoded.value().max_datagram_frame_size, 1350U);

  // Duplicate parameter type (0x09 twice) must be rejected.
  std::string tail;
  tail.push_back(static_cast<char>(0x09));  // type
  tail.push_back(static_cast<char>(0x01));  // length 1
  tail.push_back(static_cast<char>(0x05));  // value 5
  APPARCH_CHECK(!quic_decode_transport_parameters(encoded.value() + tail + tail).ok());

  // max_udp_payload_size < 1200 rejected on encode and decode.
  QuicTransportParameters bad_mtu;
  bad_mtu.max_udp_payload_size = 1000U;
  APPARCH_CHECK(!quic_encode_transport_parameters(bad_mtu).ok());
  {
    std::string raw;
    raw.push_back(static_cast<char>(0x03));  // type
    raw.push_back(static_cast<char>(0x02));  // length 2 (2-byte varint 1000)
    auto val = quic_encode_varint(1000U);
    APPARCH_CHECK(val.ok());
    raw += val.value();
    APPARCH_CHECK(!quic_decode_transport_parameters(raw).ok());
  }

  // Unknown non-GREASE parameter rejected; GREASE parameter ignored.
  {
    std::string raw = encoded.value();
    raw.push_back(static_cast<char>(0x1e));  // 30 is not 27+31*n
    raw.push_back(static_cast<char>(0x01));
    raw.push_back(static_cast<char>(0x00));
    APPARCH_CHECK(!quic_decode_transport_parameters(raw).ok());
  }
  {
    std::string raw = encoded.value();
    raw.push_back(static_cast<char>(27));  // GREASE 27 + 31*0
    raw.push_back(static_cast<char>(0x02));
    raw.push_back(static_cast<char>('a'));
    raw.push_back(static_cast<char>('b'));
    APPARCH_CHECK(quic_decode_transport_parameters(raw).ok());
  }
}

APPARCH_TEST_CASE("QuicTlsSession reports kNotConfigured without OpenSSL TLS backend") {
  if (quic_tls_available()) return;
  auto client = QuicTlsSession::create(make_client_options());
  APPARCH_CHECK(!client.ok());
  APPARCH_CHECK(client.error().code == static_cast<std::uint32_t>(apparch::foundation::ErrorCode::kNotConfigured));
  auto server = QuicTlsSession::create(make_server_options());
  APPARCH_CHECK(!server.ok());
  APPARCH_CHECK(server.error().code == static_cast<std::uint32_t>(apparch::foundation::ErrorCode::kNotConfigured));

  QuicTlsSession empty_session;
  APPARCH_CHECK(!empty_session.key_phase());
  APPARCH_CHECK(!empty_session.key_update_pending());
  APPARCH_CHECK_EQ(empty_session.key_update_count(), std::uint64_t(0U));
  APPARCH_CHECK(empty_session.peer_public_key_sha256_hex().empty());
  auto ku = empty_session.initiate_key_update(1000);
  APPARCH_CHECK(!ku.ok());
  APPARCH_CHECK(ku.error().code ==
                static_cast<std::uint32_t>(apparch::foundation::ErrorCode::kNotConfigured));
  APPARCH_CHECK(empty_session.resumption_session().empty());
  APPARCH_CHECK(!empty_session.session_resumed());
  APPARCH_CHECK(!empty_session.early_data_accepted());
  auto early = empty_session.send_early_data("x", false, 1000);
  APPARCH_CHECK(!early.ok());
  APPARCH_CHECK(early.error().code ==
                static_cast<std::uint32_t>(apparch::foundation::ErrorCode::kNotConfigured));
}

APPARCH_TEST_CASE("QuicEarlyDataReplayCache records first use and rejects replays") {
  QuicEarlyDataReplayCache cache;
  APPARCH_CHECK(!cache.check_and_record("ticket-1"));
  APPARCH_CHECK(cache.check_and_record("ticket-1"));
  APPARCH_CHECK(!cache.check_and_record("ticket-2"));
  APPARCH_CHECK_EQ(cache.size(), std::size_t(2U));
  APPARCH_CHECK(cache.check_and_record(""));  // empty identity is a replay
  cache.clear();
  APPARCH_CHECK_EQ(cache.size(), std::size_t(0U));
}

APPARCH_TEST_CASE("QuicTlsSession runs real TLS 1.3 handshake, ALPN and 1-RTT streams") {
  if (!quic_tls_available()) return;

  QuicTlsOptions client_opts = make_client_options();
  client_opts.tls.verify_peer = true;
  client_opts.tls.ca_certificate_pem = apparch::test_support::kTlsTestCertificate;
  client_opts.tls.server_name = "localhost";
  client_opts.tls.alpn_protocols = {"h3-29", "h3"};  // server prefers h3

  QuicTlsOptions server_opts = make_server_options();
  server_opts.tls.alpn_protocols = {"h3"};
  server_opts.transport_parameters.initial_max_data = 4U * 1024U * 1024U;
  server_opts.transport_parameters.initial_max_streams_bidi = 7U;
  server_opts.transport_parameters.max_datagram_frame_size = 1200U;
  client_opts.transport_parameters.max_datagram_frame_size = 1200U;

  auto client_r = QuicTlsSession::create(client_opts);
  auto server_r = QuicTlsSession::create(server_opts);
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();

  APPARCH_CHECK(!client.connected());
  APPARCH_CHECK(pump_handshake(client, server, 1000));
  APPARCH_CHECK(client.connected() && server.connected());
  APPARCH_CHECK_EQ(client.alpn(), std::string("h3"));
  APPARCH_CHECK_EQ(server.alpn(), std::string("h3"));
  APPARCH_CHECK_EQ(client.initial_dcid(), std::string("Initial1"));
  APPARCH_CHECK_EQ(server.initial_dcid(), std::string("Initial1"));
  APPARCH_CHECK_EQ(server.peer_scid(), std::string("Cscid123"));
  APPARCH_CHECK_EQ(client.peer_scid(), std::string("Sscid123"));
  const auto& local_tp = client.local_transport_parameters();
  APPARCH_CHECK(local_tp.initial_source_connection_id.has_value());
  if (local_tp.initial_source_connection_id.has_value()) {
    APPARCH_CHECK_EQ(local_tp.initial_source_connection_id.value(),
                     std::string("Cscid123"));
  }
  const auto peer_tp = client.peer_transport_parameters();
  APPARCH_CHECK(peer_tp.has_value());
  if (peer_tp.has_value()) {
    APPARCH_CHECK_EQ(peer_tp->initial_max_streams_bidi, 7U);
    APPARCH_CHECK_EQ(peer_tp->max_datagram_frame_size, 1200U);
  }
  const std::string cfp = client.peer_certificate_sha256_hex();
  const std::string sfp = server.peer_certificate_sha256_hex();
  APPARCH_CHECK_EQ(cfp.size(), static_cast<std::size_t>(64));
  APPARCH_CHECK(!cfp.empty());
  APPARCH_CHECK(sfp.empty());

  // Client -> server 50 KB stream across many 1-RTT packets (stream 0 bidi).
  std::string big;
  big.reserve(50000U);
  for (int i = 0; i < 50000; ++i) big.push_back(static_cast<char>('a' + (i % 23)));
  auto sent = client.send_stream(0U, big, true, 5000);
  APPARCH_CHECK(sent.ok());
  if (!sent.ok()) return;
  std::vector<std::string> c_pkts = std::move(sent).take();
  std::vector<std::string> s_pkts;
  std::string received;
  std::int64_t stream_now = 5000;
  for (int step = 0; step < 2000 && received.size() < big.size(); ++step) {
    stream_now += 10;
    for (const auto& p : c_pkts) {
      auto r = server.receive(p, stream_now);
      APPARCH_CHECK(r.ok());
      if (!r.ok()) return;
      for (auto& q : r.value()) s_pkts.push_back(std::move(q));
    }
    c_pkts.clear();
    for (const auto& p : s_pkts) {
      auto cr = client.receive(p, stream_now);
      APPARCH_CHECK(cr.ok());
      if (!cr.ok()) return;
      for (auto& q : cr.value()) c_pkts.push_back(std::move(q));
    }
    s_pkts.clear();
    auto more_c = client.retransmit(stream_now);
    if (more_c.ok()) {
      for (auto& q : more_c.value()) c_pkts.push_back(std::move(q));
    }
    for (;;) {
      auto sr = server.read_stream(0U);
      if (!sr.ok() || sr.value().data.empty()) break;
      received.append(sr.value().data);
    }
  }
  APPARCH_CHECK_EQ(received.size(), big.size());
  APPARCH_CHECK(received == big);

  // Reverse direction: server sends on stream 0 back to client.
  const std::string reply = "server-to-client over quic tls 1.3";
  auto rs = server.send_stream(0U, reply, true, 6000);
  APPARCH_CHECK(rs.ok());
  if (rs.ok()) {
    std::string got;
    bool fin = false;
    for (const auto& p : rs.value()) {
      auto cr = client.receive(p, 6000);
      APPARCH_CHECK(cr.ok());
      auto sr = client.read_stream(0U);
      if (sr.ok()) {
        got.append(sr.value().data);
        fin = fin || sr.value().fin;
      }
    }
    APPARCH_CHECK_EQ(got, reply);
    APPARCH_CHECK(fin);
  }

  // RFC 9221 DATAGRAM over negotiated 1-RTT keys.
  auto dg = client.send_datagram("unreliable-datagram-payload");
  APPARCH_CHECK(dg.ok());
  if (dg.ok()) {
    for (const auto& p : dg.value()) {
      auto sr = server.receive(p, 6100);
      APPARCH_CHECK(sr.ok());
    }
    auto got = server.take_datagrams();
    APPARCH_CHECK(got.ok());
    APPARCH_CHECK_EQ(got.value().size(), 1U);
    if (got.value().size() == 1U) {
      APPARCH_CHECK_EQ(got.value().front(), std::string("unreliable-datagram-payload"));
    }
  }

  // Close propagates to peer.
  auto cls = client.close(0U, "bye", true);
  APPARCH_CHECK(cls.ok());
  if (cls.ok()) {
    for (const auto& p : cls.value()) (void)server.receive(p, 7000);
    APPARCH_CHECK(server.peer_closed());
  }
}

APPARCH_TEST_CASE("QuicTlsSession handles coalesced datagrams and PTO retransmission of lost CRYPTO") {
  if (!quic_tls_available()) return;

  QuicTlsOptions client_opts = make_client_options();
  QuicTlsOptions server_opts = make_server_options();
  // Simulates a client whose address was already validated (e.g. via
  // NEW_TOKEN): dropping whole flights requires unbounded PTO retransmits,
  // whereas an unvalidated address is capped at 3x by RFC 9000 section 8.1.
  server_opts.enforce_anti_amplification = false;

  // Part 1: coalesced Initial+Handshake packets in a single UDP datagram.
  {
    auto c = QuicTlsSession::create(client_opts);
    auto s = QuicTlsSession::create(server_opts);
    APPARCH_CHECK(c.ok() && s.ok());
    if (!c.ok() || !s.ok()) return;
    auto client = std::move(c).take();
    auto server = std::move(s).take();

    auto cinit = client.start(1000);
    APPARCH_CHECK(cinit.ok());
    if (!cinit.ok()) return;
    std::vector<std::string> spkts;
    for (const auto& p : cinit.value()) {
      auto sr = server.receive(p, 1005);
      APPARCH_CHECK(sr.ok());
      for (auto& q : sr.value()) spkts.push_back(std::move(q));
    }
    // Coalesce all server Initial + Handshake packets into one UDP datagram.
    std::string coalesced;
    for (const auto& p : spkts) coalesced += p;
    APPARCH_CHECK(coalesced.size() > 1300U);
    auto cr = client.receive(coalesced, 1010);  // single coalesced datagram
    APPARCH_CHECK(cr.ok());
    if (!cr.ok()) return;
    APPARCH_CHECK(client.connected());

    // Exchange remaining post-handshake packets until both sides are connected
    // and no further packets are emitted.
    std::vector<std::string> flight_s = std::move(cr).take();
    std::vector<std::string> flight_c;
    for (int step = 0; step < 30; ++step) {
      for (const auto& p : flight_s) {
        auto sr = server.receive(p, 1020 + step);
        APPARCH_CHECK(sr.ok());
        if (!sr.ok()) return;
        for (auto& q : sr.value()) flight_c.push_back(std::move(q));
      }
      std::vector<std::string> new_s;
      for (const auto& p : flight_c) {
        auto cr2 = client.receive(p, 1020 + step);
        APPARCH_CHECK(cr2.ok());
        if (!cr2.ok()) return;
        for (auto& q : cr2.value()) new_s.push_back(std::move(q));
      }
      flight_s = std::move(new_s);
      flight_c.clear();
      if (client.connected() && server.connected() && flight_s.empty()) break;
      if (flight_s.empty()) {
        auto ca = client.receive({}, 1020 + step);
        if (!ca.ok()) break;
        for (const auto& p : ca.value()) flight_s.push_back(p);
        if (flight_s.empty()) break;
      }
    }
    APPARCH_CHECK(client.connected() && server.connected());
  }

  // Part 2: drop ALL Handshake packets of the first flight in both directions;
  // handshake must recover purely via QUIC PTO CRYPTO retransmission.
  {
    auto c = QuicTlsSession::create(client_opts);
    auto s = QuicTlsSession::create(server_opts);
    APPARCH_CHECK(c.ok() && s.ok());
    if (!c.ok() || !s.ok()) return;
    auto client = std::move(c).take();
    auto server = std::move(s).take();

    std::int64_t now = 2000;
    auto c0 = client.start(now);
    APPARCH_CHECK(c0.ok());
    if (!c0.ok()) return;
    std::vector<std::string> to_server = std::move(c0).take();
    std::vector<std::string> to_client;

    // Round 1: deliver client Initial CH; server replies SH (Initial) + Handshake.
    auto sr = server.receive(to_server.front(), now + 5);
    APPARCH_CHECK(sr.ok());
    if (!sr.ok()) return;
    // Keep ONLY Initial packets (drop all Handshake packets from server!).
    std::vector<std::string> only_initial;
    for (const auto& p : sr.value()) {
      const bool long_hdr = (static_cast<unsigned char>(p[0]) & 0x80U) != 0U;
      const unsigned long_type = (static_cast<unsigned char>(p[0]) >> 4U) & 0x03U;
      if (long_hdr && long_type == 0U) only_initial.push_back(p);
    }
    APPARCH_CHECK(!only_initial.empty());

    // Client gets ServerHello (derives Handshake keys and writes Finished),
    // then DROP all client Handshake output (its Finished).
    for (const auto& p : only_initial) {
      auto cr = client.receive(p, now + 10);
      APPARCH_CHECK(cr.ok());
      if (!cr.ok()) return;
      // Intentionally discard cr.value() Handshake packets (client Finished).
    }
    // Client only got ServerHello (needs server's Handshake flight to finish).
    APPARCH_CHECK(!client.connected());
    APPARCH_CHECK(!server.connected());

    // Advance virtual time past PTO backoff and retransmit lost CRYPTO on both ends.
    bool recovered = false;
    for (int step = 1; step <= 40 && !recovered; ++step) {
      now = 2000 + static_cast<std::int64_t>(step) * 250;  // 250ms per step
      auto c_ret = client.retransmit(now);
      APPARCH_CHECK(c_ret.ok());
      if (!c_ret.ok()) return;
      for (const auto& p : c_ret.value()) {
        auto rr = server.receive(p, now + 1);
        APPARCH_CHECK(rr.ok());
        for (const auto& q : rr.value()) {
          (void)client.receive(q, now + 2);
        }
      }
      auto s_ret = server.retransmit(now);
      APPARCH_CHECK(s_ret.ok());
      if (!s_ret.ok()) return;
      for (const auto& p : s_ret.value()) {
        auto rr = client.receive(p, now + 3);
        APPARCH_CHECK(rr.ok());
        for (const auto& q : rr.value()) {
          (void)server.receive(q, now + 4);
        }
      }
      recovered = client.connected() && server.connected();
    }
    APPARCH_CHECK(recovered);
  }
}

APPARCH_TEST_CASE("QuicTlsSession rejects wrong hostname, ALPN mismatch and missing server cert") {
  if (!quic_tls_available()) return;

  // Server without cert/key is rejected at create().
  {
    QuicTlsOptions bad_server = make_server_options();
    bad_server.tls.certificate_pem.clear();
    bad_server.tls.private_key_pem.clear();
    auto s = QuicTlsSession::create(bad_server);
    APPARCH_CHECK(!s.ok());
    APPARCH_CHECK(s.error().code == static_cast<std::uint32_t>(apparch::foundation::ErrorCode::kInvalidArgument));
  }

  // Wrong hostname with verify_peer=true fails certificate verification.
  {
    QuicTlsOptions co = make_client_options();
    co.tls.verify_peer = true;
    co.tls.ca_certificate_pem = apparch::test_support::kTlsTestCertificate;
    co.tls.server_name = "wrong.example.com";
    auto c = QuicTlsSession::create(co);
    auto s = QuicTlsSession::create(make_server_options());
    APPARCH_CHECK(c.ok() && s.ok());
    if (!c.ok() || !s.ok()) return;
    auto client = std::move(c).take();
    auto server = std::move(s).take();
    auto ci = client.start(1000);
    APPARCH_CHECK(ci.ok());
    if (!ci.ok()) return;
    bool failed = false;
    std::vector<std::string> to_server = ci.value();
    for (int step = 0; step < 10 && !failed; ++step) {
      std::vector<std::string> next_cs, next_sc;
      for (const auto& p : to_server) {
        auto sr = server.receive(p, 1010 + step);
        if (!sr.ok()) { failed = true; break; }
        for (const auto& q : sr.value()) next_sc.push_back(q);
      }
      for (const auto& p : next_sc) {
        auto cr = client.receive(p, 1015 + step);
        if (!cr.ok()) { failed = true; break; }
      }
      if (failed) break;
      // If neither side produced output or error, nothing more can progress.
      to_server.clear();
      break;
    }
    APPARCH_CHECK(failed);
    APPARCH_CHECK(!client.connected());
  }

  // ALPN mismatch (server only allows h3, client only offers hq-interop).
  {
    QuicTlsOptions co = make_client_options();
    co.tls.alpn_protocols = {"hq-interop"};
    QuicTlsOptions so = make_server_options();
    so.tls.alpn_protocols = {"h3"};
    auto c = QuicTlsSession::create(co);
    auto s = QuicTlsSession::create(so);
    APPARCH_CHECK(c.ok() && s.ok());
    if (!c.ok() || !s.ok()) return;
    auto client = std::move(c).take();
    auto server = std::move(s).take();
    auto ci = client.start(2000);
    APPARCH_CHECK(ci.ok());
    if (!ci.ok()) return;
    bool failed = false;
    for (const auto& p : ci.value()) {
      auto sr = server.receive(p, 2005);
      if (!sr.ok()) {
        failed = true;
        break;
      }
      for (const auto& q : sr.value()) {
        auto cr = client.receive(q, 2010);
        if (!cr.ok()) {
          failed = true;
          break;
        }
      }
      if (failed) break;
    }
    APPARCH_CHECK(failed);
    APPARCH_CHECK(!server.connected());
  }
}

APPARCH_TEST_CASE("QuicTlsSession backpressure metrics and window replenishment") {
  if (!quic_tls_available()) {
    QuicTlsSession s;
    APPARCH_CHECK_EQ(s.flow_stats().bytes_consumed, std::uint64_t(0U));
    APPARCH_CHECK(!s.congestion_stats().path_validated);
    APPARCH_CHECK(s.current_dcid().empty());
    APPARCH_CHECK(s.take_aux_datagrams().ok());
    return;
  }

  auto co = make_client_options();
  auto so = make_server_options();
  for (QuicTlsOptions* o : {&co, &so}) {
    o->transport_parameters.initial_max_data = 32768U;
    o->transport_parameters.initial_max_stream_data_bidi_local = 16384U;
    o->transport_parameters.initial_max_stream_data_bidi_remote = 16384U;
    o->transport_parameters.initial_max_stream_data_uni = 16384U;
  }
  auto cr = QuicTlsSession::create(co);
  auto sr = QuicTlsSession::create(so);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();
  APPARCH_CHECK(pump_handshake(client, server, 1000));
  APPARCH_CHECK(client.current_dcid() == server.local_scid());
  APPARCH_CHECK(server.current_dcid() == client.local_scid());

  const std::string payload = [&] {
    std::string s(200U * 1024U, '\0');
    for (std::size_t i = 0; i < s.size(); ++i) s[i] = static_cast<char>((i * 37U) % 251U);
    return s;
  }();
  auto init_send = client.send_stream(0U, payload, true, 2000);
  APPARCH_CHECK(init_send.ok());
  // Stream 0 is locally-initiated bidi on the client: peer's bidi_remote TP
  // (16 KiB) governs it. Window caps initial burst well below 200 KiB.
  APPARCH_CHECK(client.flow_stats().bytes_sent <= 16384U);
  APPARCH_CHECK(client.flow_stats().pending_stream_bytes > 0U);

  std::vector<std::string> c2s = std::move(init_send).take();
  std::vector<std::string> s2c;
  // Deliver packets without server reading: pure backpressure must hold the
  // sender at the initial advertised window.
  for (int round = 0; round < 12; ++round) {
    std::vector<std::string> next_c2s;
    for (const auto& p : c2s) {
      auto r = server.receive(p, 2010 + round * 5);
      APPARCH_CHECK(r.ok());
      if (r.ok()) for (auto& q : r.value()) s2c.push_back(std::move(q));
    }
    for (const auto& p : s2c) {
      auto r = client.receive(p, 2012 + round * 5);
      APPARCH_CHECK(r.ok());
      if (r.ok()) for (auto& q : r.value()) next_c2s.push_back(std::move(q));
    }
    s2c.clear();
    c2s = std::move(next_c2s);
  }
  APPARCH_CHECK_EQ(server.flow_stats().bytes_consumed, std::uint64_t(0U));
  APPARCH_CHECK_EQ(server.flow_stats().local_max_data, std::uint64_t(32768U));
  APPARCH_CHECK(client.flow_stats().bytes_sent <= 16384U);
  APPARCH_CHECK(client.flow_stats().flow_control_blocked_events > 0U);

  // Start server streaming a 120 KiB reply on peer-initiated bidi stream 0 (its
  // TX limit on stream 0 uses peer's bidi_local = 16 KiB).
  const std::string reply = std::string(120U * 1024U, 'r');
  auto srv_send = server.send_stream(0U, reply, true, 2200);
  APPARCH_CHECK(srv_send.ok());
  for (auto& p : srv_send.value()) s2c.push_back(std::move(p));

  std::string c_rx;
  std::string s_rx;
  std::int64_t now = 2200;
  for (int round = 0; round < 4000 &&
                     (c_rx.size() < payload.size() || s_rx.size() < reply.size());
       ++round) {
    now += 3;
    std::vector<std::string> next_c2s;
    std::vector<std::string> next_s2c;
    for (const auto& p : c2s) {
      auto r = server.receive(p, now);
      APPARCH_CHECK(r.ok());
      if (r.ok()) for (auto& q : r.value()) next_s2c.push_back(std::move(q));
    }
    for (const auto& p : s2c) {
      auto r = client.receive(p, now);
      APPARCH_CHECK(r.ok());
      if (r.ok()) for (auto& q : r.value()) next_c2s.push_back(std::move(q));
    }
    c2s = std::move(next_c2s);
    s2c = std::move(next_s2c);

    auto rs = server.read_stream(0U);
    if (rs.ok()) s_rx.append(rs.value().data);
    auto rc = client.read_stream(0U);
    if (rc.ok()) c_rx.append(rc.value().data);

    auto s_aux = server.take_aux_datagrams();
    APPARCH_CHECK(s_aux.ok());
    for (auto& p : s_aux.value()) s2c.push_back(std::move(p));
    auto c_aux = client.take_aux_datagrams();
    APPARCH_CHECK(c_aux.ok());
    for (auto& p : c_aux.value()) c2s.push_back(std::move(p));

    auto c_re = client.retransmit(now + 1);
    APPARCH_CHECK(c_re.ok());
    for (auto& p : c_re.value()) c2s.push_back(std::move(p));
    auto s_re = server.retransmit(now + 1);
    APPARCH_CHECK(s_re.ok());
    for (auto& p : s_re.value()) s2c.push_back(std::move(p));
  }
  APPARCH_CHECK_EQ(s_rx, payload);
  APPARCH_CHECK_EQ(c_rx, reply);
  APPARCH_CHECK(client.flow_stats().pending_stream_bytes == 0U);
  APPARCH_CHECK(server.flow_stats().pending_stream_bytes == 0U);
  APPARCH_CHECK(client.congestion_stats().cwnd_bytes > 0U);
  APPARCH_CHECK(server.congestion_stats().cwnd_bytes > 0U);
}

APPARCH_TEST_CASE("QuicTlsSession Key Update converges keys and carries bulk streams") {
  if (!quic_tls_available()) return;

  auto co = make_client_options();
  auto so = make_server_options();
  auto cr = QuicTlsSession::create(co);
  auto sr = QuicTlsSession::create(so);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();
  APPARCH_CHECK(pump_handshake(client, server, 1000));
  APPARCH_CHECK(!client.key_phase() && !server.key_phase());
  APPARCH_CHECK_EQ(client.key_update_count(), std::uint64_t(0U));

  auto pump = [&](std::vector<std::string> c2s, std::vector<std::string> s2c,
                  std::int64_t& now) {
    for (int round = 0; round < 60; ++round) {
      now += 3;
      std::vector<std::string> next_c2s;
      std::vector<std::string> next_s2c;
      for (const auto& p : s2c) {
        auto r = client.receive(p, now);
        APPARCH_CHECK(r.ok());
        if (r.ok()) for (auto& q : r.value()) next_c2s.push_back(std::move(q));
      }
      for (const auto& p : c2s) {
        auto r = server.receive(p, now);
        APPARCH_CHECK(r.ok());
        if (r.ok()) for (auto& q : r.value()) next_s2c.push_back(std::move(q));
      }
      auto c_aux = client.take_aux_datagrams();
      if (c_aux.ok()) for (auto& q : c_aux.value()) next_c2s.push_back(std::move(q));
      auto s_aux = server.take_aux_datagrams();
      if (s_aux.ok()) for (auto& q : s_aux.value()) next_s2c.push_back(std::move(q));
      c2s = std::move(next_c2s);
      s2c = std::move(next_s2c);
      if (c2s.empty() && s2c.empty() && !client.key_update_pending() &&
          !server.key_update_pending()) {
        return;
      }
    }
  };

  std::int64_t now = 2000;
  // 1) Client-initiated Key Update.
  auto ku_c = client.initiate_key_update(now);
  APPARCH_CHECK(ku_c.ok());
  if (!ku_c.ok()) return;
  APPARCH_CHECK(client.key_phase());
  APPARCH_CHECK(client.key_update_pending());
  APPARCH_CHECK(!client.initiate_key_update(now + 1).ok());
  std::vector<std::string> c2s;
  for (const auto& p : ku_c.value()) c2s.push_back(p);
  // Deliver to server so it promotes, then pump until ACK confirmation.
  pump(std::move(c2s), {}, now);
  APPARCH_CHECK(!client.key_update_pending());
  APPARCH_CHECK(client.key_phase() && server.key_phase());
  APPARCH_CHECK_EQ(client.key_phase(), server.key_phase());
  APPARCH_CHECK(client.key_update_count() >= 1U && server.key_update_count() >= 1U);

  // 2) Transfer 256 KiB over the updated keys (server -> client stream 4 uni).
  std::string bulk(256U * 1024U, '\0');
  for (std::size_t i = 0; i < bulk.size(); ++i) {
    bulk[i] = static_cast<char>((i * 13U) % 251U);
  }
  auto sent = server.send_stream(4U, bulk, true, now);
  APPARCH_CHECK(sent.ok());
  if (!sent.ok()) return;
  c2s.clear();
  std::vector<std::string> s2c = std::move(sent).take();
  std::string got;
  for (int round = 0; round < 4000 && got.size() < bulk.size(); ++round) {
    now += 3;
    std::vector<std::string> next_c2s;
    std::vector<std::string> next_s2c;
    for (const auto& p : s2c) {
      auto r = client.receive(p, now);
      APPARCH_CHECK(r.ok());
      if (r.ok()) for (auto& q : r.value()) next_c2s.push_back(std::move(q));
    }
    for (const auto& p : c2s) {
      auto r = server.receive(p, now);
      APPARCH_CHECK(r.ok());
      if (r.ok()) for (auto& q : r.value()) next_s2c.push_back(std::move(q));
    }
    c2s = std::move(next_c2s);
    s2c = std::move(next_s2c);
    for (int k = 0; k < 4; ++k) {
      auto rd = client.read_stream(4U);
      if (rd.ok()) got.append(rd.value().data);
    }
    auto c_aux = client.take_aux_datagrams();
    if (c_aux.ok()) for (auto& q : c_aux.value()) c2s.push_back(std::move(q));
    auto c_re = client.retransmit(now);
    if (c_re.ok()) for (auto& q : c_re.value()) c2s.push_back(std::move(q));
    auto s_re = server.retransmit(now);
    if (s_re.ok()) for (auto& q : s_re.value()) s2c.push_back(std::move(q));
  }
  APPARCH_CHECK_EQ(got.size(), bulk.size());
  APPARCH_CHECK(got == bulk);

  // 3) Server-initiated Key Update is the 2nd update overall -> phase false.
  auto ku_s = server.initiate_key_update(now);
  APPARCH_CHECK(ku_s.ok());
  if (ku_s.ok()) pump({}, std::move(ku_s).take(), now);
  APPARCH_CHECK(!server.key_phase());
  APPARCH_CHECK_EQ(client.key_phase(), server.key_phase());
  APPARCH_CHECK(!server.key_update_pending());
  APPARCH_CHECK_EQ(client.key_update_count(), std::uint64_t(2U));
  APPARCH_CHECK_EQ(server.key_update_count(), std::uint64_t(2U));
}

APPARCH_TEST_CASE("QuicTlsSession enforces certificate and public-key pinning") {
  if (!quic_tls_available()) return;

  using apparch::foundation::ErrorCode;
  // Probe a baseline handshake to obtain real cert and SPKI digests.
  std::string cert_pin;
  std::string spki_pin;
  {
    auto cr = QuicTlsSession::create(make_client_options());
    auto sr = QuicTlsSession::create(make_server_options());
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client = std::move(cr).take();
    auto server = std::move(sr).take();
    APPARCH_CHECK(pump_handshake(client, server, 1000));
    cert_pin = client.peer_certificate_sha256_hex();
    spki_pin = client.peer_public_key_sha256_hex();
  }
  APPARCH_CHECK_EQ(cert_pin.size(), static_cast<std::size_t>(64U));
  APPARCH_CHECK_EQ(spki_pin.size(), static_cast<std::size_t>(64U));
  APPARCH_CHECK(!cert_pin.empty() && spki_pin != cert_pin);

  // Formatted uppercase colon-separated pin normalises and matches; verify_peer
  // stays false because pins are independent of CA verification.
  std::string formatted;
  for (std::size_t i = 0; i < cert_pin.size(); ++i) {
    if (i > 0 && i % 2U == 0U) formatted.push_back(':');
    char c = cert_pin[i];
    formatted.push_back(c >= 'a' && c <= 'f' ? static_cast<char>(c - 'a' + 'A') : c);
  }
  {
    auto co = make_client_options();
    co.tls.pinned_certificate_sha256 = {formatted};
    co.tls.pinned_public_key_sha256 = {spki_pin};
    auto cr = QuicTlsSession::create(co);
    auto sr = QuicTlsSession::create(make_server_options());
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client = std::move(cr).take();
    auto server = std::move(sr).take();
    APPARCH_CHECK(pump_handshake(client, server, 1000));
    APPARCH_CHECK(client.connected());
    APPARCH_CHECK_EQ(client.peer_public_key_sha256_hex(), spki_pin);
  }

  // Wrong certificate pin fails the handshake with kExternal.
  {
    auto co = make_client_options();
    co.tls.pinned_certificate_sha256 = {std::string(64U, '0')};
    auto cr = QuicTlsSession::create(co);
    auto sr = QuicTlsSession::create(make_server_options());
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client = std::move(cr).take();
    auto server = std::move(sr).take();

    std::vector<std::string> to_server;
    auto c0 = client.start(1000);
    APPARCH_CHECK(c0.ok());
    if (c0.ok()) for (auto& p : c0.value()) to_server.push_back(std::move(p));
    bool saw_pin_failure = false;
    std::int64_t now = 1000;
    for (int round = 0; round < 80 && !saw_pin_failure; ++round) {
      now += 5;
      std::vector<std::string> s_replies;
      for (const auto& p : to_server) {
        auto r = server.receive(p, now);
        if (r.ok()) for (auto& q : r.value()) s_replies.push_back(std::move(q));
      }
      std::vector<std::string> c_replies;
      for (const auto& p : s_replies) {
        auto r = client.receive(p, now);
        if (!r.ok()) {
          APPARCH_CHECK(r.error().code == static_cast<std::uint32_t>(ErrorCode::kExternal));
          saw_pin_failure = true;
          break;
        }
        for (auto& q : r.value()) c_replies.push_back(std::move(q));
      }
      to_server = std::move(c_replies);
    }
    APPARCH_CHECK(saw_pin_failure);
    APPARCH_CHECK(!client.connected());
    APPARCH_CHECK(!client.last_error().empty());
  }

  // Correct cert pin + wrong SPKI pin also fails.
  {
    auto co = make_client_options();
    co.tls.pinned_certificate_sha256 = {cert_pin};
    co.tls.pinned_public_key_sha256 = {std::string(64U, 'f')};
    auto cr = QuicTlsSession::create(co);
    auto sr = QuicTlsSession::create(make_server_options());
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client = std::move(cr).take();
    auto server = std::move(sr).take();

    std::vector<std::string> to_server;
    auto c0 = client.start(1000);
    APPARCH_CHECK(c0.ok());
    if (c0.ok()) for (auto& p : c0.value()) to_server.push_back(std::move(p));
    bool failed = false;
    std::int64_t now = 1000;
    for (int round = 0; round < 80 && !failed; ++round) {
      now += 5;
      std::vector<std::string> s_replies;
      for (const auto& p : to_server) {
        auto r = server.receive(p, now);
        if (r.ok()) for (auto& q : r.value()) s_replies.push_back(std::move(q));
      }
      std::vector<std::string> c_replies;
      for (const auto& p : s_replies) {
        auto r = client.receive(p, now);
        if (!r.ok()) {
          failed = true;
          break;
        }
        for (auto& q : r.value()) c_replies.push_back(std::move(q));
      }
      to_server = std::move(c_replies);
    }
    APPARCH_CHECK(failed);
    APPARCH_CHECK(!client.connected());
  }

  // Malformed pins are rejected at create() with kInvalidArgument.
  {
    auto co = make_client_options();
    co.tls.pinned_certificate_sha256 = {"abcd"};
    APPARCH_CHECK(!QuicTlsSession::create(co).ok());
    co = make_client_options();
    co.tls.pinned_public_key_sha256 = {std::string(64U, 'z')};
    auto r = QuicTlsSession::create(co);
    APPARCH_CHECK(!r.ok());
    if (!r.ok()) {
      APPARCH_CHECK(r.error().code == static_cast<std::uint32_t>(ErrorCode::kInvalidArgument));
    }
  }
}

APPARCH_TEST_CASE("QuicTlsSession Version Negotiation server reply and client handling") {
  if (!quic_tls_available()) return;
  using apparch::foundation::ErrorCode;

  // Server: an unsupported version in a >= 1200-byte datagram gets one Version
  // Negotiation reply echoing the client CIDs swapped.
  {
    auto sr = QuicTlsSession::create(make_server_options());
    APPARCH_CHECK(sr.ok());
    if (!sr.ok()) return;
    auto server = std::move(sr).take();
    auto build_unknown = [](const std::string& dcid, const std::string& scid,
                            std::size_t total_size) {
      std::string pkt;
      pkt.push_back(static_cast<char>(0xC0U));  // long header, type Initial
      pkt.push_back(static_cast<char>(0x6b));   // unsupported 0x6b3343cf
      pkt.push_back(static_cast<char>(0x33));
      pkt.push_back(static_cast<char>(0x43));
      pkt.push_back(static_cast<char>(0xcf));
      pkt.push_back(static_cast<char>(dcid.size()));
      pkt.append(dcid);
      pkt.push_back(static_cast<char>(scid.size()));
      pkt.append(scid);
      pkt.push_back('\0');  // token length 0
      pkt.push_back(static_cast<char>(64));  // Length varint
      if (pkt.size() < total_size) pkt.append(total_size - pkt.size(), '\0');
      return pkt;
    };
    auto big = build_unknown("VnDcid01", "VnScid01", 1200U);
    auto r = server.receive(big, 1000);
    APPARCH_CHECK(r.ok());
    if (!r.ok()) return;
    APPARCH_CHECK_EQ(r.value().size(), std::size_t(1U));
    auto vn = quic_decode_version_negotiation(r.value().front());
    APPARCH_CHECK(vn.ok());
    if (vn.ok()) {
      APPARCH_CHECK_EQ(vn.value().dcid, std::string("VnScid01"));
      APPARCH_CHECK_EQ(vn.value().scid, std::string("VnDcid01"));
      APPARCH_CHECK_EQ(vn.value().versions.size(), std::size_t(1U));
      if (!vn.value().versions.empty()) {
        APPARCH_CHECK_EQ(vn.value().versions[0], kQuicVersion1);
      }
    }
    APPARCH_CHECK(!server.connected());
    APPARCH_CHECK(!server.closed());

    // Small datagram for an unsupported version is discarded (no VN reply).
    auto small = build_unknown("VnDcid01", "VnScid01", 64U);
    auto rs = server.receive(small, 1005);
    APPARCH_CHECK(rs.ok());
    if (rs.ok()) APPARCH_CHECK(rs.value().empty());

    // A Version Negotiation packet received by a server is ignored.
    auto vn_pkt = quic_encode_version_negotiation("VnScid01", "VnDcid01",
                                                  {kQuicVersion1});
    APPARCH_CHECK(vn_pkt.ok());
    if (vn_pkt.ok()) {
      auto rv = server.receive(vn_pkt.value(), 1010);
      APPARCH_CHECK(rv.ok());
      if (rv.ok()) APPARCH_CHECK(rv.value().empty());
    }
  }

  // Client: a valid VN that does not list QUIC v1 aborts with kUnsupported.
  {
    auto cr = QuicTlsSession::create(make_client_options());
    APPARCH_CHECK(cr.ok());
    if (!cr.ok()) return;
    auto client = std::move(cr).take();
    auto c0 = client.start(1000);
    APPARCH_CHECK(c0.ok());
    auto vn_pkt =
        quic_encode_version_negotiation("Cscid123", "Initial1", {0x6b3343cfU});
    APPARCH_CHECK(vn_pkt.ok());
    auto r = client.receive(vn_pkt.value(), 1010);
    APPARCH_CHECK(!r.ok());
    if (!r.ok()) {
      APPARCH_CHECK(r.error().code ==
                    static_cast<std::uint32_t>(ErrorCode::kUnsupported));
    }
    APPARCH_CHECK(!client.connected());
    APPARCH_CHECK(!client.last_error().empty());
  }

  // Client: a VN listing QUIC v1 (downgrade attempt) or mismatching the echoed
  // CIDs is discarded; the handshake then completes normally.
  {
    auto cr = QuicTlsSession::create(make_client_options());
    auto sr = QuicTlsSession::create(make_server_options());
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client = std::move(cr).take();
    auto server = std::move(sr).take();
    auto c0 = client.start(1000);
    APPARCH_CHECK(c0.ok());
    if (!c0.ok()) return;
    auto bad_vn = quic_encode_version_negotiation(
        "Cscid123", "Initial1", {0x6b3343cfU, kQuicVersion1});
    APPARCH_CHECK(bad_vn.ok());
    auto r1 = client.receive(bad_vn.value(), 1005);
    APPARCH_CHECK(r1.ok());
    if (r1.ok()) APPARCH_CHECK(r1.value().empty());
    APPARCH_CHECK(client.last_error().empty());
    auto wrong_cid =
        quic_encode_version_negotiation("OtherCid", "Initial1", {0x6b3343cfU});
    APPARCH_CHECK(wrong_cid.ok());
    auto r2 = client.receive(wrong_cid.value(), 1006);
    APPARCH_CHECK(r2.ok());
    if (r2.ok()) APPARCH_CHECK(r2.value().empty());
    APPARCH_CHECK(client.last_error().empty());
    APPARCH_CHECK(pump_connected(client, server, c0.value(), {}, 1010));
    APPARCH_CHECK(client.connected() && server.connected());
    APPARCH_CHECK(!client.retry_used() && !server.retry_used());
  }
}

APPARCH_TEST_CASE("QuicTlsSession Retry address validation end-to-end") {
  if (!quic_tls_available()) return;

  auto so = make_server_options();
  so.require_address_validation = true;
  // Small payload budget forces the ClientHello across multiple Initial
  // packets (also matches OpenSSL builds with larger key shares such as
  // hybrid post-quantum groups).
  auto co = make_client_options();
  co.max_packet_payload = 256U;
  auto cr = QuicTlsSession::create(co);
  auto sr = QuicTlsSession::create(so);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();

  auto c0 = client.start(1000);
  APPARCH_CHECK(c0.ok());
  if (!c0.ok()) return;
  APPARCH_CHECK(!c0.value().empty());

  // First Initial carries no token -> server answers with a Retry packet.
  auto r1 = server.receive(c0.value().front(), 1005);
  APPARCH_CHECK(r1.ok());
  if (!r1.ok()) return;
  APPARCH_CHECK_EQ(r1.value().size(), std::size_t(1U));
  const std::string retry_bytes = r1.value().front();
  auto retry = quic_decode_retry_packet(retry_bytes);
  APPARCH_CHECK(retry.ok());
  if (!retry.ok()) return;
  APPARCH_CHECK_EQ(retry.value().version, std::uint32_t(kQuicVersion1));
  APPARCH_CHECK_EQ(retry.value().dcid, std::string("Cscid123"));
  APPARCH_CHECK(!retry.value().scid.empty());
  APPARCH_CHECK(retry.value().scid != std::string("Initial1"));
  APPARCH_CHECK(!retry.value().token.empty());
  auto tag_ok = quic_verify_retry_integrity_tag("Initial1", retry_bytes);
  APPARCH_CHECK(tag_ok.ok() && tag_ok.value());
  APPARCH_CHECK(server.retry_used());
  APPARCH_CHECK(!server.connected());
  APPARCH_CHECK(!server.anti_amplification_stats().address_validated);
  APPARCH_CHECK_EQ(server.local_scid(), retry.value().scid);
  const std::string retry_scid = retry.value().scid;
  const std::string retry_token = retry.value().token;

  // A retransmitted empty-token Initial receives the same valid Retry again.
  auto r1b = server.receive(c0.value().front(), 1006);
  APPARCH_CHECK(r1b.ok());
  if (r1b.ok()) {
    APPARCH_CHECK_EQ(r1b.value().size(), std::size_t(1U));
    auto again = quic_decode_retry_packet(r1b.value().front());
    APPARCH_CHECK(again.ok());
    if (again.ok()) {
      APPARCH_CHECK_EQ(again.value().scid, retry_scid);
      APPARCH_CHECK_EQ(again.value().token, retry_token);
      auto t2 = quic_verify_retry_integrity_tag("Initial1", r1b.value().front());
      APPARCH_CHECK(t2.ok() && t2.value());
    }
  }

  // Tampered Retry (bad integrity tag) is discarded by the client.
  {
    std::string tampered = retry_bytes;
    tampered[tampered.size() - 1U] =
        static_cast<char>(tampered.back() ^ 0x01);
    auto bad = client.receive(tampered, 1008);
    APPARCH_CHECK(bad.ok());
    if (bad.ok()) APPARCH_CHECK(bad.value().empty());
    APPARCH_CHECK(!client.retry_used());
    APPARCH_CHECK_EQ(client.current_dcid(), std::string("Initial1"));
  }

  // Valid Retry -> client re-emits ClientHello Initial with the token and the
  // Retry SCID as Destination Connection ID.
  auto cr2 = client.receive(retry_bytes, 1010);
  APPARCH_CHECK(cr2.ok());
  if (!cr2.ok()) return;
  APPARCH_CHECK(!cr2.value().empty());
  APPARCH_CHECK(client.retry_used());
  APPARCH_CHECK_EQ(client.initial_dcid(), std::string("Initial1"));
  APPARCH_CHECK_EQ(client.current_dcid(), retry_scid);
  APPARCH_CHECK_EQ(client.peer_scid(), retry_scid);
  const std::size_t token_len_off = 6U + retry_scid.size() + 1U +
                                    std::string("Cscid123").size();
  for (const std::string& pkt : cr2.value()) {
    APPARCH_CHECK(pkt.size() >= 1200U);
    APPARCH_CHECK_EQ(static_cast<unsigned char>(pkt[5]),
                     static_cast<unsigned char>(retry_scid.size()));
    APPARCH_CHECK_EQ(pkt.substr(6U, retry_scid.size()), retry_scid);
    APPARCH_CHECK_EQ(static_cast<unsigned char>(pkt[token_len_off]),
                     static_cast<unsigned char>(retry_token.size()));
    APPARCH_CHECK_EQ(pkt.substr(token_len_off + 1U, retry_token.size()),
                     retry_token);
  }

  // A second Retry after acceptance is ignored.
  auto cr3 = client.receive(retry_bytes, 1012);
  APPARCH_CHECK(cr3.ok());
  if (cr3.ok()) APPARCH_CHECK(cr3.value().empty());

  // Complete the handshake using the token-carrying Initial(s).
  APPARCH_CHECK(pump_connected(client, server, cr2.value(), {}, 1020));
  APPARCH_CHECK(client.connected() && server.connected());
  APPARCH_CHECK(server.anti_amplification_stats().address_validated);
  APPARCH_CHECK_EQ(client.alpn(), std::string("h3"));
  APPARCH_CHECK_EQ(client.initial_dcid(), std::string("Initial1"));
  APPARCH_CHECK_EQ(server.initial_dcid(), std::string("Initial1"));
  APPARCH_CHECK_EQ(server.local_scid(), retry_scid);
  APPARCH_CHECK_EQ(client.current_dcid(), retry_scid);

  auto c_tp = client.peer_transport_parameters();
  APPARCH_CHECK(c_tp.has_value());
  if (c_tp.has_value()) {
    APPARCH_CHECK(c_tp->original_destination_connection_id.has_value());
    if (c_tp->original_destination_connection_id.has_value()) {
      APPARCH_CHECK_EQ(*c_tp->original_destination_connection_id,
                       std::string("Initial1"));
    }
    APPARCH_CHECK(c_tp->retry_source_connection_id.has_value());
    if (c_tp->retry_source_connection_id.has_value()) {
      APPARCH_CHECK_EQ(*c_tp->retry_source_connection_id, retry_scid);
    }
    APPARCH_CHECK(c_tp->initial_source_connection_id.has_value());
    if (c_tp->initial_source_connection_id.has_value()) {
      APPARCH_CHECK_EQ(*c_tp->initial_source_connection_id, retry_scid);
    }
  }
  const auto& s_tp = server.local_transport_parameters();
  APPARCH_CHECK(s_tp.original_destination_connection_id.has_value());
  if (s_tp.original_destination_connection_id.has_value()) {
    APPARCH_CHECK_EQ(*s_tp.original_destination_connection_id,
                     std::string("Initial1"));
  }
  APPARCH_CHECK(s_tp.retry_source_connection_id.has_value());
  if (s_tp.retry_source_connection_id.has_value()) {
    APPARCH_CHECK_EQ(*s_tp.retry_source_connection_id, retry_scid);
  }

  // 1-RTT stream data flows after the Retried handshake.
  auto sent = client.send_stream(0U, "after-retry", true, 5000);
  APPARCH_CHECK(sent.ok());
  if (sent.ok()) {
    for (const auto& p : sent.value()) {
      auto rr = server.receive(p, 5005);
      APPARCH_CHECK(rr.ok());
    }
    std::string got;
    for (int i = 0; i < 4; ++i) {
      auto rd = server.read_stream(0U);
      if (rd.ok()) got.append(rd.value().data);
    }
    APPARCH_CHECK_EQ(got, std::string("after-retry"));
  }

  // An Initial with a corrupted token cannot trigger another Retry and is
  // closed with INVALID_TOKEN (0x0B).
  {
    auto so2 = make_server_options();
    so2.require_address_validation = true;
    auto sr2 = QuicTlsSession::create(so2);
    auto cr2b = QuicTlsSession::create(make_client_options());
    APPARCH_CHECK(sr2.ok() && cr2b.ok());
    if (!sr2.ok() || !cr2b.ok()) return;
    auto srv2 = std::move(sr2).take();
    auto cli2 = std::move(cr2b).take();
    auto ci = cli2.start(1000);
    APPARCH_CHECK(ci.ok());
    if (!ci.ok()) return;
    auto rp = srv2.receive(ci.value().front(), 1005);
    APPARCH_CHECK(rp.ok());
    if (!rp.ok()) return;
    auto rt = quic_decode_retry_packet(rp.value().front());
    APPARCH_CHECK(rt.ok());
    if (!rt.ok()) return;
    auto ni = cli2.receive(rp.value().front(), 1010);
    APPARCH_CHECK(ni.ok());
    if (!ni.ok()) return;
    std::string tampered_initial = ni.value().front();
    const std::size_t tok_len_off = 6U + rt.value().scid.size() + 1U +
                                    std::string("Cscid123").size();
    const std::size_t tok_off = tok_len_off + 1U;
    APPARCH_CHECK(tampered_initial.size() > tok_off);
    tampered_initial[tok_off] =
        static_cast<char>(tampered_initial[tok_off] ^ 0xFF);
    auto bad = srv2.receive(tampered_initial, 1020);
    APPARCH_CHECK(bad.ok());
    if (bad.ok()) {
      APPARCH_CHECK_EQ(bad.value().size(), std::size_t(1U));
      APPARCH_CHECK(srv2.closed());
      APPARCH_CHECK(!srv2.last_error().empty());
      auto keys = quic_initial_keys(rt.value().scid, kQuicVersion1);
      APPARCH_CHECK(keys.ok());
      if (keys.ok()) {
        auto decoded =
            quic_unprotect(keys.value().server, bad.value().front(), 0U, 0U);
        APPARCH_CHECK(decoded.ok());
        if (decoded.ok()) {
          APPARCH_CHECK(decoded.value().header.long_type ==
                        QuicLongPacketType::kInitial);
          auto frames = quic_decode_frames(decoded.value().payload);
          APPARCH_CHECK(frames.ok());
          bool saw_close = false;
          if (frames.ok()) {
            for (const auto& f : frames.value()) {
              if (f.type ==
                  static_cast<std::uint64_t>(QuicFrameType::kConnectionClose)) {
                APPARCH_CHECK_EQ(f.error_code, std::uint64_t(0x0BU));
                saw_close = true;
              }
            }
          }
          APPARCH_CHECK(saw_close);
        }
      }
    }
  }
}

APPARCH_TEST_CASE("QuicTlsSession enforces RFC 9000 anti-amplification limit") {
  if (!quic_tls_available()) return;

  auto co = make_client_options();
  // Force the ClientHello across multiple Initial packets on every OpenSSL
  // build (Ubuntu OpenSSL emits a larger ClientHello than Windows).
  co.max_packet_payload = 256U;
  auto so = make_server_options();
  so.initial_pto_ms = 1;
  auto cr = QuicTlsSession::create(co);
  auto sr = QuicTlsSession::create(so);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();

  auto c0 = client.start(1000);
  APPARCH_CHECK(c0.ok());
  if (!c0.ok()) return;
  // Ubuntu OpenSSL can split a large ClientHello across multiple Initial
  // packets; deliver the whole flight so the server has CRYPTO in flight.
  std::uint64_t rx = 0U;
  std::uint64_t tx = 0U;
  for (const auto& initial : c0.value()) {
    rx += initial.size();
    auto s0 = server.receive(initial, 1001);
    APPARCH_CHECK(s0.ok());
    if (!s0.ok()) return;
    for (const auto& pkt : s0.value()) tx += pkt.size();
  }
  auto stats = server.anti_amplification_stats();
  APPARCH_CHECK_EQ(stats.received_bytes, rx);
  APPARCH_CHECK_EQ(stats.limit_bytes, 3U * rx);
  APPARCH_CHECK_EQ(stats.sent_bytes, tx);
  APPARCH_CHECK(!stats.address_validated);
  APPARCH_CHECK(tx <= stats.limit_bytes);

  // Repeated PTO probes without fresh client datagrams must stay within 3x,
  // dropping whole datagrams once the budget is exhausted.
  std::int64_t now = 1001;
  for (int i = 0; i < 32; ++i) {
    now += (1LL << std::min(i, 8));
    auto r = server.retransmit(now);
    APPARCH_CHECK(r.ok());
    if (!r.ok()) return;
    for (const auto& pkt : r.value()) tx += pkt.size();
    stats = server.anti_amplification_stats();
    APPARCH_CHECK_EQ(stats.sent_bytes, tx);
    APPARCH_CHECK(tx <= stats.limit_bytes);
    if (stats.limited_packets > 0U) break;
  }
  APPARCH_CHECK(stats.limited_packets > 0U);
  APPARCH_CHECK(!stats.address_validated);

  // A valid NEW_TOKEN in the Initial validates the client address and lifts
  // the 3x cap without depending on the server certificate size.
  const std::string key = "anti-amplification-token-key";
  auto co2 = make_client_options();
  co2.initial_token = quic_generate_address_token(key, 1000);
  auto so2 = make_server_options();
  so2.address_token_key = key;
  so2.require_address_validation = true;
  auto cr2 = QuicTlsSession::create(co2);
  auto sr2 = QuicTlsSession::create(so2);
  APPARCH_CHECK(cr2.ok() && sr2.ok());
  if (!cr2.ok() || !sr2.ok()) return;
  auto client2 = std::move(cr2).take();
  auto server2 = std::move(sr2).take();
  auto c02 = client2.start(1000);
  APPARCH_CHECK(c02.ok());
  if (!c02.ok()) return;
  for (const auto& pkt : c02.value()) {
    auto s02 = server2.receive(pkt, 1001);
    APPARCH_CHECK(s02.ok());
    if (!s02.ok()) return;
  }
  const auto validated = server2.anti_amplification_stats();
  APPARCH_CHECK(validated.address_validated);
  APPARCH_CHECK(validated.sent_bytes <= validated.limit_bytes);
  auto more = server2.retransmit(5000);
  APPARCH_CHECK(more.ok());
  const auto after = server2.anti_amplification_stats();
  APPARCH_CHECK_EQ(after.received_bytes, validated.received_bytes);
  APPARCH_CHECK_EQ(after.sent_bytes, validated.sent_bytes);
}

APPARCH_TEST_CASE("QuicTlsSession resumes TLS 1.3 sessions via NewSessionTicket") {
  if (!quic_tls_available()) return;
  using apparch::foundation::ErrorCode;
  std::string ticket_key(48, '\0');
  for (std::size_t i = 0; i < 48U; ++i) {
    ticket_key[i] = static_cast<char>(0x20U + i);
  }
  auto make_server = [&](const std::string& key) {
    QuicTlsOptions so = make_server_options();
    so.session_tickets = 1;
    so.session_ticket_key = key;
    return so;
  };

  // Invalid ticket key length and malformed resumption_session rejected.
  {
    auto bad = make_server_options();
    bad.session_tickets = 1;
    bad.session_ticket_key = "short";
    auto r = QuicTlsSession::create(bad);
    APPARCH_CHECK(!r.ok());
    if (!r.ok()) {
      APPARCH_CHECK(r.error().code ==
                    static_cast<std::uint32_t>(ErrorCode::kInvalidArgument));
    }
    auto co = make_client_options();
    co.resumption_session = "not-a-session";
    auto cr = QuicTlsSession::create(co);
    APPARCH_CHECK(!cr.ok());
    if (!cr.ok()) {
      APPARCH_CHECK(cr.error().code ==
                    static_cast<std::uint32_t>(ErrorCode::kInvalidArgument));
    }
  }

  // First connection: full handshake issues a NewSessionTicket.
  std::string session;
  {
    auto cr = QuicTlsSession::create(make_client_options());
    auto sr = QuicTlsSession::create(make_server(ticket_key));
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client = std::move(cr).take();
    auto server = std::move(sr).take();
    APPARCH_CHECK(pump_handshake(client, server, 1000));
    APPARCH_CHECK(!client.session_resumed());
    session = client.resumption_session();
    APPARCH_CHECK(!session.empty());
  }

  // Resumed handshake on a fresh server instance sharing the ticket key.
  {
    auto co = make_client_options();
    co.resumption_session = session;
    auto cr = QuicTlsSession::create(co);
    auto sr = QuicTlsSession::create(make_server(ticket_key));
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client = std::move(cr).take();
    auto server = std::move(sr).take();
    APPARCH_CHECK(pump_handshake(client, server, 2000));
    APPARCH_CHECK(client.connected() && server.connected());
    APPARCH_CHECK(client.session_resumed());
    APPARCH_CHECK_EQ(client.alpn(), std::string("h3"));
    APPARCH_CHECK(!client.resumption_session().empty());
    auto sent = client.send_stream(0U, "resumed-data", true, 3000);
    APPARCH_CHECK(sent.ok());
    if (sent.ok()) {
      for (const auto& p : sent.value()) {
        auto rr = server.receive(p, 3005);
        APPARCH_CHECK(rr.ok());
      }
      std::string got;
      for (int i = 0; i < 4; ++i) {
        auto rd = server.read_stream(0U);
        if (rd.ok()) got.append(rd.value().data);
      }
      APPARCH_CHECK_EQ(got, std::string("resumed-data"));
    }
  }

  // A server with a different ticket key cannot decrypt the ticket and falls
  // back to a full handshake.
  {
    std::string other_key(48, '\0');
    for (std::size_t i = 0; i < 48U; ++i) {
      other_key[i] = static_cast<char>(0x60U + i);
    }
    auto co = make_client_options();
    co.resumption_session = session;
    auto cr = QuicTlsSession::create(co);
    auto sr = QuicTlsSession::create(make_server(other_key));
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client = std::move(cr).take();
    auto server = std::move(sr).take();
    APPARCH_CHECK(pump_handshake(client, server, 4000));
    APPARCH_CHECK(client.connected() && server.connected());
    APPARCH_CHECK(!client.session_resumed());
  }
}

APPARCH_TEST_CASE("QuicTlsSession 0-RTT early data, replay rejection and 1-RTT fallback") {
  if (!quic_tls_available()) return;
  using apparch::foundation::ErrorCode;
  std::string ticket_key(48, '\0');
  for (std::size_t i = 0; i < 48U; ++i) {
    ticket_key[i] = static_cast<char>(0x30U + i);
  }
  auto cache = std::make_shared<QuicEarlyDataReplayCache>();
  auto make_server = [&](std::shared_ptr<QuicEarlyDataReplayCache> c) {
    QuicTlsOptions so = make_server_options();
    so.session_tickets = 1;
    so.session_ticket_key = ticket_key;
    so.max_early_data = 4096U;
    so.early_data_replay_cache = std::move(c);
    return so;
  };

  // Connection 1: full handshake obtains a ticket advertising 0-RTT.
  std::string session;
  {
    auto cr = QuicTlsSession::create(make_client_options());
    auto sr = QuicTlsSession::create(make_server(cache));
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client = std::move(cr).take();
    auto server = std::move(sr).take();
    APPARCH_CHECK(pump_handshake(client, server, 1000));
    session = client.resumption_session();
    APPARCH_CHECK(!session.empty());
  }

  // send_early_data requires start() and a resumption_session.
  {
    auto co = make_client_options();
    co.resumption_session = session;
    auto cr = QuicTlsSession::create(co);
    APPARCH_CHECK(cr.ok());
    if (!cr.ok()) return;
    auto client = std::move(cr).take();
    auto before_start = client.send_early_data("x", false, 1000);
    APPARCH_CHECK(!before_start.ok());
    if (!before_start.ok()) {
      APPARCH_CHECK(before_start.error().code ==
                    static_cast<std::uint32_t>(ErrorCode::kInvalidState));
    }
    auto plain_cr = QuicTlsSession::create(make_client_options());
    APPARCH_CHECK(plain_cr.ok());
    if (plain_cr.ok()) {
      auto plain_client = std::move(plain_cr).take();
      APPARCH_CHECK(plain_client.start(1000).ok());
      auto no_session = plain_client.send_early_data("x", false, 1001);
      APPARCH_CHECK(!no_session.ok());
    }
  }

  // Connection 2: 0-RTT accepted; early data on stream 0 then 1-RTT data.
  std::string session2;
  {
    auto co = make_client_options();
    co.resumption_session = session;
    auto cr = QuicTlsSession::create(co);
    auto sr = QuicTlsSession::create(make_server(cache));
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client = std::move(cr).take();
    auto server = std::move(sr).take();
    auto c0 = client.start(2000);
    APPARCH_CHECK(c0.ok());
    if (!c0.ok()) return;
    auto early = client.send_early_data("early-hello", false, 2001);
    APPARCH_CHECK(early.ok());
    if (!early.ok()) return;
    APPARCH_CHECK(!early.value().empty());
    for (const auto& pkt : early.value()) {
      APPARCH_CHECK(!pkt.empty());
      // Long header with type 0x01 (0-RTT): first byte 0xD0..0xD3.
      APPARCH_CHECK_EQ(static_cast<unsigned char>(pkt[0] & 0xF0U), 0xD0U);
    }
    std::vector<std::string> to_server = c0.value();
    for (const auto& p : early.value()) to_server.push_back(p);
    APPARCH_CHECK(pump_connected(client, server, to_server, {}, 2010));
    APPARCH_CHECK(client.connected() && server.connected());
    APPARCH_CHECK(client.session_resumed());
    APPARCH_CHECK(client.early_data_accepted());
    std::string got;
    for (int i = 0; i < 4; ++i) {
      auto rd = server.read_stream(0U);
      if (rd.ok()) got.append(rd.value().data);
    }
    APPARCH_CHECK_EQ(got, std::string("early-hello"));
    session2 = client.resumption_session();
    APPARCH_CHECK(!session2.empty());

    auto more = client.send_stream(0U, "-later", true, 3000);
    APPARCH_CHECK(more.ok());
    if (more.ok()) {
      for (const auto& p : more.value()) {
        auto rr = server.receive(p, 3005);
        APPARCH_CHECK(rr.ok());
      }
      std::string tail;
      for (int i = 0; i < 4; ++i) {
        auto rd = server.read_stream(0U);
        if (rd.ok()) tail.append(rd.value().data);
      }
      APPARCH_CHECK_EQ(tail, std::string("-later"));
    }
  }

  // Connection 3: replaying the same ticket with the same cache rejects 0-RTT;
  // the client resends the early bytes as 1-RTT STREAM data.
  {
    auto co = make_client_options();
    co.resumption_session = session;
    auto cr = QuicTlsSession::create(co);
    auto sr = QuicTlsSession::create(make_server(cache));
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client = std::move(cr).take();
    auto server = std::move(sr).take();
    auto c0 = client.start(4000);
    APPARCH_CHECK(c0.ok());
    if (!c0.ok()) return;
    auto early = client.send_early_data("replay-data", false, 4001);
    APPARCH_CHECK(early.ok());
    if (!early.ok()) return;
    std::vector<std::string> to_server = c0.value();
    for (const auto& p : early.value()) to_server.push_back(p);
    APPARCH_CHECK(pump_connected(client, server, to_server, {}, 4010));
    APPARCH_CHECK(client.connected() && server.connected());
    APPARCH_CHECK(client.session_resumed());
    APPARCH_CHECK(!client.early_data_accepted());
    std::string got;
    for (int i = 0; i < 8; ++i) {
      auto rd = server.read_stream(0U);
      if (rd.ok()) got.append(rd.value().data);
    }
    APPARCH_CHECK_EQ(got, std::string("replay-data"));
  }

  // Connection 4: no replay cache configured -> server rejects 0-RTT.
  {
    auto co = make_client_options();
    co.resumption_session = session2;
    auto cr = QuicTlsSession::create(co);
    auto sr = QuicTlsSession::create(make_server(nullptr));
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client = std::move(cr).take();
    auto server = std::move(sr).take();
    auto c0 = client.start(5000);
    APPARCH_CHECK(c0.ok());
    if (!c0.ok()) return;
    auto early = client.send_early_data("no-cache", false, 5001);
    APPARCH_CHECK(early.ok());
    if (!early.ok()) return;
    std::vector<std::string> to_server = c0.value();
    for (const auto& p : early.value()) to_server.push_back(p);
    APPARCH_CHECK(pump_connected(client, server, to_server, {}, 5010));
    APPARCH_CHECK(client.connected() && server.connected());
    APPARCH_CHECK(client.session_resumed());
    APPARCH_CHECK(!client.early_data_accepted());
    std::string got;
    for (int i = 0; i < 8; ++i) {
      auto rd = server.read_stream(0U);
      if (rd.ok()) got.append(rd.value().data);
    }
    APPARCH_CHECK_EQ(got, std::string("no-cache"));
  }
  APPARCH_CHECK(cache->size() >= 1U);
}

APPARCH_TEST_CASE("QuicTlsSession ECN end-to-end and coalesced handshake packets") {
  if (!quic_tls_available()) return;
  auto copts = make_client_options();
  auto sopts = make_server_options();
  copts.ecn_enabled = true;
  sopts.ecn_enabled = true;
  copts.coalesce_packets = true;
  sopts.coalesce_packets = true;
  copts.max_datagram_size = 2400U;
  sopts.max_datagram_size = 2400U;
  auto cr = QuicTlsSession::create(copts);
  auto sr = QuicTlsSession::create(sopts);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();

  std::size_t coalesced = 0U;
  std::size_t largest_datagram = 0U;
  APPARCH_CHECK(pump_handshake(client, server, 1000, QuicEcnCodepoint::kEct0,
                               QuicEcnCodepoint::kEct0, &coalesced,
                               &largest_datagram));
  APPARCH_CHECK(client.connected() && server.connected());
  APPARCH_CHECK(coalesced > 0U);
  APPARCH_CHECK(largest_datagram <= 2400U);
  APPARCH_CHECK_EQ(client.outgoing_ecn_codepoint(), QuicEcnCodepoint::kEct0);
  APPARCH_CHECK_EQ(server.outgoing_ecn_codepoint(), QuicEcnCodepoint::kEct0);
  APPARCH_CHECK(client.ecn_stats().ect0_received >= 1U);
  APPARCH_CHECK(server.ecn_stats().ect0_received >= 1U);

  // 1-RTT exchange: server receives CE-marked packets and reports them via
  // ACK_ECN, so the client reacts with ECN congestion control.
  std::int64_t now = 5000;
  std::vector<std::string> to_server;
  std::vector<std::string> to_client;
  for (int round = 0; round < 6; ++round) {
    if (round == 0 || round == 2 || round == 4) {
      // RFC 9000 section 4.5: a stream's final size cannot change once FIN is
      // sent, so each request uses a fresh client-initiated bidirectional ID.
      auto sent =
          client.send_stream(static_cast<std::uint64_t>(round * 4),
                             "ecn-request", true, now);
      APPARCH_CHECK(sent.ok());
      if (!sent.ok()) return;
      for (auto& p : sent.value()) to_server.push_back(std::move(p));
    }
    now += 5;
    bool ok = true;
    std::vector<std::string> next_to_client;
    std::vector<std::string> next_to_server;
    deliver_all(server, to_server, now, &next_to_client, &ok,
                QuicEcnCodepoint::kCe);
    deliver_all(client, to_client, now, &next_to_server, &ok,
                QuicEcnCodepoint::kEct0);
    APPARCH_CHECK(ok);
    if (!ok) return;
    to_client = std::move(next_to_client);
    to_server = std::move(next_to_server);
    auto sa = server.take_aux_datagrams();
    auto ca = client.take_aux_datagrams();
    APPARCH_CHECK(sa.ok() && ca.ok());
    if (sa.ok()) {
      for (auto& p : sa.value()) to_client.push_back(std::move(p));
    }
    if (ca.ok()) {
      for (auto& p : ca.value()) to_server.push_back(std::move(p));
    }
    now += 20;
  }
  APPARCH_CHECK(server.ecn_stats().ce_received >= 3U);
  APPARCH_CHECK(client.ecn_stats().ce_acked >= 1U);
  APPARCH_CHECK(client.ecn_stats().ecn_congestion_events >= 1U);
  APPARCH_CHECK_EQ(server.ecn_stats().ce_acked, std::uint64_t(0U));
}

APPARCH_TEST_CASE("QuicTlsSession packet coalescing respects max_datagram_size") {
  if (!quic_tls_available()) return;
  for (std::size_t limit : {1200U, 2400U}) {
    auto copts = make_client_options();
    auto sopts = make_server_options();
    copts.coalesce_packets = true;
    sopts.coalesce_packets = true;
    copts.max_datagram_size = limit;
    sopts.max_datagram_size = limit;
    auto cr = QuicTlsSession::create(copts);
    auto sr = QuicTlsSession::create(sopts);
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client = std::move(cr).take();
    auto server = std::move(sr).take();
    std::size_t coalesced = 0U;
    std::size_t largest = 0U;
    APPARCH_CHECK(pump_handshake(client, server, 1000,
                                 QuicEcnCodepoint::kNotEct,
                                 QuicEcnCodepoint::kNotEct, &coalesced,
                                 &largest));
    // A single Initial/Handshake packet can slightly exceed a 1200-byte budget;
    // coalescing must never combine packets beyond the configured limit.
    APPARCH_CHECK(largest <= (limit == 1200U ? 1300U : limit));
    if (limit == 2400U) APPARCH_CHECK(coalesced > 0U);
  }
}

APPARCH_TEST_CASE(
    "QuicTlsSession RFC 9000 connection migration, path validation and CID renewal") {
  if (!quic_tls_available()) return;

  auto cr = QuicTlsSession::create(make_client_options());
  auto sr = QuicTlsSession::create(make_server_options());
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();

  // Migration requires an established 1-RTT session.
  APPARCH_CHECK(!client.migrate_to("whatever").ok());
  APPARCH_CHECK(!client.on_peer_address_change().ok());
  APPARCH_CHECK(!client.rebinding_detected());
  APPARCH_CHECK(!client.path_validated());

  APPARCH_CHECK(pump_handshake(client, server, 1000));
  APPARCH_CHECK(client.connected() && server.connected());
  APPARCH_CHECK(!client.path_validated());
  APPARCH_CHECK(!client.rebinding_detected());

  // Server proactively issued a spare local CID; client learned it through
  // NEW_CONNECTION_ID so it has a fresh DCID for active migration.
  auto peer_ids = client.peer_connection_ids();
  auto local_ids = server.local_connection_ids();
  APPARCH_CHECK_EQ(peer_ids.size(), std::size_t(2U));
  APPARCH_CHECK_EQ(local_ids.size(), std::size_t(2U));
  if (peer_ids.size() < 2U || local_ids.size() < 2U) return;
  const std::string spare = peer_ids[1];
  APPARCH_CHECK(spare != client.current_dcid());

  bool ok = true;
  std::vector<std::string> to_server;
  std::vector<std::string> to_client;

  // Client actively migrates to the spare DCID and validates the new path.
  auto mig = client.migrate_to(spare);
  APPARCH_CHECK(mig.ok());
  if (!mig.ok()) return;
  APPARCH_CHECK_EQ(client.current_dcid(), spare);
  APPARCH_CHECK(!client.path_validated());
  to_server = std::move(mig).take();
  deliver_all(server, to_server, 1200, &to_client, &ok);
  APPARCH_CHECK(ok);
  deliver_all(client, to_client, 1205, &to_server, &ok);
  APPARCH_CHECK(ok);
  APPARCH_CHECK(client.path_validated());

  // 1-RTT STREAM data continues over the migrated DCID.
  auto sent = client.send_stream(0U, "after-migration", true, 1210);
  APPARCH_CHECK(sent.ok());
  if (!sent.ok()) return;
  deliver_all(server, sent.value(), 1215, &to_client, &ok);
  APPARCH_CHECK(ok);
  auto got = server.read_stream(0U);
  APPARCH_CHECK(got.ok());
  APPARCH_CHECK_EQ(got.value().data, std::string("after-migration"));

  // NAT rebinding: server observes packets from a new peer address with the
  // same DCID and emits a PATH_CHALLENGE (RFC 9000 section 9.2).
  auto rebinding = server.on_peer_address_change();
  APPARCH_CHECK(rebinding.ok());
  APPARCH_CHECK(rebinding.value().has_value());
  APPARCH_CHECK(server.rebinding_detected());
  APPARCH_CHECK(!server.path_validated());
  auto duplicate = server.on_peer_address_change();
  APPARCH_CHECK(duplicate.ok());
  APPARCH_CHECK(!duplicate.value().has_value());
  deliver_all(client, {*rebinding.value()}, 1225, &to_server, &ok);
  APPARCH_CHECK(ok);
  deliver_all(server, to_server, 1230, &to_client, &ok);
  APPARCH_CHECK(ok);
  APPARCH_CHECK(server.path_validated());

  // CID rotation at the TLS layer: client switches to another valid peer CID,
  // retires the previous DCID and receives a replacement CID from the server.
  auto rotated = client.rotate_peer_dcid();
  APPARCH_CHECK(rotated.ok());
  if (!rotated.ok()) return;
  APPARCH_CHECK(client.current_dcid() != spare);
  std::vector<std::string> client_out;
  deliver_all(server, rotated.value(), 1240, &to_client, &ok);
  APPARCH_CHECK(ok);
  deliver_all(client, to_client, 1245, &client_out, &ok);
  APPARCH_CHECK(ok);
  deliver_all(server, client_out, 1250, &to_client, &ok);
  APPARCH_CHECK(ok);
  APPARCH_CHECK_EQ(client.peer_connection_ids().size(), std::size_t(2U));

  // Client issues a fresh local CID so the server can migrate in reverse.
  const std::string client_spare = "CliSpare01";
  auto issued = client.issue_connection_id(
      client_spare, std::string(16U, 'k'));
  APPARCH_CHECK(issued.ok());
  if (!issued.ok()) return;
  deliver_all(server, issued.value(), 1260, &to_client, &ok);
  APPARCH_CHECK(ok);
  bool has_client_spare = false;
  for (const auto& id : server.peer_connection_ids()) {
    if (id == client_spare) has_client_spare = true;
  }
  APPARCH_CHECK(has_client_spare);

  auto srv_mig = server.migrate_to(client_spare);
  APPARCH_CHECK(srv_mig.ok());
  if (!srv_mig.ok()) return;
  APPARCH_CHECK_EQ(server.current_dcid(), client_spare);
  deliver_all(client, srv_mig.value(), 1270, &to_server, &ok);
  APPARCH_CHECK(ok);
  deliver_all(server, to_server, 1275, &to_client, &ok);
  APPARCH_CHECK(ok);
  APPARCH_CHECK(server.path_validated());
}

APPARCH_TEST_CASE(
    "QuicTlsSession CID frame loss recovery and PATH_CHALLENGE retry") {
  if (!quic_tls_available()) return;
  auto cr = QuicTlsSession::create(make_client_options());
  auto sr = QuicTlsSession::create(make_server_options());
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();
  APPARCH_CHECK(pump_handshake(client, server, 1000));
  APPARCH_CHECK(client.connected() && server.connected());

  const std::int64_t cpto =
      std::max<std::int64_t>(1, client.congestion_stats().pto_ms);
  const std::int64_t spto =
      std::max<std::int64_t>(1, server.congestion_stats().pto_ms);
  bool ok = true;
  std::vector<std::string> to_client;
  std::vector<std::string> to_server;

  // The NEW_CONNECTION_ID packet is lost; server recovers it on PTO.
  // Retire seq 0 (initial SCID) via Retire Prior To so the client CID pool
  // stays within active_connection_id_limit (default 2).
  auto issued = server.issue_connection_id(
      "TlsLossSpare1", std::string(16U, 'z'), 1U, 1200);
  APPARCH_CHECK(issued.ok());
  if (!issued.ok()) return;
  APPARCH_CHECK(server.pending_cid_frames() >= 1U);
  auto early = server.retransmit(1200 + spto - 1);
  APPARCH_CHECK(early.ok());
  if (early.ok()) APPARCH_CHECK(early.value().empty());
  auto recovered = server.retransmit(1200 + spto);
  APPARCH_CHECK(recovered.ok());
  if (!recovered.ok() || recovered.value().empty()) return;
  deliver_all(client, recovered.value(), 1210, &to_server, &ok);
  APPARCH_CHECK(ok);
  bool has_spare = false;
  for (const auto& id : client.peer_connection_ids()) {
    if (id == "TlsLossSpare1") has_spare = true;
  }
  APPARCH_CHECK(has_spare);
  deliver_all(server, to_server, 1215, &to_client, &ok);
  APPARCH_CHECK(ok);
  APPARCH_CHECK_EQ(server.pending_cid_frames(), std::size_t(0U));

  // Migration challenge and its PATH_RESPONSE are lost; PTO backoff re-sends
  // the same challenge until validation succeeds.
  auto mig = client.migrate_to("TlsLossSpare1", 1400);
  APPARCH_CHECK(mig.ok());
  if (!mig.ok()) return;
  APPARCH_CHECK_EQ(client.current_dcid(), std::string("TlsLossSpare1"));
  APPARCH_CHECK_EQ(client.path_challenge_retries(), 0);
  auto chal1 = client.retransmit(1400 + cpto);
  APPARCH_CHECK(chal1.ok());
  if (!chal1.ok() || chal1.value().empty()) return;
  APPARCH_CHECK_EQ(client.path_challenge_retries(), 1);
  deliver_all(server, chal1.value(), 1410, &to_client, &ok);
  APPARCH_CHECK(ok);
  // Drop the first PATH_RESPONSE; the next PTO backoff is 2 * cpto.
  auto chal2 = client.retransmit(1400 + cpto + 2 * cpto);
  APPARCH_CHECK(chal2.ok());
  if (!chal2.ok() || chal2.value().empty()) return;
  APPARCH_CHECK_EQ(client.path_challenge_retries(), 2);
  deliver_all(server, chal2.value(), 1420, &to_client, &ok);
  APPARCH_CHECK(ok);
  deliver_all(client, to_client, 1430, &to_server, &ok);
  APPARCH_CHECK(ok);
  APPARCH_CHECK(client.path_validated());
  APPARCH_CHECK_EQ(client.path_challenge_retries(), 0);

  auto sent = client.send_stream(0U, "tls-after-loss-recovery", true, 1440);
  APPARCH_CHECK(sent.ok());
  if (!sent.ok()) return;
  deliver_all(server, sent.value(), 1450, &to_client, &ok);
  APPARCH_CHECK(ok);
  auto got = server.read_stream(0U);
  APPARCH_CHECK(got.ok());
  APPARCH_CHECK_EQ(got.value().data, std::string("tls-after-loss-recovery"));
}

APPARCH_TEST_CASE(
    "QuicTlsSession Stateless Reset token advertisement, detection and response") {
  if (!quic_tls_available()) return;

  // Server derives its initial-SCID token from the shared static key and
  // advertises it in transport parameter 0x02; the client learns it.
  auto server_opts = make_server_options();
  server_opts.stateless_reset_key = "server-reset-secret";
  auto cr = QuicTlsSession::create(make_client_options());
  auto sr = QuicTlsSession::create(server_opts);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();
  const std::string expected_token =
      quic_derive_stateless_reset_token("server-reset-secret", "Sscid123");
  APPARCH_CHECK_EQ(server.local_stateless_reset_token(), expected_token);
  APPARCH_CHECK_EQ(server.local_stateless_reset_token().size(),
                   std::size_t(16U));
  APPARCH_CHECK(pump_handshake(client, server, 1000));
  APPARCH_CHECK(client.connected() && server.connected());
  auto peer_tp = client.peer_transport_parameters();
  APPARCH_CHECK(peer_tp.has_value());
  if (peer_tp.has_value()) {
    APPARCH_CHECK(peer_tp->stateless_reset_token.has_value());
    if (peer_tp->stateless_reset_token.has_value()) {
      APPARCH_CHECK_EQ(*peer_tp->stateless_reset_token, expected_token);
    }
  }
  APPARCH_CHECK(!client.stateless_reset_received());

  // A Stateless Reset matching the server token closes the client session
  // silently and suppresses any further output.
  auto reset = quic_encode_stateless_reset(expected_token, 40U);
  APPARCH_CHECK(reset.ok());
  if (!reset.ok()) return;
  auto r = client.receive(reset.value(), 1500);
  APPARCH_CHECK(r.ok());
  if (r.ok()) APPARCH_CHECK(r.value().empty());
  APPARCH_CHECK(client.stateless_reset_received());
  APPARCH_CHECK(client.closed());
  APPARCH_CHECK(client.peer_closed());
  auto retx = client.retransmit(1510);
  APPARCH_CHECK(!retx.ok());
  auto sent = client.send_stream(0U, "after-reset", true, 1520);
  APPARCH_CHECK(!sent.ok());

  // The server answers a long enough short-header trigger with a smaller
  // reset packet carrying its local token; short triggers get nothing.
  std::string trigger(48U, 'z');
  trigger[0] = 0x40;
  auto reply = server.stateless_reset_for(trigger);
  APPARCH_CHECK(reply.ok());
  APPARCH_CHECK(reply.value().has_value());
  if (reply.ok() && reply.value().has_value()) {
    APPARCH_CHECK_EQ(reply.value()->size(), std::size_t(47U));
    APPARCH_CHECK(quic_is_stateless_reset(*reply.value(), expected_token));
  }
  std::string tiny(21U, 'z');
  tiny[0] = 0x40;
  auto none = server.stateless_reset_for(tiny);
  APPARCH_CHECK(none.ok());
  APPARCH_CHECK(!none.value().has_value());

  // A reset carrying an unknown token is rejected as an undecryptable packet.
  auto cr2 = QuicTlsSession::create(make_client_options());
  auto sr2 = QuicTlsSession::create(make_server_options());
  APPARCH_CHECK(cr2.ok() && sr2.ok());
  if (!cr2.ok() || !sr2.ok()) return;
  auto client2 = std::move(cr2).take();
  auto server2 = std::move(sr2).take();
  APPARCH_CHECK(pump_handshake(client2, server2, 2000));
  auto bogus = quic_encode_stateless_reset(std::string(16U, 'B'), 40U);
  APPARCH_CHECK(bogus.ok());
  if (bogus.ok()) {
    auto bad = client2.receive(bogus.value(), 2500);
    APPARCH_CHECK(!bad.ok());
    APPARCH_CHECK(!client2.stateless_reset_received());
    APPARCH_CHECK(!client2.closed());
  }

  // Explicit token override and client TP sanitisation (clients must not send
  // the server-only 0x02 parameter).
  auto server_opts3 = make_server_options();
  server_opts3.stateless_reset_token = std::string(16U, 'T');
  auto client_opts3 = make_client_options();
  client_opts3.transport_parameters.stateless_reset_token =
      std::string(16U, 'C');
  auto cr3 = QuicTlsSession::create(client_opts3);
  auto sr3 = QuicTlsSession::create(server_opts3);
  APPARCH_CHECK(cr3.ok() && sr3.ok());
  if (!cr3.ok() || !sr3.ok()) return;
  auto client3 = std::move(cr3).take();
  auto server3 = std::move(sr3).take();
  APPARCH_CHECK_EQ(server3.local_stateless_reset_token(),
                   std::string(16U, 'T'));
  APPARCH_CHECK_EQ(client3.local_stateless_reset_token().size(),
                   std::size_t(16U));
  APPARCH_CHECK(pump_handshake(client3, server3, 3000));
  auto srv_tp = server3.peer_transport_parameters();
  APPARCH_CHECK(srv_tp.has_value());
  if (srv_tp.has_value()) {
    APPARCH_CHECK(!srv_tp->stateless_reset_token.has_value());
  }
  auto cli_tp = client3.peer_transport_parameters();
  APPARCH_CHECK(cli_tp.has_value());
  if (cli_tp.has_value()) {
    APPARCH_CHECK(cli_tp->stateless_reset_token.has_value());
    if (cli_tp->stateless_reset_token.has_value()) {
      APPARCH_CHECK_EQ(*cli_tp->stateless_reset_token, std::string(16U, 'T'));
    }
  }
  auto bad_opts = make_server_options();
  bad_opts.stateless_reset_token = std::string(15U, 'x');
  APPARCH_CHECK(!QuicTlsSession::create(bad_opts).ok());
}

APPARCH_TEST_CASE("QuicTlsSession RESET_STREAM and STOP_SENDING end-to-end") {
  if (!quic_tls_available()) return;
  auto cr = QuicTlsSession::create(make_client_options());
  auto sr = QuicTlsSession::create(make_server_options());
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();
  APPARCH_CHECK(pump_handshake(client, server, 1000));
  APPARCH_CHECK(client.connected() && server.connected());

  // Direction validation on 1-RTT: uni 2 is client send-only, uni 3 recv-only.
  APPARCH_CHECK(!client.reset_stream(3U, 0U, 0U, 2000).ok());
  APPARCH_CHECK(!client.stop_sending(2U, 0U, 2000).ok());

  std::int64_t now = 2000;
  auto exchange = [&](const std::vector<std::string>& to_server,
                      const std::vector<std::string>& to_client,
                      std::vector<std::string>* out_to_server,
                      std::vector<std::string>* out_to_client) {
    bool ok = true;
    deliver_all(client, to_client, now, out_to_server, &ok);
    deliver_all(server, to_server, now, out_to_client, &ok);
    return ok;
  };

  // Client sends partial data on stream 0, server asks it to stop sending.
  auto send0 = client.send_stream(0U, "prefix", false, now);
  APPARCH_CHECK(send0.ok());
  auto stop0 = server.stop_sending(0U, 123U, now + 5);
  APPARCH_CHECK(stop0.ok());
  std::vector<std::string> to_server = std::move(send0).take();
  std::vector<std::string> to_client = std::move(stop0).take();
  for (int round = 0; round < 8; ++round) {
    now += 10;
    std::vector<std::string> next_to_server;
    std::vector<std::string> next_to_client;
    APPARCH_CHECK(exchange(to_server, to_client, &next_to_server,
                           &next_to_client));
    auto ca = client.take_aux_datagrams();
    auto sa = server.take_aux_datagrams();
    APPARCH_CHECK(ca.ok() && sa.ok());
    if (ca.ok()) {
      for (auto& p : ca.value()) next_to_server.push_back(std::move(p));
    }
    if (sa.ok()) {
      for (auto& p : sa.value()) next_to_client.push_back(std::move(p));
    }
    to_server = std::move(next_to_server);
    to_client = std::move(next_to_client);
    if (client.stream_reset_sent(0U) && server.stream_reset_received(0U)) {
      break;
    }
  }
  APPARCH_CHECK(client.stop_sending_received(0U));
  APPARCH_CHECK_EQ(client.stop_sending_error_code(0U), std::uint64_t(123U));
  APPARCH_CHECK(client.stream_reset_sent(0U));
  APPARCH_CHECK(server.stream_reset_received(0U));
  APPARCH_CHECK_EQ(server.stream_reset_error_code(0U), std::uint64_t(123U));
  auto got0 = server.read_stream(0U);
  APPARCH_CHECK(got0.ok());
  APPARCH_CHECK_EQ(got0.value().data, std::string("prefix"));
  APPARCH_CHECK(got0.value().reset);
  APPARCH_CHECK_EQ(got0.value().reset_error_code, std::uint64_t(123U));

  // Client aborts stream 4 with a RESET_STREAM whose final size exceeds the
  // bytes sent; server observes the partial data plus the abort reason.
  auto send4 = client.send_stream(4U, "ab", false, now + 50);
  APPARCH_CHECK(send4.ok());
  auto reset4 = client.reset_stream(4U, 55U, 5U, now + 55);
  APPARCH_CHECK(reset4.ok());
  std::vector<std::string> to_server4 = std::move(to_server);
  for (auto& p : send4.value()) to_server4.push_back(std::move(p));
  for (auto& p : reset4.value()) to_server4.push_back(std::move(p));
  std::vector<std::string> to_client4 = std::move(to_client);
  for (int round = 0; round < 8; ++round) {
    now += 10;
    std::vector<std::string> next_to_server;
    std::vector<std::string> next_to_client;
    APPARCH_CHECK(exchange(to_server4, to_client4, &next_to_server,
                           &next_to_client));
    to_server4 = std::move(next_to_server);
    to_client4 = std::move(next_to_client);
    if (server.stream_reset_received(4U)) break;
  }
  APPARCH_CHECK(server.stream_reset_received(4U));
  APPARCH_CHECK_EQ(server.stream_reset_error_code(4U), std::uint64_t(55U));
  auto got4 = server.read_stream(4U);
  APPARCH_CHECK(got4.ok());
  APPARCH_CHECK_EQ(got4.value().data, std::string("ab"));
  APPARCH_CHECK(got4.value().reset);
  APPARCH_CHECK_EQ(got4.value().reset_error_code, std::uint64_t(55U));

  // Once ACKs arrive, no unacknowledged RESET_STREAM / STOP_SENDING frames
  // remain and retransmission produces nothing for them.
  for (int round = 0; round < 8; ++round) {
    now += 10;
    std::vector<std::string> next_to_server;
    std::vector<std::string> next_to_client;
    APPARCH_CHECK(exchange(to_server4, to_client4, &next_to_server,
                           &next_to_client));
    auto ca = client.take_aux_datagrams();
    auto sa = server.take_aux_datagrams();
    APPARCH_CHECK(ca.ok() && sa.ok());
    if (ca.ok()) {
      for (auto& p : ca.value()) next_to_server.push_back(std::move(p));
    }
    if (sa.ok()) {
      for (auto& p : sa.value()) next_to_client.push_back(std::move(p));
    }
    to_server4 = std::move(next_to_server);
    to_client4 = std::move(next_to_client);
  }
  APPARCH_CHECK_EQ(client.pending_stream_control_frames(), std::size_t(0U));
  APPARCH_CHECK_EQ(server.pending_stream_control_frames(), std::size_t(0U));
}

APPARCH_TEST_CASE(
    "QuicTlsSession stream-count flow control and NEW_TOKEN address validation") {
  if (!quic_tls_available()) return;
  const std::string key = "h3-address-token-key-0123456789";
  auto server_opts = make_server_options();
  server_opts.address_token_key = key;
  server_opts.issue_new_token = true;
  server_opts.require_address_validation = true;
  server_opts.transport_parameters.initial_max_streams_bidi = 1U;
  server_opts.transport_parameters.initial_max_streams_uni = 1U;
  auto client_opts = make_client_options();
  const std::string initial_token = quic_generate_address_token(key, 1000);
  client_opts.initial_token = initial_token;

  auto cr = QuicTlsSession::create(client_opts);
  auto sr = QuicTlsSession::create(server_opts);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();
  // No Retry is needed when the Initial carries a valid NEW_TOKEN.
  APPARCH_CHECK(pump_handshake(client, server, 1000));
  APPARCH_CHECK(client.connected() && server.connected());
  APPARCH_CHECK(!client.retry_used());
  const std::string issued = server.issued_new_token();
  APPARCH_CHECK_EQ(issued.size(), std::size_t(40U));
  APPARCH_CHECK(quic_verify_address_token(key, issued, 2000));
  auto tokens = client.take_new_tokens();
  bool saw_issued = false;
  for (const auto& t : tokens) {
    if (t == issued) saw_issued = true;
  }
  APPARCH_CHECK(saw_issued);
  APPARCH_CHECK(client.take_new_tokens().empty());

  // Client TP allows 1 bidi stream; opening stream 4 triggers STREAMS_BLOCKED.
  APPARCH_CHECK(client.send_stream(0U, "first", true, 2000).ok());
  APPARCH_CHECK(!client.send_stream(4U, "blocked", true, 2010).ok());
  auto pump = [&](std::vector<std::string> to_server,
                  std::vector<std::string> to_client, std::int64_t now) {
    for (int i = 0; i < 8; ++i) {
      bool ok = true;
      std::vector<std::string> next_to_server;
      std::vector<std::string> next_to_client;
      deliver_all(client, to_client, now, &next_to_server, &ok);
      deliver_all(server, to_server, now, &next_to_client, &ok);
      APPARCH_CHECK(ok);
      auto ca = client.take_aux_datagrams();
      auto sa = server.take_aux_datagrams();
      if (ca.ok()) {
        for (auto& p : ca.value()) next_to_server.push_back(std::move(p));
      }
      if (sa.ok()) {
        for (auto& p : sa.value()) next_to_client.push_back(std::move(p));
      }
      to_server = std::move(next_to_server);
      to_client = std::move(next_to_client);
      if (to_server.empty() && to_client.empty()) break;
      now += 5;
    }
  };
  pump({}, {}, 2015);  // flush the queued STREAMS_BLOCKED frame
  APPARCH_CHECK(server.flow_stats().streams_blocked_received >= 1U);
  auto raised = server.increase_max_streams(2U, 1U, 2020);
  APPARCH_CHECK(raised.ok());
  pump({}, std::move(raised).take(), 2025);
  APPARCH_CHECK(client.send_stream(4U, "second", true, 2040).ok());

  // A second client reuses the NEW_TOKEN on another server with the same key.
  auto server2_opts = make_server_options();
  server2_opts.address_token_key = key;
  server2_opts.require_address_validation = true;
  auto cr2 = QuicTlsSession::create(client_opts);
  auto sr2 = QuicTlsSession::create(server2_opts);
  APPARCH_CHECK(cr2.ok() && sr2.ok());
  if (!cr2.ok() || !sr2.ok()) return;
  auto client2 = std::move(cr2).take();
  auto server2 = std::move(sr2).take();
  APPARCH_CHECK(pump_handshake(client2, server2, 3000));
  APPARCH_CHECK(client2.connected() && server2.connected());
  APPARCH_CHECK(!client2.retry_used());

  // An invalid token is rejected with INVALID_TOKEN per RFC 9000 section 8.1.2.
  auto bad_opts = make_client_options();
  bad_opts.initial_token = std::string(40U, 'X');
  auto bad_cr = QuicTlsSession::create(bad_opts);
  auto bad_sr = QuicTlsSession::create(server2_opts);
  APPARCH_CHECK(bad_cr.ok() && bad_sr.ok());
  if (!bad_cr.ok() || !bad_sr.ok()) return;
  auto bad_client = std::move(bad_cr).take();
  auto bad_server = std::move(bad_sr).take();
  auto bad_start = bad_client.start(4000);
  APPARCH_CHECK(bad_start.ok());
  if (!bad_start.ok()) return;
  // RFC 9000 section 8.1.2: the server answers the first Initial with an
  // INVALID_TOKEN close and discards any remaining Initial packets from the
  // same datagram (a large ClientHello may span multiple Initial packets).
  std::vector<std::string> to_client;
  for (const auto& pkt : bad_start.value()) {
    if (bad_server.closed()) break;
    auto r = bad_server.receive(pkt, 4005);
    if (!r.ok()) {
      std::fprintf(stderr, "INVALID_TOKEN receive failed: %s\n",
                   r.error().message.c_str());
      return;
    }
    for (auto& p : r.value()) to_client.push_back(std::move(p));
  }
  APPARCH_CHECK(!to_client.empty());
  APPARCH_CHECK(bad_server.closed());
}

APPARCH_TEST_CASE(
    "QuicTlsSession HANDSHAKE_DONE confirmation and ACK delay parameters") {
  if (!quic_tls_available()) return;
  auto client_opts = make_client_options();
  auto server_opts = make_server_options();
  client_opts.transport_parameters.ack_delay_exponent = 5U;
  client_opts.transport_parameters.max_ack_delay_ms = 40U;
  server_opts.transport_parameters.ack_delay_exponent = 4U;
  server_opts.transport_parameters.max_ack_delay_ms = 30U;
  auto cr = QuicTlsSession::create(client_opts);
  auto sr = QuicTlsSession::create(server_opts);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();
  APPARCH_CHECK(pump_handshake(client, server, 1000));
  APPARCH_CHECK(client.connected() && server.connected());

  // RFC 9000 section 19.20 / RFC 9001 section 4.1.1: the server sends
  // HANDSHAKE_DONE once its handshake is confirmed; the client processes it
  // and discards its Handshake keys.
  APPARCH_CHECK(server.handshake_done_sent());
  APPARCH_CHECK(client.handshake_done_received());
  APPARCH_CHECK(client.handshake_keys_discarded());
  APPARCH_CHECK(!client.handshake_done_sent());
  APPARCH_CHECK(!server.handshake_done_received());

  // Peer ACK Delay transport parameters are exchanged and wired into 1-RTT.
  auto c_peer = client.peer_transport_parameters();
  auto s_peer = server.peer_transport_parameters();
  APPARCH_CHECK(c_peer.has_value() && s_peer.has_value());
  if (c_peer.has_value() && s_peer.has_value()) {
    APPARCH_CHECK_EQ(c_peer->ack_delay_exponent, 4U);
    APPARCH_CHECK_EQ(c_peer->max_ack_delay_ms, 30U);
    APPARCH_CHECK_EQ(s_peer->ack_delay_exponent, 5U);
    APPARCH_CHECK_EQ(s_peer->max_ack_delay_ms, 40U);
  }
  const auto c_stats = client.congestion_stats();
  const auto s_stats = server.congestion_stats();
  APPARCH_CHECK_EQ(c_stats.peer_ack_delay_exponent, std::uint8_t(4U));
  APPARCH_CHECK_EQ(c_stats.peer_max_ack_delay_ms, 30U);
  APPARCH_CHECK_EQ(s_stats.peer_ack_delay_exponent, std::uint8_t(5U));
  APPARCH_CHECK_EQ(s_stats.peer_max_ack_delay_ms, 40U);

  // 1-RTT application data continues to flow after Handshake keys are dropped.
  auto sent = client.send_stream(0U, "after-handshake-done", true, 3000);
  APPARCH_CHECK(sent.ok());
  if (!sent.ok()) return;
  std::vector<std::string> to_server = sent.value();
  std::vector<std::string> to_client;
  bool ok = true;
  for (int round = 0; round < 8; ++round) {
    std::vector<std::string> next_to_client;
    std::vector<std::string> next_to_server;
    deliver_all(server, to_server, 3010 + round * 5, &next_to_client, &ok);
    deliver_all(client, to_client, 3010 + round * 5, &next_to_server, &ok);
    APPARCH_CHECK(ok);
    to_client = std::move(next_to_client);
    to_server = std::move(next_to_server);
    if (server.inbound_streams().empty() == false) break;
  }
  APPARCH_CHECK(!server.inbound_streams().empty());
  auto got = server.read_stream(0U);
  APPARCH_CHECK(got.ok());
  if (got.ok()) {
    APPARCH_CHECK_EQ(got.value().data, std::string("after-handshake-done"));
    APPARCH_CHECK(got.value().fin);
  }
}

APPARCH_TEST_CASE(
    "QuicTlsSession RFC 9002 Initial/Handshake RTT, loss thresholds and PTO") {
  if (!quic_tls_available()) return;

  // 1) Each handshake packet number space samples its own RTT and PTO.
  {
    auto cr = QuicTlsSession::create(make_client_options());
    auto sr = QuicTlsSession::create(make_server_options());
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    APPARCH_CHECK(pump_handshake(cr.value(), sr.value(), 1000));
    const auto cs = cr.value().handshake_loss_stats();
    const auto ss = sr.value().handshake_loss_stats();
    APPARCH_CHECK(cs.initial_smoothed_rtt_ms > 0);
    APPARCH_CHECK(cs.handshake_smoothed_rtt_ms > 0);
    APPARCH_CHECK(cs.initial_min_rtt_ms <= cs.initial_smoothed_rtt_ms);
    APPARCH_CHECK(cs.handshake_min_rtt_ms <= cs.handshake_smoothed_rtt_ms);
    APPARCH_CHECK(cs.initial_pto_ms >= cs.initial_smoothed_rtt_ms);
    APPARCH_CHECK(cs.handshake_pto_ms >= cs.handshake_smoothed_rtt_ms);
    APPARCH_CHECK(ss.initial_smoothed_rtt_ms > 0);
    APPARCH_CHECK(ss.handshake_smoothed_rtt_ms > 0);
    APPARCH_CHECK_EQ(cs.initial_pto_probes, 0U);
    APPARCH_CHECK_EQ(cs.handshake_pto_probes, 0U);
  }

  // 2) Packet-threshold loss retransmits on ACK before any PTO expires, and
  // PTO probes follow exponential backoff once the timer does expire.
  {
    auto co = make_client_options();
    auto so = make_server_options();
    co.max_packet_payload = 128U;  // split ClientHello into >= 3 Initial packets
    so.max_packet_payload = 128U;
    co.initial_pto_ms = 10000;     // no PTO during the loss-threshold phase
    so.initial_pto_ms = 10000;
    auto cr = QuicTlsSession::create(co);
    auto sr = QuicTlsSession::create(so);
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto& client = cr.value();
    auto& server = sr.value();

    auto start = client.start(1000);
    APPARCH_CHECK(start.ok());
    if (!start.ok() || start.value().size() < 3U) return;
    std::vector<std::string> to_server;
    for (std::size_t i = 1U; i < start.value().size(); ++i) {
      to_server.push_back(start.value()[i]);
    }
    std::vector<std::string> to_client;
    bool ok = true;
    deliver_all(server, to_server, 1005, &to_client, &ok);
    APPARCH_CHECK(ok);
    deliver_all(client, to_client, 1010, &to_server, &ok);
    APPARCH_CHECK(ok);
    const auto fast = client.handshake_loss_stats();
    APPARCH_CHECK(fast.initial_lost_packets > 0U);
    APPARCH_CHECK_EQ(fast.initial_pto_probes, 0U);
    APPARCH_CHECK(!to_server.empty());

    // Now drive PTO with a short interval using the still-unacked flight.
    co.initial_pto_ms = 200;
    auto cr2 = QuicTlsSession::create(co);
    auto sr2 = QuicTlsSession::create(so);
    APPARCH_CHECK(cr2.ok() && sr2.ok());
    if (!cr2.ok() || !sr2.ok()) return;
    auto& c2 = cr2.value();
    auto& s2 = sr2.value();
    auto start2 = c2.start(2000);
    APPARCH_CHECK(start2.ok());
    if (!start2.ok() || start2.value().size() < 3U) return;
    std::vector<std::string> q2s;
    for (std::size_t i = 1U; i < start2.value().size(); ++i) {
      q2s.push_back(start2.value()[i]);
    }
    std::vector<std::string> q2c;
    deliver_all(s2, q2s, 2005, &q2c, &ok);
    deliver_all(c2, q2c, 2010, &q2s, &ok);
    APPARCH_CHECK(ok);
    const std::int64_t pto = c2.handshake_loss_stats().initial_pto_ms;
    APPARCH_CHECK(pto > 0);
    APPARCH_CHECK_EQ(c2.handshake_loss_stats().initial_pto_probes, 0U);
    auto p1 = c2.retransmit(2020 + pto);
    APPARCH_CHECK(p1.ok());
    APPARCH_CHECK_EQ(c2.handshake_loss_stats().initial_pto_probes, 1U);
    auto p2 = c2.retransmit(2020 + 3 * pto - 1);
    APPARCH_CHECK(p2.ok());
    APPARCH_CHECK_EQ(c2.handshake_loss_stats().initial_pto_probes, 1U);
    auto p3 = c2.retransmit(2020 + 3 * pto);
    APPARCH_CHECK(p3.ok());
    // PTO probes must still fire even when cwnd restricts loss recovery.
    const auto pcc = c2.handshake_congestion_stats();
    APPARCH_CHECK(pcc.initial_cwnd_bytes >= 2400U);
    APPARCH_CHECK_EQ(c2.handshake_loss_stats().initial_pto_probes, 2U);

    // Finish the interrupted handshake through retransmissions.
    auto recover = client.retransmit(1020);
    APPARCH_CHECK(recover.ok());
    if (recover.ok()) {
      for (auto& p : recover.value()) to_server.push_back(std::move(p));
    }
    std::int64_t now = 1030;
    for (int round = 0; round < 80 && !(client.connected() && server.connected());
         ++round) {
      now += 100;
      std::vector<std::string> next_c2s;
      std::vector<std::string> next_s2c;
      deliver_all(server, to_server, now, &next_s2c, &ok);
      deliver_all(client, to_client, now, &next_c2s, &ok);
      APPARCH_CHECK(ok);
      to_server = std::move(next_c2s);
      to_client = std::move(next_s2c);
      auto crx = client.retransmit(now);
      auto srx = server.retransmit(now);
      if (crx.ok()) for (auto& p : crx.value()) to_server.push_back(std::move(p));
      if (srx.ok()) for (auto& p : srx.value()) to_client.push_back(std::move(p));
      if (to_server.empty() && to_client.empty()) {
        auto ca = client.receive({}, now);
        auto sa = server.receive({}, now);
        if (ca.ok()) for (auto& p : ca.value()) to_server.push_back(std::move(p));
        if (sa.ok()) for (auto& p : sa.value()) to_client.push_back(std::move(p));
      }
    }
    APPARCH_CHECK(client.connected() && server.connected());
  }
}

APPARCH_TEST_CASE(
    "QuicTlsSession RFC 9002 handshake space cwnd, pacing and options") {
  if (!quic_tls_available()) return;

  // 1) Initial and Handshake each start at 10 * 1200 and report pacing rate.
  {
    auto cr = QuicTlsSession::create(make_client_options());
    auto sr = QuicTlsSession::create(make_server_options());
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    APPARCH_CHECK(pump_handshake(cr.value(), sr.value(), 1000));
    const auto cs = cr.value().handshake_congestion_stats();
    const auto ss = sr.value().handshake_congestion_stats();
    APPARCH_CHECK(cs.initial_cwnd_bytes >= 12000U);
    APPARCH_CHECK(cs.handshake_cwnd_bytes >= 12000U);
    APPARCH_CHECK(cs.initial_pacing_rate_bytes_per_sec > 0U);
    APPARCH_CHECK(cs.handshake_pacing_rate_bytes_per_sec > 0U);
    APPARCH_CHECK_EQ(cs.initial_congestion_events, 0U);
    APPARCH_CHECK_EQ(cs.handshake_congestion_events, 0U);
    APPARCH_CHECK(cs.initial_bytes_in_flight <= cs.initial_cwnd_bytes);
    APPARCH_CHECK(cs.handshake_bytes_in_flight <= cs.handshake_cwnd_bytes);
    APPARCH_CHECK(ss.initial_cwnd_bytes >= 12000U);
    APPARCH_CHECK(ss.handshake_cwnd_bytes >= 12000U);
  }

  // 2) Both controls can be disabled without breaking the handshake.
  {
    auto co = make_client_options();
    auto so = make_server_options();
    co.enable_handshake_congestion_control = false;
    co.enable_handshake_pacing = false;
    so.enable_handshake_congestion_control = false;
    so.enable_handshake_pacing = false;
    auto cr = QuicTlsSession::create(co);
    auto sr = QuicTlsSession::create(so);
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    APPARCH_CHECK(pump_handshake(cr.value(), sr.value(), 1000));
    const auto cs = cr.value().handshake_congestion_stats();
    APPARCH_CHECK_EQ(cs.initial_bytes_in_flight, 0U);
    APPARCH_CHECK_EQ(cs.initial_cwnd_limited_packets, 0U);
    APPARCH_CHECK_EQ(cs.initial_pacing_limited_packets, 0U);
  }
}

APPARCH_TEST_CASE(
    "QuicTlsSession RFC 9002 handshake pacing rate tracks cwnd and slow start") {
  if (!quic_tls_available()) return;

  for (const bool pacing : {true, false}) {
    auto co = make_client_options();
    auto so = make_server_options();
    co.ecn_enabled = true;
    so.ecn_enabled = true;
    co.enable_handshake_pacing = pacing;
    so.enable_handshake_pacing = pacing;
    auto cr = QuicTlsSession::create(co);
    auto sr = QuicTlsSession::create(so);
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto& client = cr.value();
    auto& server = sr.value();
    bool ok = true;
    auto start = client.start(1000);
    APPARCH_CHECK(start.ok());
    if (!start.ok()) return;
    std::vector<std::string> to_server = std::move(start).take();
    std::vector<std::string> to_client;
    deliver_all(server, to_server, 1005, &to_client, &ok,
                QuicEcnCodepoint::kCe);
    APPARCH_CHECK(ok);
    deliver_all(client, to_client, 1010, &to_server, &ok);
    APPARCH_CHECK(ok);
    const auto after = client.handshake_congestion_stats();
    const auto rtt = std::max<std::int64_t>(
        1, client.handshake_loss_stats().initial_smoothed_rtt_ms);
    APPARCH_CHECK(after.initial_congestion_events > 0U);
    APPARCH_CHECK(after.initial_cwnd_bytes < 12000U);
    APPARCH_CHECK(after.initial_cwnd_bytes >= 2400U);
    APPARCH_CHECK_EQ(
        after.initial_pacing_rate_bytes_per_sec,
        after.initial_cwnd_bytes * 1000ULL /
            static_cast<unsigned long long>(rtt));
    APPARCH_CHECK_EQ(after.initial_pacing_limited_packets, 0U);

    // Drive remaining flight to completion under the reduced window.
    std::int64_t now = 1010;
    for (int step = 0;
         step < 80 && !(client.connected() && server.connected()); ++step) {
      now += 5;
      std::vector<std::string> next_c2s;
      std::vector<std::string> next_s2c;
      deliver_all(server, to_server, now, &next_s2c, &ok);
      deliver_all(client, to_client, now, &next_c2s, &ok);
      APPARCH_CHECK(ok);
      if (!ok) return;
      to_server = std::move(next_c2s);
      to_client = std::move(next_s2c);
      auto crx = client.retransmit(now);
      auto srx = server.retransmit(now);
      if (crx.ok()) for (auto& p : crx.value()) to_server.push_back(std::move(p));
      if (srx.ok()) for (auto& p : srx.value()) to_client.push_back(std::move(p));
    }
    APPARCH_CHECK(client.connected() && server.connected());
    const auto done = client.handshake_congestion_stats();
    APPARCH_CHECK(done.initial_cwnd_bytes >= after.initial_cwnd_bytes);
    APPARCH_CHECK(done.initial_cwnd_bytes >= 2400U);
    APPARCH_CHECK(done.initial_pacing_rate_bytes_per_sec > 0U);
    APPARCH_CHECK_EQ(done.initial_pacing_limited_packets, 0U);
  }
}

APPARCH_TEST_CASE(
    "QuicTlsSession RFC 9002 handshake loss and ECN CE reduce cwnd") {
  if (!quic_tls_available()) return;

  // 1) Packet/time-threshold loss halves the Initial congestion window.
  {
    auto co = make_client_options();
    auto so = make_server_options();
    co.max_packet_payload = 128U;
    so.max_packet_payload = 128U;
    co.initial_pto_ms = 10000;
    so.initial_pto_ms = 10000;
    auto cr = QuicTlsSession::create(co);
    auto sr = QuicTlsSession::create(so);
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto& client = cr.value();
    auto& server = sr.value();
    auto start = client.start(1000);
    APPARCH_CHECK(start.ok());
    if (!start.ok() || start.value().size() < 3U) return;
    std::vector<std::string> to_server;
    for (std::size_t i = 1U; i < start.value().size(); ++i) {
      to_server.push_back(start.value()[i]);
    }
    bool ok = true;
    std::vector<std::string> to_client;
    deliver_all(server, to_server, 1005, &to_client, &ok);
    APPARCH_CHECK(ok);
    std::vector<std::string> to_server_2;
    deliver_all(client, to_client, 1010, &to_server_2, &ok);
    APPARCH_CHECK(ok);
    // Drop the client's second Initial flight: RTT is known, so packet/time
    // thresholds declare loss and halve the Initial congestion window.
    auto detected = client.retransmit(1050);
    APPARCH_CHECK(detected.ok());
    const auto cs = client.handshake_congestion_stats();
    APPARCH_CHECK(cs.initial_congestion_events > 0U);
    APPARCH_CHECK(cs.initial_cwnd_bytes < 12000U);
    APPARCH_CHECK(cs.initial_cwnd_bytes >= 2400U);
    APPARCH_CHECK(cs.initial_in_recovery);
  }

  // 2) An ECN CE mark reported in ACK_ECN triggers a congestion event.
  {
    auto co = make_client_options();
    auto so = make_server_options();
    co.ecn_enabled = true;
    so.ecn_enabled = true;
    auto cr = QuicTlsSession::create(co);
    auto sr = QuicTlsSession::create(so);
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto& client = cr.value();
    auto& server = sr.value();
    auto start = client.start(1000);
    APPARCH_CHECK(start.ok());
    if (!start.ok()) return;
    std::vector<std::string> to_server = std::move(start).take();
    std::vector<std::string> to_client;
    bool ok = true;
    deliver_all(server, to_server, 1005, &to_client, &ok,
                QuicEcnCodepoint::kCe);
    APPARCH_CHECK(ok);
    deliver_all(client, to_client, 1010, &to_server, &ok);
    APPARCH_CHECK(ok);
    const auto cs = client.handshake_congestion_stats();
    APPARCH_CHECK(cs.initial_congestion_events > 0U);
    APPARCH_CHECK(cs.initial_cwnd_bytes < 12000U);
  }
}
