// HTTP/3 over TLS 1.3 QUIC streams tests. The in-memory external stream
// transport test and non-TLS stub check run on every backend; live encrypted
// HTTP/3 exchanges run whenever OpenSSL provides QuicTlsSession.

#include "support/test_helpers.hpp"
#include "support/tls_fixture.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/core/result.hpp"
#include "foundation/diagnostics/test.hpp"
#include "platform/http3.hpp"
#include "platform/http3_tls.hpp"
#include "platform/quic_tls.hpp"

namespace {

using apparch::foundation::ErrorCode;
using namespace apparch::platform;

constexpr std::uint32_t kInvalidArgumentCode =
    static_cast<std::uint32_t>(ErrorCode::kInvalidArgument);
constexpr std::uint32_t kNotConfiguredCode =
    static_cast<std::uint32_t>(ErrorCode::kNotConfigured);

QuicTlsOptions make_client_options(bool verify_peer) {
  QuicTlsOptions opts;
  opts.is_server = false;
  opts.dcid = "H3InitDc";
  opts.scid = "H3CliScid";
  opts.tls.verify_peer = verify_peer;
  opts.tls.ca_certificate_pem =
      verify_peer ? apparch::test_support::kTlsTestCertificate : std::string{};
  opts.tls.server_name = "localhost";
  opts.tls.alpn_protocols = {"h3"};
  opts.handshake_timeout_ms = 20000;
  opts.initial_pto_ms = 200;
  return opts;
}

QuicTlsOptions make_server_options() {
  QuicTlsOptions opts;
  opts.is_server = true;
  opts.scid = "H3SrvScid";
  opts.tls.verify_peer = false;
  opts.tls.certificate_pem = apparch::test_support::kTlsTestCertificate;
  opts.tls.private_key_pem = apparch::test_support::kTlsTestPrivateKey;
  opts.tls.alpn_protocols = {"h3"};
  opts.handshake_timeout_ms = 20000;
  opts.initial_pto_ms = 200;
  return opts;
}

std::string make_pattern(std::size_t size, std::uint32_t seed) {
  std::string out;
  out.reserve(size);
  std::uint32_t x = seed * 2654435761U + 12345U;
  for (std::size_t i = 0U; i < size; ++i) {
    x = x * 1664525U + 1013904223U;
    out.push_back(static_cast<char>((x >> 24U) & 0xFFU));
  }
  return out;
}

// In-memory reliable stream pipe emulating QuicConnection's stream reader
// semantics (chunked reads, FIN reported only with the final contiguous byte).
struct MemoryStreamEndpoint {
  struct RxStream {
    std::string bytes;
    std::size_t cursor = 0U;
    bool fin = false;
  };
  std::map<std::uint64_t, RxStream> rx;

  void deliver(std::uint64_t stream_id, std::string_view data, bool fin) {
    auto& s = rx[stream_id];
    s.bytes.append(data);
    s.fin = s.fin || fin;
  }

  std::vector<std::uint64_t> inbound() const {
    std::vector<std::uint64_t> ids;
    for (const auto& entry : rx) {
      if (entry.second.cursor < entry.second.bytes.size() ||
          (entry.second.fin && entry.second.cursor == entry.second.bytes.size())) {
        ids.push_back(entry.first);
      }
    }
    return ids;
  }

  apparch::foundation::Result<QuicStreamData> read(std::uint64_t stream_id) {
    auto it = rx.find(stream_id);
    if (it == rx.end()) {
      return apparch::foundation::Error(ErrorCode::kNotFound, "no stream");
    }
    auto& s = it->second;
    QuicStreamData out;
    out.stream_id = stream_id;
    const std::size_t remain = s.bytes.size() - s.cursor;
    const std::size_t n = remain < 2048U ? remain : 2048U;  // fragment deliveries
    out.data.assign(s.bytes.substr(s.cursor, n));
    s.cursor += n;
    out.fin = s.fin && s.cursor == s.bytes.size();
    if (s.fin && s.cursor == s.bytes.size()) rx.erase(it);
    return out;
  }
};

bool is_handshake_packet(const std::string& p) {
  if (p.empty()) return false;
  const auto first = static_cast<unsigned char>(p[0]);
  return (first & 0x80U) != 0U && ((first >> 4U) & 0x03U) == 2U;
}

bool is_short_header_packet(const std::string& p) {
  return !p.empty() && (static_cast<unsigned char>(p[0]) & 0x80U) == 0U;
}

// Takes `packets` by value so callers passing the same vector as input and
// output never invalidate iterators during push_back reallocation.
void deliver_into(Http3TlsClient& client, std::vector<std::string> packets,
                  std::int64_t now_ms, std::vector<std::string>* to_server) {
  for (const auto& p : packets) {
    auto r = client.receive(p, now_ms);
    APPARCH_CHECK(r.ok());
    if (!r.ok()) return;
    for (auto& q : r.value()) to_server->push_back(std::move(q));
  }
}

void deliver_into(Http3TlsServer& server, std::vector<std::string> packets,
                  std::int64_t now_ms, std::vector<std::string>* to_client) {
  for (const auto& p : packets) {
    auto r = server.receive(p, now_ms);
    APPARCH_CHECK(r.ok());
    if (!r.ok()) return;
    for (auto& q : r.value()) to_client->push_back(std::move(q));
  }
}

void exchange_once(Http3TlsClient& client, Http3TlsServer& server,
                   std::int64_t now, std::vector<std::string>& c2s,
                   std::vector<std::string>& s2c) {
  std::vector<std::string> reply_c2s;
  std::vector<std::string> reply_s2c;
  deliver_into(server, c2s, now, &reply_s2c);
  deliver_into(client, s2c, now, &reply_c2s);
  c2s = std::move(reply_c2s);
  s2c = std::move(reply_s2c);
}

}  // namespace

APPARCH_TEST_CASE("HTTP/3 external stream transport runs over in-memory streams") {
  Http3StreamTransport incomplete;
  auto bad_client = Http3Session::create_with_transport(incomplete);
  APPARCH_CHECK(!bad_client.ok());
  if (!bad_client.ok()) {
    APPARCH_CHECK_EQ(bad_client.error().code, kInvalidArgumentCode);
  }
  auto bad_server = Http3ServerSession::create_with_transport(incomplete);
  APPARCH_CHECK(!bad_server.ok());

  MemoryStreamEndpoint client_rx;
  MemoryStreamEndpoint server_rx;

  Http3SessionOptions h3_opts;
  h3_opts.qpack_max_table_capacity = 4096U;
  h3_opts.qpack_blocked_streams = 16U;

  Http3StreamTransport client_t;
  client_t.write_stream =
      [&server_rx](std::uint64_t id, std::string_view data, bool fin) {
        server_rx.deliver(id, data, fin);
        return apparch::foundation::Result<void>();
      };
  client_t.read_stream = [&client_rx](std::uint64_t id) {
    return client_rx.read(id);
  };
  client_t.inbound_streams = [&client_rx]() { return client_rx.inbound(); };

  Http3StreamTransport server_t;
  server_t.write_stream =
      [&client_rx](std::uint64_t id, std::string_view data, bool fin) {
        client_rx.deliver(id, data, fin);
        return apparch::foundation::Result<void>();
      };
  server_t.read_stream = [&server_rx](std::uint64_t id) {
    return server_rx.read(id);
  };
  server_t.inbound_streams = [&server_rx]() { return server_rx.inbound(); };

  auto client_r = Http3Session::create_with_transport(std::move(client_t), h3_opts);
  auto server_r =
      Http3ServerSession::create_with_transport(std::move(server_t), h3_opts);
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();

  APPARCH_CHECK(client.poll_streams().ok());
  APPARCH_CHECK(server.poll_streams().ok());

  bool got_server_settings = false;
  for (int i = 0; i < 20 && !got_server_settings; ++i) {
    auto cs = client.take_peer_settings();
    APPARCH_CHECK(cs.ok());
    if (cs.ok() && cs.value().has_value()) got_server_settings = true;
    client.poll_streams();
    server.poll_streams();
  }
  APPARCH_CHECK(got_server_settings);

  const std::string request_body = make_pattern(9000U, 7U);
  Http3Request req;
  req.method = "POST";
  req.authority = "localhost";
  req.path = "/upload";
  req.fields.push_back({"content-type", "application/octet-stream"});
  req.fields.push_back({"x-repeat-header", "value-1234567890"});
  req.body = request_body;
  auto submitted = client.submit(req);
  APPARCH_CHECK(submitted.ok());
  APPARCH_CHECK(client.next_stream_id() == 4U);

  bool got_request = false;
  for (int i = 0; i < 200 && !got_request; ++i) {
    server.poll_streams();
    client.poll_streams();
    auto pending = server.pending_request_streams();
    if (!pending.empty()) {
      auto taken = server.take_request(pending.front());
      APPARCH_CHECK(taken.ok() && taken.value().has_value());
      if (!taken.ok() || !taken.value().has_value()) return;
      APPARCH_CHECK_EQ(taken.value().value().method, std::string("POST"));
      APPARCH_CHECK_EQ(taken.value().value().path, std::string("/upload"));
      APPARCH_CHECK(taken.value().value().body == request_body);
      const std::string large_response = make_pattern(48000U, 99U);
      auto resp = server.submit_response(
          pending.front(), 201, large_response,
          {{"x-response-tag", "h3-stream-mode"}});
      APPARCH_CHECK(resp.ok());
      got_request = true;
    }
  }
  APPARCH_CHECK(got_request);

  bool got_response = false;
  for (int i = 0; i < 200 && !got_response; ++i) {
    client.poll_streams();
    server.poll_streams();
    auto resp = client.take_response(0U);
    APPARCH_CHECK(resp.ok());
    if (resp.ok() && resp.value().has_value()) {
      APPARCH_CHECK_EQ(resp.value().value().status, 201);
      APPARCH_CHECK_EQ(resp.value().value().body.size(), std::size_t(48000U));
      bool tag_ok = false;
      for (const auto& f : resp.value().value().fields) {
        if (f.name == "x-response-tag" && f.value == "h3-stream-mode") tag_ok = true;
      }
      APPARCH_CHECK(tag_ok);
      got_response = true;
    }
  }
  APPARCH_CHECK(got_response);
  APPARCH_CHECK(!client.connection_closed());
  APPARCH_CHECK(client.close().ok());
}

APPARCH_TEST_CASE("HTTP/3 over TLS wrappers surface non-TLS stub failures") {
  if (quic_tls_available()) return;
  // On SChannel / no-TLS builds QuicTlsSession::create() fails with
  // kNotConfigured; a default-constructed stub transport fails start().
  auto raw = QuicTlsSession::create(make_client_options(false));
  APPARCH_CHECK(!raw.ok());
  if (!raw.ok()) APPARCH_CHECK_EQ(raw.error().code, kNotConfiguredCode);

  auto client = Http3TlsClient::create(QuicTlsSession{});
  APPARCH_CHECK(client.ok());
  if (client.ok()) {
    APPARCH_CHECK(!client.value().start(1000).ok());
    APPARCH_CHECK(!client.value().connected());
  }
  auto server = Http3TlsServer::create(QuicTlsSession{});
  APPARCH_CHECK(server.ok());
  if (server.ok()) {
    APPARCH_CHECK(!server.value().receive({}, 1000).ok());
  }
}

APPARCH_TEST_CASE("HTTP/3 over QUIC TLS 1.3 exchanges requests with QPACK and GOAWAY") {
  if (!quic_tls_available()) return;

  Http3SessionOptions h3_opts;
  h3_opts.qpack_max_table_capacity = 4096U;
  h3_opts.qpack_blocked_streams = 16U;

  auto client_raw = QuicTlsSession::create(make_client_options(true));
  auto server_raw = QuicTlsSession::create(make_server_options());
  APPARCH_CHECK(client_raw.ok() && server_raw.ok());
  if (!client_raw.ok() || !server_raw.ok()) return;

  auto client_r = Http3TlsClient::create(std::move(client_raw).take(), h3_opts);
  auto server_r = Http3TlsServer::create(std::move(server_raw).take(), h3_opts);
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();

  // submit() before handshake completion must be rejected cleanly.
  {
    Http3Request early;
    early.authority = "localhost";
    auto early_r = client.submit(early, 1000);
    APPARCH_CHECK(!early_r.ok());
  }

  std::int64_t now = 1000;
  auto c0 = client.start(now);
  auto s0 = server.start(now);
  APPARCH_CHECK(c0.ok() && s0.ok());
  if (!c0.ok() || !s0.ok()) return;

  std::vector<std::string> to_server = std::move(c0).take();
  std::vector<std::string> to_client = std::move(s0).take();
  bool client_settings = false;
  bool server_settings = false;
  for (int round = 0; round < 80; ++round) {
    now += 5;
    std::vector<std::string> next_to_server;
    std::vector<std::string> next_to_client;
    deliver_into(client, to_client, now, &next_to_server);
    deliver_into(server, to_server, now, &next_to_client);

    auto cs = client.take_peer_settings();
    auto ss = server.take_peer_settings();
    if (cs.ok() && cs.value().has_value()) client_settings = true;
    if (ss.ok() && ss.value().has_value()) server_settings = true;

    if (next_to_client.empty() && next_to_server.empty()) {
      auto ca = client.receive({}, now);
      auto sa = server.receive({}, now);
      APPARCH_CHECK(ca.ok() && sa.ok());
      if (ca.ok()) {
        for (auto& p : ca.value()) next_to_server.push_back(std::move(p));
      }
      if (sa.ok()) {
        for (auto& p : sa.value()) next_to_client.push_back(std::move(p));
      }
    }
    to_client = std::move(next_to_client);
    to_server = std::move(next_to_server);
    if (client.connected() && server.connected() && client_settings &&
        server_settings && to_client.empty() && to_server.empty()) {
      break;
    }
  }
  APPARCH_CHECK(client.connected() && server.connected());
  APPARCH_CHECK(client_settings && server_settings);
  APPARCH_CHECK_EQ(client.transport().alpn(), std::string("h3"));
  APPARCH_CHECK(client.transport().peer_certificate_sha256_hex().size() == 64U);

  // Submit three concurrent requests on streams 0, 4, 8 (one with 64KB body).
  const std::string post_body = make_pattern(65536U, 42U);
  Http3Request r0;
  r0.authority = "localhost";
  r0.path = "/alpha";
  Http3Request r1;
  r1.method = "POST";
  r1.authority = "localhost";
  r1.path = "/upload";
  r1.body = post_body;
  Http3Request r2;
  r2.authority = "localhost";
  r2.path = "/large";

  auto s0_out = client.submit(r0, now);
  auto s4_out = client.submit(r1, now);
  auto s8_out = client.submit(r2, now);
  APPARCH_CHECK(s0_out.ok() && s4_out.ok() && s8_out.ok());
  if (!s0_out.ok() || !s4_out.ok() || !s8_out.ok()) return;
  APPARCH_CHECK_EQ(client.next_stream_id(), std::uint64_t(12U));

  // Verify 1-RTT application traffic is protected short-header QUIC packets.
  for (const auto& p : s0_out.value()) {
    APPARCH_CHECK(is_short_header_packet(p));
  }

  std::vector<std::string> pending_c2s = std::move(s0_out).take();
  std::vector<std::string> pending_s2c;
  for (const auto& extra : s4_out.value()) pending_c2s.push_back(extra);
  for (const auto& extra : s8_out.value()) pending_c2s.push_back(extra);

  const std::string large_response_body = make_pattern(98304U, 77U);
  std::map<std::uint64_t, Http3Response> responses;
  int served = 0;

  for (int round = 0; round < 400 && responses.size() < 3U; ++round) {
    now += 4;
    auto c_ret = client.retransmit(now);
    auto s_ret = server.retransmit(now);
    APPARCH_CHECK(c_ret.ok() && s_ret.ok());
    if (c_ret.ok()) {
      for (const auto& p : c_ret.value()) pending_c2s.push_back(p);
    }
    if (s_ret.ok()) {
      for (const auto& p : s_ret.value()) pending_s2c.push_back(p);
    }
    exchange_once(client, server, now, pending_c2s, pending_s2c);

    for (std::uint64_t stream_id : server.pending_request_streams()) {
      auto req = server.take_request(stream_id);
      APPARCH_CHECK(req.ok() && req.value().has_value());
      if (!req.ok() || !req.value().has_value()) continue;
      const Http3Request& r = req.value().value();
      if (r.path == "/alpha") {
        APPARCH_CHECK_EQ(r.method, std::string("GET"));
        APPARCH_CHECK(server.submit_response(
                          stream_id, 200, "{\"ok\":true}",
                          {{"content-type", "application/json"}}, now)
                          .ok());
      } else if (r.path == "/upload") {
        APPARCH_CHECK_EQ(r.body, post_body);
        APPARCH_CHECK(server.submit_response(
                          stream_id, 201, std::to_string(r.body.size()), {}, now)
                          .ok());
      } else if (r.path == "/large") {
        APPARCH_CHECK(server.submit_response(stream_id, 200,
                                              large_response_body, {}, now)
                          .ok());
      }
      ++served;
    }

    for (std::uint64_t sid : {std::uint64_t(0U), std::uint64_t(4U),
                              std::uint64_t(8U)}) {
      auto resp = client.take_response(sid);
      APPARCH_CHECK(resp.ok());
      if (resp.ok() && resp.value().has_value()) {
        responses.emplace(sid, std::move(resp.value().value()));
      }
    }
  }

  APPARCH_CHECK_EQ(served, 3);
  APPARCH_CHECK_EQ(responses.size(), std::size_t(3U));
  if (responses.count(0U) != 0U) {
    APPARCH_CHECK_EQ(responses[0U].status, 200);
    APPARCH_CHECK_EQ(responses[0U].body, std::string("{\"ok\":true}"));
  }
  if (responses.count(4U) != 0U) {
    APPARCH_CHECK_EQ(responses[4U].status, 201);
    APPARCH_CHECK_EQ(responses[4U].body, std::string("65536"));
  }
  if (responses.count(8U) != 0U) {
    APPARCH_CHECK_EQ(responses[8U].status, 200);
    APPARCH_CHECK(responses[8U].body == large_response_body);
  }

  // GOAWAY on server control stream blocks new client requests above ID.
  auto go = server.goaway(12U, now);
  APPARCH_CHECK(go.ok());
  if (go.ok()) {
    deliver_into(client, go.value(), now + 2, &pending_c2s);
  }
  for (int i = 0; i < 10 && !client.peer_goaway().has_value(); ++i) {
    now += 2;
    auto flush = client.retransmit(now);
    APPARCH_CHECK(flush.ok());
    if (flush.ok()) deliver_into(server, flush.value(), now, &pending_c2s);
  }
  APPARCH_CHECK(client.peer_goaway().has_value());
  if (client.peer_goaway().has_value()) {
    const auto goaway_id = client.peer_goaway().value();
    APPARCH_CHECK_EQ(goaway_id, std::uint64_t(12U));
  }

  // Client local GOAWAY guard rejects new requests on stream 12 and beyond.
  Http3Request extra;
  extra.authority = "localhost";
  extra.path = "/blocked";
  APPARCH_CHECK(!client.submit(extra, now).ok());

  // Cancel an existing request stream (emits QPACK Stream Cancellation on 10).
  APPARCH_CHECK(client.cancel_stream(0U).ok());

  // Application close propagates as peer_closed to the peer.
  auto cl = client.close(kHttp3NoError, "done");
  APPARCH_CHECK(cl.ok());
  if (cl.ok()) {
    std::vector<std::string> sink;
    deliver_into(server, cl.value(), now + 2, &sink);
  }
  APPARCH_CHECK(server.peer_closed() || server.closed());
}

APPARCH_TEST_CASE("HTTP/3 over QUIC TLS 1.3 survives dropped Handshake flight via PTO") {
  if (!quic_tls_available()) return;

  auto client_raw = QuicTlsSession::create(make_client_options(true));
  // Simulates a client whose address was already validated via NEW_TOKEN;
  // otherwise RFC 9000 section 8.1 caps the server at 3x received bytes while
  // this test deliberately drops the entire Handshake flight.
  auto server_tls_opts = make_server_options();
  server_tls_opts.enforce_anti_amplification = false;
  auto server_raw = QuicTlsSession::create(server_tls_opts);
  APPARCH_CHECK(client_raw.ok() && server_raw.ok());
  if (!client_raw.ok() || !server_raw.ok()) return;

  auto client_r = Http3TlsClient::create(std::move(client_raw).take());
  auto server_r = Http3TlsServer::create(std::move(server_raw).take());
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();

  std::int64_t now = 5000;
  auto s0 = server.start(now);
  auto c0 = client.start(now);
  APPARCH_CHECK(s0.ok() && c0.ok());
  if (!s0.ok() || !c0.ok()) return;

  // Deliver CH; deliver only server's Initial (ServerHello) and drop all
  // server Handshake packets plus the client's initial Finished flight.
  auto sr = server.receive(c0.value().front(), now + 2);
  APPARCH_CHECK(sr.ok());
  if (!sr.ok()) return;
  for (const auto& p : sr.value()) {
    if (!is_handshake_packet(p)) {
      auto cr = client.receive(p, now + 4);
      APPARCH_CHECK(cr.ok());
      // Intentionally drop cr.value() (client Handshake Finished).
    }
  }
  APPARCH_CHECK(!client.connected() && !server.connected());

  bool recovered = false;
  for (int step = 1; step <= 60 && !recovered; ++step) {
    now = 5000 + static_cast<std::int64_t>(step) * 200;
    auto c_ret = client.retransmit(now);
    auto s_ret = server.retransmit(now);
    APPARCH_CHECK(c_ret.ok() && s_ret.ok());
    if (!c_ret.ok() || !s_ret.ok()) return;
    std::vector<std::string> c2s = c_ret.value();
    std::vector<std::string> s2c = s_ret.value();
    exchange_once(client, server, now + 1, c2s, s2c);
    exchange_once(client, server, now + 2, c2s, s2c);
    recovered = client.connected() && server.connected();
  }
  APPARCH_CHECK(recovered);

  Http3Request req;
  req.authority = "localhost";
  req.path = "/after-loss";
  auto sub = client.submit(req, now);
  APPARCH_CHECK(sub.ok());
  if (!sub.ok()) return;

  bool got = false;
  std::vector<std::string> c2s = std::move(sub).take();
  std::vector<std::string> s2c;
  for (int i = 0; i < 150 && !got; ++i) {
    now += 5;
    if (i % 5 == 4) {
      auto r1 = client.retransmit(now);
      APPARCH_CHECK(r1.ok());
      if (r1.ok()) for (const auto& p : r1.value()) c2s.push_back(p);
      auto r2 = server.retransmit(now);
      APPARCH_CHECK(r2.ok());
      if (r2.ok()) for (const auto& p : r2.value()) s2c.push_back(p);
    }
    exchange_once(client, server, now, c2s, s2c);
    for (std::uint64_t stream_id : server.pending_request_streams()) {
      auto r = server.take_request(stream_id);
      if (r.ok() && r.value().has_value()) {
        APPARCH_CHECK_EQ(r.value().value().path, std::string("/after-loss"));
        auto resp_sent = server.submit_response(stream_id, 204, {}, {}, now);
        APPARCH_CHECK(resp_sent.ok());
        if (resp_sent.ok()) for (const auto& p : resp_sent.value()) s2c.push_back(p);
      }
    }
    auto resp = client.take_response(0U);
    if (resp.ok() && resp.value().has_value()) {
      APPARCH_CHECK_EQ(resp.value().value().status, 204);
      got = true;
    }
  }
  APPARCH_CHECK(got);
}

APPARCH_TEST_CASE("HTTP/3 over QUIC TLS streams multi-MB bodies across small windows") {
  if (!quic_tls_available()) return;

  Http3SessionOptions h3_opts;
  h3_opts.qpack_max_table_capacity = 4096U;
  h3_opts.qpack_blocked_streams = 16U;
  h3_opts.max_response_body = 4U << 20;
  h3_opts.max_request_body = 4U << 20;

  auto co = make_client_options(true);
  auto so = make_server_options();
  for (QuicTlsOptions* o : {&co, &so}) {
    o->transport_parameters.initial_max_data = 32768U;
    o->transport_parameters.initial_max_stream_data_bidi_local = 16384U;
    o->transport_parameters.initial_max_stream_data_bidi_remote = 16384U;
    o->transport_parameters.initial_max_stream_data_uni = 16384U;
  }
  auto client_raw = QuicTlsSession::create(co);
  auto server_raw = QuicTlsSession::create(so);
  APPARCH_CHECK(client_raw.ok() && server_raw.ok());
  if (!client_raw.ok() || !server_raw.ok()) return;

  auto client_r = Http3TlsClient::create(std::move(client_raw).take(), h3_opts);
  auto server_r = Http3TlsServer::create(std::move(server_raw).take(), h3_opts);
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();

  std::int64_t now = 1000;
  auto c0 = client.start(now);
  auto s0 = server.start(now);
  APPARCH_CHECK(c0.ok() && s0.ok());
  if (!c0.ok() || !s0.ok()) return;
  std::vector<std::string> to_server = std::move(c0).take();
  std::vector<std::string> to_client = std::move(s0).take();

  bool ready = false;
  bool client_settings = false;
  bool server_settings = false;
  for (int round = 0; round < 80 && !ready; ++round) {
    now += 5;
    exchange_once(client, server, now, to_server, to_client);
    auto cs = client.take_peer_settings();
    auto ss = server.take_peer_settings();
    if (cs.ok() && cs.value().has_value()) client_settings = true;
    if (ss.ok() && ss.value().has_value()) server_settings = true;
    if (client.transport().connected() && server.transport().connected() &&
        client_settings && server_settings) {
      ready = true;
    }
  }
  APPARCH_CHECK(ready);
  if (!ready) return;

  Http3Request req_a;
  req_a.method = "POST";
  req_a.authority = "localhost";
  req_a.path = "/big-a";
  req_a.body = make_pattern(1200000U, 3U);
  auto sub_a = client.submit(req_a, now);
  APPARCH_CHECK(sub_a.ok());
  for (auto& p : sub_a.value()) to_server.push_back(std::move(p));

  Http3Request req_b;
  req_b.method = "POST";
  req_b.authority = "localhost";
  req_b.path = "/big-b";
  req_b.body = make_pattern(90000U, 5U);
  auto sub_b = client.submit(req_b, now + 1);
  APPARCH_CHECK(sub_b.ok());
  for (auto& p : sub_b.value()) to_server.push_back(std::move(p));

  const std::string resp_a_body = make_pattern(1500000U, 7U);
  const std::string resp_b_body = make_pattern(900000U, 11U);
  bool sent_resp_a = false;
  bool sent_resp_b = false;
  std::map<std::uint64_t, std::string> done_bodies;

  for (int round = 0; round < 25000 && done_bodies.size() < 2U; ++round) {
    now += 4;
    exchange_once(client, server, now, to_server, to_client);
    if (round % 3 == 0 || (to_server.empty() && to_client.empty())) {
      auto cr = client.retransmit(now);
      APPARCH_CHECK(cr.ok());
      if (cr.ok()) for (auto& p : cr.value()) to_server.push_back(std::move(p));
      auto sr = server.retransmit(now);
      APPARCH_CHECK(sr.ok());
      if (sr.ok()) for (auto& p : sr.value()) to_client.push_back(std::move(p));
    }

    for (std::uint64_t stream_id : server.pending_request_streams()) {
      auto req = server.take_request(stream_id);
      APPARCH_CHECK(req.ok());
      if (!req.ok() || !req.value().has_value()) continue;
      const auto& r = req.value().value();
      if (r.path == "/big-a") {
        APPARCH_CHECK_EQ(r.body, make_pattern(1200000U, 3U));
        APPARCH_CHECK(!sent_resp_a);
        sent_resp_a = true;
        auto resp = server.submit_response(stream_id, 200,
                                           resp_a_body, {}, now);
        APPARCH_CHECK(resp.ok());
        if (resp.ok()) for (auto& p : resp.value()) to_client.push_back(std::move(p));
      } else if (r.path == "/big-b") {
        APPARCH_CHECK_EQ(r.body, make_pattern(90000U, 5U));
        APPARCH_CHECK(!sent_resp_b);
        sent_resp_b = true;
        auto resp = server.submit_response(stream_id, 201,
                                           resp_b_body, {}, now);
        APPARCH_CHECK(resp.ok());
        if (resp.ok()) for (auto& p : resp.value()) to_client.push_back(std::move(p));
      }
    }

    for (std::uint64_t stream_id : {std::uint64_t(0), std::uint64_t(4)}) {
      auto resp = client.take_response(stream_id);
      if (resp.ok() && resp.value().has_value()) {
        done_bodies[stream_id] = std::move(resp.value().value().body);
      }
    }
  }

  APPARCH_CHECK(sent_resp_a && sent_resp_b);
  APPARCH_CHECK_EQ(done_bodies.size(), std::size_t(2U));
  for (const auto& kv : done_bodies) {
    if (kv.second.size() == resp_a_body.size()) {
      APPARCH_CHECK_EQ(kv.second, resp_a_body);
    } else {
      APPARCH_CHECK_EQ(kv.second, resp_b_body);
    }
  }
  APPARCH_CHECK(client.transport().flow_stats().bytes_consumed > 2000000U);
  APPARCH_CHECK(client.transport().congestion_stats().cwnd_bytes > 0U);
}

namespace {

std::string make_http3_ticket_key() {
  std::string key(48, '\0');
  for (std::size_t i = 0U; i < 48U; ++i) {
    key[i] = static_cast<char>(0x40U + i);
  }
  return key;
}

QuicTlsOptions make_early_http3_client_options(const std::string& session) {
  auto opts = make_client_options(true);
  opts.resumption_session = session;
  opts.early_stream_transport = true;
  return opts;
}

QuicTlsOptions make_early_http3_server_options(
    const std::string& ticket_key,
    std::shared_ptr<QuicEarlyDataReplayCache> cache) {
  auto opts = make_server_options();
  opts.session_tickets = 2;
  opts.session_ticket_key = ticket_key;
  opts.max_early_data = 65536U;
  opts.early_data_replay_cache = std::move(cache);
  opts.early_stream_transport = true;
  return opts;
}

bool pump_http3_handshake(std::int64_t& now, Http3TlsClient& client,
                          Http3TlsServer& server,
                          std::vector<std::string> to_server,
                          std::vector<std::string> to_client) {
  for (int round = 0; round < 160; ++round) {
    now += 5;
    std::vector<std::string> next_to_server;
    std::vector<std::string> next_to_client;
    deliver_into(server, to_server, now, &next_to_client);
    deliver_into(client, to_client, now, &next_to_server);
    if (next_to_server.empty() && next_to_client.empty()) {
      auto ca = client.receive({}, now);
      auto sa = server.receive({}, now);
      if (!ca.ok() || !sa.ok()) return false;
      for (auto& p : ca.value()) next_to_server.push_back(std::move(p));
      for (auto& p : sa.value()) next_to_client.push_back(std::move(p));
    }
    to_server = std::move(next_to_server);
    to_client = std::move(next_to_client);
    if (client.connected() && server.connected() && to_server.empty() &&
        to_client.empty()) {
      return true;
    }
  }
  return client.connected() && server.connected();
}

}  // namespace

APPARCH_TEST_CASE("HTTP/3 over QUIC 0-RTT early request accepted") {
  if (!quic_tls_available()) return;
  const std::string ticket_key = make_http3_ticket_key();
  auto cache = std::make_shared<QuicEarlyDataReplayCache>();
  std::int64_t now = 1000;

  // Connection 1: full TLS 1.3 + HTTP/3 handshake obtains a 0-RTT ticket.
  std::string session;
  {
    auto cr = QuicTlsSession::create(make_client_options(true));
    auto sr = QuicTlsSession::create(make_early_http3_server_options(ticket_key, cache));
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client_r = Http3TlsClient::create(std::move(cr).take());
    auto server_r = Http3TlsServer::create(std::move(sr).take());
    APPARCH_CHECK(client_r.ok() && server_r.ok());
    if (!client_r.ok() || !server_r.ok()) return;
    auto client = std::move(client_r).take();
    auto server = std::move(server_r).take();
    auto c0 = client.start(now);
    APPARCH_CHECK(c0.ok());
    if (!c0.ok()) return;
    APPARCH_CHECK(pump_http3_handshake(now, client, server,
                                       std::move(c0).take(), {}));
    APPARCH_CHECK(client.connected() && server.connected());
    session = client.transport().resumption_session();
    APPARCH_CHECK(!session.empty());
  }
  if (session.empty()) return;

  // Connection 2: submit an HTTP/3 GET in 0-RTT before the handshake.
  {
    auto cr = QuicTlsSession::create(make_early_http3_client_options(session));
    auto sr = QuicTlsSession::create(make_early_http3_server_options(ticket_key, cache));
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client_r = Http3TlsClient::create(std::move(cr).take());
    auto server_r = Http3TlsServer::create(std::move(sr).take());
    APPARCH_CHECK(client_r.ok() && server_r.ok());
    if (!client_r.ok() || !server_r.ok()) return;
    auto client = std::move(client_r).take();
    auto server = std::move(server_r).take();
    APPARCH_CHECK(client.early_data_ready());
    APPARCH_CHECK(!client.early_data_accepted());
    // Plain submit() is still rejected before the handshake.
    Http3Request plain;
    plain.authority = "localhost";
    APPARCH_CHECK(!client.submit(plain, now).ok());

    Http3Request req;
    req.authority = "localhost";
    req.path = "/zero-rtt";
    auto early = client.submit_early(req, now);
    APPARCH_CHECK(early.ok());
    if (!early.ok()) return;
    APPARCH_CHECK_EQ(early.value().stream_id, std::uint64_t(0U));
    APPARCH_CHECK(!early.value().packets.empty());
    bool saw_initial = false;
    bool saw_zero_rtt = false;
    for (const auto& pkt : early.value().packets) {
      const auto first = static_cast<unsigned char>(pkt[0]);
      if ((first & 0xF0U) == 0xC0U) saw_initial = true;
      if ((first & 0xF0U) == 0xD0U) saw_zero_rtt = true;
    }
    APPARCH_CHECK(saw_initial && saw_zero_rtt);
    APPARCH_CHECK_EQ(client.response_stream_id(early.value().stream_id),
                     early.value().stream_id);

    APPARCH_CHECK(pump_http3_handshake(now, client, server,
                                       early.value().packets, {}));
    APPARCH_CHECK(client.connected() && server.connected());
    APPARCH_CHECK(client.early_data_accepted());
    APPARCH_CHECK(server.early_data_accepted());
    APPARCH_CHECK(client.transport().session_resumed());
    APPARCH_CHECK_EQ(client.response_stream_id(early.value().stream_id),
                     early.value().stream_id);

    auto pending = server.pending_request_streams();
    APPARCH_CHECK_EQ(pending.size(), std::size_t(1U));
    if (pending.size() == 1U) {
      APPARCH_CHECK_EQ(pending[0], early.value().stream_id);
      auto got = server.take_request(pending[0]);
      APPARCH_CHECK(got.ok() && got.value().has_value());
      if (got.ok() && got.value().has_value()) {
        APPARCH_CHECK_EQ(got.value().value().path, std::string("/zero-rtt"));
      }
      auto resp = server.submit_response(pending[0], 200, "early-ok", {}, now);
      APPARCH_CHECK(resp.ok());
      if (resp.ok()) {
        APPARCH_CHECK(pump_http3_handshake(now, client, server, {},
                                           std::move(resp).take()));
      }
    }
    auto received = client.take_response(client.response_stream_id(
        early.value().stream_id));
    APPARCH_CHECK(received.ok() && received.value().has_value());
    if (received.ok() && received.value().has_value()) {
      APPARCH_CHECK_EQ(received.value().value().status, 200);
      APPARCH_CHECK_EQ(received.value().value().body, std::string("early-ok"));
    }
  }
}

APPARCH_TEST_CASE("HTTP/3 0-RTT replay rejection resets streams and retries in 1-RTT") {
  if (!quic_tls_available()) return;
  const std::string ticket_key = make_http3_ticket_key();
  auto cache = std::make_shared<QuicEarlyDataReplayCache>();
  std::int64_t now = 5000;

  // Connection 1: full handshake obtains a 0-RTT ticket.
  std::string session;
  {
    auto cr = QuicTlsSession::create(make_client_options(true));
    auto sr = QuicTlsSession::create(make_early_http3_server_options(ticket_key, cache));
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client_r = Http3TlsClient::create(std::move(cr).take());
    auto server_r = Http3TlsServer::create(std::move(sr).take());
    APPARCH_CHECK(client_r.ok() && server_r.ok());
    if (!client_r.ok() || !server_r.ok()) return;
    auto client = std::move(client_r).take();
    auto server = std::move(server_r).take();
    auto c0 = client.start(now);
    APPARCH_CHECK(c0.ok());
    if (!c0.ok()) return;
    APPARCH_CHECK(pump_http3_handshake(now, client, server,
                                       std::move(c0).take(), {}));
    session = client.transport().resumption_session();
    APPARCH_CHECK(!session.empty());
  }
  if (session.empty()) return;

  // Connection 2: accepted 0-RTT request records the PSK identity in cache.
  {
    auto cr = QuicTlsSession::create(make_early_http3_client_options(session));
    auto sr = QuicTlsSession::create(make_early_http3_server_options(ticket_key, cache));
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client_r = Http3TlsClient::create(std::move(cr).take());
    auto server_r = Http3TlsServer::create(std::move(sr).take());
    APPARCH_CHECK(client_r.ok() && server_r.ok());
    if (!client_r.ok() || !server_r.ok()) return;
    auto client = std::move(client_r).take();
    auto server = std::move(server_r).take();
    Http3Request req;
    req.authority = "localhost";
    req.path = "/first";
    auto early = client.submit_early(req, now);
    APPARCH_CHECK(early.ok());
    if (!early.ok()) return;
    APPARCH_CHECK(pump_http3_handshake(now, client, server,
                                       early.value().packets, {}));
    APPARCH_CHECK(client.early_data_accepted());
    APPARCH_CHECK_EQ(client.response_stream_id(early.value().stream_id),
                     early.value().stream_id);
  }

  // Connection 3: replaying the same ticket rejects 0-RTT; HTTP/3 resets its
  // streams and resends the request in 1-RTT, with a fresh control stream.
  {
    auto cr = QuicTlsSession::create(make_early_http3_client_options(session));
    auto sr = QuicTlsSession::create(make_early_http3_server_options(ticket_key, cache));
    APPARCH_CHECK(cr.ok() && sr.ok());
    if (!cr.ok() || !sr.ok()) return;
    auto client_r = Http3TlsClient::create(std::move(cr).take());
    auto server_r = Http3TlsServer::create(std::move(sr).take());
    APPARCH_CHECK(client_r.ok() && server_r.ok());
    if (!client_r.ok() || !server_r.ok()) return;
    auto client = std::move(client_r).take();
    auto server = std::move(server_r).take();
    Http3Request req;
    req.authority = "localhost";
    req.path = "/replayed";
    auto early = client.submit_early(req, now);
    APPARCH_CHECK(early.ok());
    if (!early.ok()) return;
    APPARCH_CHECK(pump_http3_handshake(now, client, server,
                                       early.value().packets, {}));
    APPARCH_CHECK(client.connected() && server.connected());
    APPARCH_CHECK(!client.early_data_accepted());
    APPARCH_CHECK(!server.early_data_accepted());
    const std::uint64_t retry_id =
        client.response_stream_id(early.value().stream_id);
    APPARCH_CHECK(retry_id != early.value().stream_id);
    APPARCH_CHECK_EQ(retry_id, std::uint64_t(8U));
    APPARCH_CHECK_EQ(server.take_peer_settings().value().has_value(), true);

    auto pending = server.pending_request_streams();
    APPARCH_CHECK_EQ(pending.size(), std::size_t(1U));
    if (pending.size() == 1U) {
      APPARCH_CHECK_EQ(pending[0], retry_id);
      auto got = server.take_request(pending[0]);
      APPARCH_CHECK(got.ok() && got.value().has_value());
      if (got.ok() && got.value().has_value()) {
        APPARCH_CHECK_EQ(got.value().value().path, std::string("/replayed"));
      }
      auto resp = server.submit_response(pending[0], 203, "fallback-ok", {}, now);
      APPARCH_CHECK(resp.ok());
      if (resp.ok()) {
        APPARCH_CHECK(pump_http3_handshake(now, client, server, {},
                                           std::move(resp).take()));
      }
    }
    auto received = client.take_response(retry_id);
    APPARCH_CHECK(received.ok() && received.value().has_value());
    if (received.ok() && received.value().has_value()) {
      APPARCH_CHECK_EQ(received.value().value().status, 203);
      APPARCH_CHECK_EQ(received.value().value().body, std::string("fallback-ok"));
    }
    APPARCH_CHECK(!client.take_response(early.value().stream_id).value().has_value());
  }
}

APPARCH_TEST_CASE(
    "HTTP/3 over QUIC TLS 1.3 survives active migration and NAT rebinding") {
  if (!quic_tls_available()) return;

  auto cr = QuicTlsSession::create(make_client_options(true));
  auto sr = QuicTlsSession::create(make_server_options());
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client_r = Http3TlsClient::create(std::move(cr).take());
  auto server_r = Http3TlsServer::create(std::move(sr).take());
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();

  std::int64_t now = 1000;
  auto c0 = client.start(now);
  APPARCH_CHECK(c0.ok());
  if (!c0.ok()) return;
  APPARCH_CHECK(pump_http3_handshake(now, client, server,
                                     std::move(c0).take(), {}));
  APPARCH_CHECK(client.connected() && server.connected());

  auto exchange = [&](const std::string& path, const std::string& body,
                      const std::string& resp_body) -> bool {
    Http3Request req;
    req.authority = "localhost";
    req.path = path;
    req.body = body;
    const std::uint64_t sid = client.next_stream_id();
    auto sent = client.submit(req, now);
    if (!sent.ok()) return false;
    std::vector<std::string> c2s = std::move(sent).take();
    std::vector<std::string> s2c;
    bool answered = false;
    bool got_response = false;
    for (int round = 0; round < 200 && !got_response; ++round) {
      now += 4;
      exchange_once(client, server, now, c2s, s2c);
      if (!answered) {
        for (auto id : server.pending_request_streams()) {
          if (id != sid) continue;
          auto got = server.take_request(id);
          if (!got.ok() || !got.value().has_value()) continue;
          if (got.value().value().path != path ||
              got.value().value().body != body) {
            return false;
          }
          auto resp = server.submit_response(id, 200, resp_body, {}, now);
          if (!resp.ok()) return false;
          for (auto& p : resp.value()) s2c.push_back(std::move(p));
          answered = true;
        }
      }
      auto result = client.take_response(sid);
      if (result.ok() && result.value().has_value() &&
          result.value().value().status == 200 &&
          result.value().value().body == resp_body) {
        got_response = true;
      }
    }
    return answered && got_response;
  };

  APPARCH_CHECK(exchange("/before", {}, "before-ok"));

  // Server's proactive NEW_CONNECTION_ID gives the client a spare CID for
  // active migration; HTTP/3 streams continue on the new path.
  auto peer_ids = client.peer_connection_ids();
  APPARCH_CHECK(peer_ids.size() >= 2U);
  if (peer_ids.size() < 2U) return;
  const std::string spare = peer_ids[1];
  APPARCH_CHECK(spare != client.transport().current_dcid());

  auto mig = client.migrate_to(spare);
  APPARCH_CHECK(mig.ok());
  if (!mig.ok()) return;
  APPARCH_CHECK_EQ(client.transport().current_dcid(), spare);
  APPARCH_CHECK(!client.path_validated());
  APPARCH_CHECK(pump_http3_handshake(now, client, server,
                                     std::move(mig).take(), {}));
  APPARCH_CHECK(client.path_validated());
  APPARCH_CHECK(exchange("/migrated", "migrated-body", "migrated-ok"));

  // NAT rebinding on the server side (new client source address, same DCID):
  // PATH_CHALLENGE / PATH_RESPONSE validates the path while HTTP/3 continues.
  APPARCH_CHECK(!server.rebinding_detected());
  auto challenge = server.on_peer_address_change();
  APPARCH_CHECK(challenge.ok());
  APPARCH_CHECK(challenge.value().has_value());
  APPARCH_CHECK(server.rebinding_detected());
  APPARCH_CHECK(!server.path_validated());
  APPARCH_CHECK(pump_http3_handshake(now, client, server, {},
                                     {*challenge.value()}));
  APPARCH_CHECK(server.path_validated());
  APPARCH_CHECK(exchange("/rebound", {}, "rebound-ok"));
  APPARCH_CHECK(!client.closed() && !server.closed());
}

APPARCH_TEST_CASE("HTTP/3 over QUIC TLS observes peer Stateless Reset") {
  if (!quic_tls_available()) return;
  auto server_opts = make_server_options();
  server_opts.stateless_reset_key = "h3-reset-key";
  auto cr = QuicTlsSession::create(make_client_options(false));
  auto sr = QuicTlsSession::create(server_opts);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client_r = Http3TlsClient::create(std::move(cr).take());
  auto server_r = Http3TlsServer::create(std::move(sr).take());
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();
  std::int64_t now = 4000;
  auto c0 = client.start(now);
  APPARCH_CHECK(c0.ok());
  if (!c0.ok()) return;
  APPARCH_CHECK(pump_http3_handshake(now, client, server,
                                     std::move(c0).take(), {}));
  APPARCH_CHECK(client.connected() && server.connected());
  APPARCH_CHECK(!client.stateless_reset_received());

  const std::string token =
      server.transport().local_stateless_reset_token();
  APPARCH_CHECK_EQ(token.size(), std::size_t(16U));
  auto reset = quic_encode_stateless_reset(token, 40U);
  APPARCH_CHECK(reset.ok());
  if (!reset.ok()) return;
  auto r = client.receive(reset.value(), now + 10);
  APPARCH_CHECK(r.ok());
  if (r.ok()) APPARCH_CHECK(r.value().empty());
  APPARCH_CHECK(client.stateless_reset_received());
  APPARCH_CHECK(client.closed());
  APPARCH_CHECK(client.peer_closed());
}

APPARCH_TEST_CASE("HTTP/3 over QUIC TLS forwards RESET_STREAM and STOP_SENDING") {
  if (!quic_tls_available()) return;
  auto cr = QuicTlsSession::create(make_client_options(false));
  auto sr = QuicTlsSession::create(make_server_options());
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client_r = Http3TlsClient::create(std::move(cr).take());
  auto server_r = Http3TlsServer::create(std::move(sr).take());
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();
  std::int64_t now = 5000;
  APPARCH_CHECK(!client.reset_stream(4U, 1U, -1, now).ok());
  auto c0 = client.start(now);
  APPARCH_CHECK(c0.ok());
  if (!c0.ok()) return;
  APPARCH_CHECK(pump_http3_handshake(now, client, server,
                                     std::move(c0).take(), {}));
  APPARCH_CHECK(client.connected() && server.connected());

  auto reset = client.reset_stream(4U, 33U, -1, now + 10);
  APPARCH_CHECK(reset.ok());
  APPARCH_CHECK(!reset.value().empty());
  if (reset.ok()) {
    for (const auto& p : reset.value()) {
      auto r = server.receive(p, now + 15);
      APPARCH_CHECK(r.ok());
    }
  }
  APPARCH_CHECK(server.transport().stream_reset_received(4U));
  APPARCH_CHECK_EQ(server.transport().stream_reset_error_code(4U),
                   std::uint64_t(33U));

  auto stop = server.stop_sending(8U, 44U, now + 20);
  APPARCH_CHECK(stop.ok());
  APPARCH_CHECK(!stop.value().empty());
  std::vector<std::string> reply;
  if (stop.ok()) {
    for (const auto& p : stop.value()) {
      auto r = client.receive(p, now + 25);
      APPARCH_CHECK(r.ok());
      if (r.ok()) {
        for (auto& out : r.value()) reply.push_back(std::move(out));
      }
    }
  }
  APPARCH_CHECK(client.transport().stop_sending_received(8U));
  APPARCH_CHECK_EQ(client.transport().stop_sending_error_code(8U),
                   std::uint64_t(44U));
  for (const auto& p : reply) {
    auto r = server.receive(p, now + 30);
    APPARCH_CHECK(r.ok());
  }
  APPARCH_CHECK(server.transport().stream_reset_received(8U));
  APPARCH_CHECK_EQ(server.transport().stream_reset_error_code(8U),
                   std::uint64_t(44U));
}

APPARCH_TEST_CASE("HTTP/3 over QUIC TLS forwards MAX_STREAMS and NEW_TOKEN") {
  if (!quic_tls_available()) return;
  const std::string key = "h3-address-token-key";
  auto server_opts = make_server_options();
  server_opts.address_token_key = key;
  server_opts.issue_new_token = true;
  server_opts.transport_parameters.initial_max_streams_bidi = 1U;
  auto cr = QuicTlsSession::create(make_client_options(false));
  auto sr = QuicTlsSession::create(server_opts);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client_r = Http3TlsClient::create(std::move(cr).take());
  auto server_r = Http3TlsServer::create(std::move(sr).take());
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();
  std::int64_t now = 6000;
  APPARCH_CHECK(!client.increase_max_streams(2U, 2U, now).ok());
  auto c0 = client.start(now);
  APPARCH_CHECK(c0.ok());
  if (!c0.ok()) return;
  APPARCH_CHECK(pump_http3_handshake(now, client, server,
                                     std::move(c0).take(), {}));
  APPARCH_CHECK(client.connected() && server.connected());
  APPARCH_CHECK_EQ(server.issued_new_token(),
                   server.transport().issued_new_token());
  const std::string token = server.issued_new_token();
  APPARCH_CHECK_EQ(token.size(), std::size_t(40U));
  auto tokens = client.take_new_tokens();
  bool saw = false;
  for (const auto& t : tokens) {
    if (t == token) saw = true;
  }
  APPARCH_CHECK(saw);

  APPARCH_CHECK(client.transport().send_stream(0U, "s0", true, now + 10).ok());
  APPARCH_CHECK(!client.transport().send_stream(4U, "s4", true, now + 15).ok());
  auto raised = server.increase_max_streams(2U, 16U, now + 20);
  APPARCH_CHECK(raised.ok());
  std::vector<std::string> ignored;
  deliver_into(client, raised.value(), now + 25, &ignored);
  APPARCH_CHECK(client.transport().send_stream(4U, "s4", true, now + 30).ok());
}

APPARCH_TEST_CASE("HTTP/3 over QUIC TLS 1.3 tunnels CONNECT and Extended CONNECT") {
  if (!quic_tls_available()) return;
  Http3SessionOptions h3_opts;
  h3_opts.enable_connect_protocol = true;
  h3_opts.qpack_max_table_capacity = 4096U;
  h3_opts.qpack_blocked_streams = 16U;

  auto cr = QuicTlsSession::create(make_client_options(true));
  auto sr = QuicTlsSession::create(make_server_options());
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client_r = Http3TlsClient::create(std::move(cr).take(), h3_opts);
  auto server_r = Http3TlsServer::create(std::move(sr).take(), h3_opts);
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();

  std::int64_t now = 9000;
  auto c0 = client.start(now);
  auto s0 = server.start(now);
  APPARCH_CHECK(c0.ok() && s0.ok());
  if (!c0.ok() || !s0.ok()) return;
  APPARCH_CHECK(pump_http3_handshake(now, client, server, std::move(c0).take(),
                                     std::move(s0).take()));
  APPARCH_CHECK(client.connected() && server.connected());
  auto cs = client.take_peer_settings();
  APPARCH_CHECK(cs.ok() && cs.value().has_value());
  bool enabled = false;
  if (cs.ok() && cs.value().has_value()) {
    for (const auto& kv : cs.value().value()) {
      if (kv.first == kHttp3SettingEnableConnectProtocol && kv.second == 1U) {
        enabled = true;
      }
    }
  }
  APPARCH_CHECK(enabled);

  auto sid = client.submit_connect("example.com:443", "websocket", {}, now);
  APPARCH_CHECK(sid.ok() && sid.value() == 0U);
  if (!sid.ok()) return;
  std::vector<std::string> to_server;
  std::vector<std::string> to_client;
  auto flushed = client.receive({}, now + 5);
  APPARCH_CHECK(flushed.ok());
  if (flushed.ok()) {
    for (auto& p : flushed.value()) to_server.push_back(std::move(p));
  }
  for (int round = 0; round < 40; ++round) {
    now += 5;
    exchange_once(client, server, now, to_server, to_client);
    if (server.pending_request_streams().size() == 1U) break;
  }
  APPARCH_CHECK_EQ(server.pending_request_streams().size(), 1U);
  auto req = server.take_request(0U);
  APPARCH_CHECK(req.ok() && req.value().has_value());
  if (req.ok() && req.value().has_value()) {
    APPARCH_CHECK_EQ(req.value().value().method, std::string("CONNECT"));
    APPARCH_CHECK_EQ(req.value().value().authority,
                     std::string("example.com:443"));
    APPARCH_CHECK_EQ(req.value().value().protocol, std::string("websocket"));
  }

  auto accept = server.submit_response(0U, 200, {}, {}, now);
  APPARCH_CHECK(accept.ok());
  if (accept.ok()) {
    for (auto& p : accept.value()) to_client.push_back(std::move(p));
  }
  std::optional<Http3Response> resp;
  for (int round = 0; round < 40; ++round) {
    now += 5;
    exchange_once(client, server, now, to_server, to_client);
    auto got = client.take_connect_response(0U);
    APPARCH_CHECK(got.ok());
    if (got.ok() && got.value().has_value()) {
      resp = std::move(got.value().value());
      break;
    }
  }
  APPARCH_CHECK(resp.has_value());
  if (!resp.has_value()) return;
  APPARCH_CHECK_EQ(resp.value().status, 200);

  auto c2s = client.send_connect_data(0U, "tunnel ping", false);
  APPARCH_CHECK(c2s.ok());
  if (c2s.ok()) {
    for (auto& p : c2s.value()) to_server.push_back(std::move(p));
  }
  std::string server_rx;
  for (int round = 0; round < 40; ++round) {
    now += 5;
    exchange_once(client, server, now, to_server, to_client);
    std::string chunk = server.take_connect_data(0U);
    if (!chunk.empty()) {
      server_rx = std::move(chunk);
      break;
    }
  }
  APPARCH_CHECK_EQ(server_rx, std::string("tunnel ping"));

  auto s2c = server.send_connect_data(0U, "tunnel pong", false);
  APPARCH_CHECK(s2c.ok());
  if (s2c.ok()) {
    for (auto& p : s2c.value()) to_client.push_back(std::move(p));
  }
  std::string client_rx;
  for (int round = 0; round < 40; ++round) {
    now += 5;
    exchange_once(client, server, now, to_server, to_client);
    std::string chunk = client.take_connect_data(0U);
    if (!chunk.empty()) {
      client_rx = std::move(chunk);
      break;
    }
  }
  APPARCH_CHECK_EQ(client_rx, std::string("tunnel pong"));

  auto c_fin = client.finish_connect(0U);
  APPARCH_CHECK(c_fin.ok());
  if (c_fin.ok()) {
    for (auto& p : c_fin.value()) to_server.push_back(std::move(p));
  }
  for (int round = 0; round < 40 && !server.connect_closed(0U); ++round) {
    now += 5;
    exchange_once(client, server, now, to_server, to_client);
  }
  APPARCH_CHECK(server.connect_closed(0U));
}

APPARCH_TEST_CASE("HTTP/3 over QUIC TLS 1.3 exchanges server pushes") {
  if (!quic_tls_available()) return;
  Http3SessionOptions h3_opts;
  h3_opts.qpack_max_table_capacity = 4096U;
  h3_opts.qpack_blocked_streams = 16U;
  h3_opts.max_push_id = 2U;

  auto cr = QuicTlsSession::create(make_client_options(true));
  auto sr = QuicTlsSession::create(make_server_options());
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client_r = Http3TlsClient::create(std::move(cr).take(), h3_opts);
  auto server_r = Http3TlsServer::create(std::move(sr).take(), h3_opts);
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();

  std::int64_t now = 9500;
  auto c0 = client.start(now);
  auto s0 = server.start(now);
  APPARCH_CHECK(c0.ok() && s0.ok());
  if (!c0.ok() || !s0.ok()) return;
  APPARCH_CHECK(pump_http3_handshake(now, client, server, std::move(c0).take(),
                                     std::move(s0).take()));
  APPARCH_CHECK(client.connected() && server.connected());
  auto max_push = server.client_max_push_id();
  APPARCH_CHECK(max_push.has_value() && max_push.value() == 2U);
  APPARCH_CHECK(!client.increase_max_push_id(1U).ok());

  Http3Request index;
  index.method = "GET";
  index.scheme = "https";
  index.authority = "example.com";
  index.path = "/index.html";
  auto sent = client.submit(index, now);
  APPARCH_CHECK(sent.ok());
  std::vector<std::string> to_server = std::move(sent).take();
  std::vector<std::string> to_client;
  for (int round = 0; round < 40; ++round) {
    now += 5;
    exchange_once(client, server, now, to_server, to_client);
    if (server.pending_request_streams().size() == 1U) break;
  }
  APPARCH_CHECK_EQ(server.pending_request_streams().size(), 1U);
  auto req = server.take_request(0U);
  APPARCH_CHECK(req.ok() && req.value().has_value());

  Http3Request bundle;
  bundle.method = "GET";
  bundle.scheme = "https";
  bundle.authority = "example.com";
  bundle.path = "/bundle.js";
  auto p0 = server.promise_push(0U, bundle, {}, now);
  APPARCH_CHECK(p0.ok() && p0.value() == 0U);
  Http3Request css = bundle;
  css.path = "/style.css";
  auto p1 = server.promise_push(0U, css, {}, now);
  APPARCH_CHECK(p1.ok() && p1.value() == 1U);
  auto flush_promises = server.receive({}, now);
  APPARCH_CHECK(flush_promises.ok());
  if (flush_promises.ok()) {
    for (auto& p : flush_promises.value()) to_client.push_back(std::move(p));
  }
  for (int round = 0; round < 40; ++round) {
    now += 5;
    exchange_once(client, server, now, to_server, to_client);
    if (client.promised_push_ids().size() == 2U) break;
  }
  APPARCH_CHECK_EQ(client.promised_push_ids().size(), 2U);

  auto cancel = client.cancel_push(1U);
  APPARCH_CHECK(cancel.ok());
  if (cancel.ok()) {
    for (auto& p : cancel.value()) to_server.push_back(std::move(p));
  }
  auto flush_cancel = client.receive({}, now);
  APPARCH_CHECK(flush_cancel.ok());
  if (flush_cancel.ok()) {
    for (auto& p : flush_cancel.value()) to_server.push_back(std::move(p));
  }
  for (int round = 0; round < 40; ++round) {
    now += 5;
    exchange_once(client, server, now, to_server, to_client);
    if (!server.submit_push_response(1U, 200, "body{}").ok()) break;
  }
  APPARCH_CHECK(!server.submit_push_response(1U, 200, "body{}").ok());

  auto fulfilled = server.submit_push_response(
      0U, 200, "bundle();", {{"content-type", "application/javascript"}}, now);
  APPARCH_CHECK(fulfilled.ok());
  if (fulfilled.ok()) {
    for (auto& p : fulfilled.value()) to_client.push_back(std::move(p));
  }
  auto main = server.submit_response(0U, 200, "<html/>", {}, now);
  APPARCH_CHECK(main.ok());
  if (main.ok()) {
    for (auto& p : main.value()) to_client.push_back(std::move(p));
  }
  std::optional<Http3PushResponse> got;
  for (int round = 0; round < 40; ++round) {
    now += 5;
    exchange_once(client, server, now, to_server, to_client);
    auto taken = client.take_push_response(0U);
    APPARCH_CHECK(taken.ok());
    if (taken.ok() && taken.value().has_value()) {
      got = std::move(taken.value().value());
      break;
    }
  }
  APPARCH_CHECK(got.has_value());
  if (got.has_value()) {
    APPARCH_CHECK_EQ(got.value().push_id, 0U);
    APPARCH_CHECK_EQ(got.value().request.path, std::string("/bundle.js"));
    APPARCH_CHECK_EQ(got.value().response.status, 200);
    APPARCH_CHECK_EQ(got.value().response.body, std::string("bundle();"));
    APPARCH_CHECK_EQ(got.value().response.fields.size(), 1U);
    APPARCH_CHECK_EQ(got.value().associated_request_streams.size(), 1U);
  }
  auto raised = client.increase_max_push_id(7U);
  APPARCH_CHECK(raised.ok());
  if (raised.ok()) {
    for (auto& p : raised.value()) to_server.push_back(std::move(p));
  }
  for (int round = 0; round < 10; ++round) {
    now += 5;
    exchange_once(client, server, now, to_server, to_client);
    if (server.client_max_push_id().has_value() &&
        server.client_max_push_id().value() == 7U) {
      break;
    }
  }
  APPARCH_CHECK(server.client_max_push_id().has_value() &&
                server.client_max_push_id().value() == 7U);
}

APPARCH_TEST_CASE("HTTP/3 over QUIC TLS 1.3 graceful shutdown drains in-flight request") {
  if (!quic_tls_available()) return;

  Http3SessionOptions h3_opts;
  h3_opts.shutdown_grace_ms = 5000;
  auto client_raw = QuicTlsSession::create(make_client_options(true));
  auto server_raw = QuicTlsSession::create(make_server_options());
  APPARCH_CHECK(client_raw.ok() && server_raw.ok());
  if (!client_raw.ok() || !server_raw.ok()) return;

  auto client_r = Http3TlsClient::create(std::move(client_raw).take(), h3_opts);
  auto server_r = Http3TlsServer::create(std::move(server_raw).take(), h3_opts);
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();

  std::int64_t now = 1000;
  auto c0 = client.start(now);
  auto s0 = server.start(now);
  APPARCH_CHECK(c0.ok() && s0.ok());
  if (!c0.ok() || !s0.ok()) return;
  APPARCH_CHECK(pump_http3_handshake(now, client, server, std::move(c0).take(),
                                     std::move(s0).take()));
  APPARCH_CHECK(client.connected() && server.connected());

  Http3Request r0;
  r0.authority = "localhost";
  r0.path = "/shutdown";
  auto sent = client.submit(r0, now);
  APPARCH_CHECK(sent.ok());
  if (!sent.ok()) return;
  std::vector<std::string> to_server = std::move(sent).take();
  std::vector<std::string> to_client;
  exchange_once(client, server, now + 5, to_server, to_client);
  auto taken = server.take_request(0U);
  APPARCH_CHECK(taken.ok() && taken.value().has_value());
  APPARCH_CHECK_EQ(server.shutdown_phase(), Http3ShutdownPhase::kActive);

  auto shutdown = server.initiate_shutdown(now + 10, 5000);
  APPARCH_CHECK(shutdown.ok());
  if (!shutdown.ok()) return;
  APPARCH_CHECK_EQ(server.shutdown_phase(), Http3ShutdownPhase::kDraining);
  APPARCH_CHECK_EQ(server.draining_request_count(), std::size_t(1U));
  deliver_into(client, shutdown.value(), now + 12, &to_server);
  const auto goaway_id = client.peer_goaway();
  APPARCH_CHECK(goaway_id.has_value());
  if (goaway_id.has_value()) {
    APPARCH_CHECK_EQ(goaway_id.value(), std::uint64_t(4U));
  }
  APPARCH_CHECK_EQ(client.shutdown_phase(), Http3ShutdownPhase::kDraining);
  APPARCH_CHECK(client.retryable_streams().empty());

  exchange_once(client, server, now + 15, to_server, to_client);
  APPARCH_CHECK_EQ(server.shutdown_phase(), Http3ShutdownPhase::kDraining);

  auto resp = server.submit_response(0U, 200, "ok", {}, now + 20);
  APPARCH_CHECK(resp.ok());
  if (!resp.ok()) return;
  to_client.insert(to_client.end(), resp.value().begin(), resp.value().end());
  exchange_once(client, server, now + 25, to_server, to_client);
  auto done = client.take_response(0U);
  APPARCH_CHECK(done.ok() && done.value().has_value());
  if (done.ok() && done.value().has_value()) {
    APPARCH_CHECK_EQ(done.value().value().body, std::string("ok"));
  }

  for (int round = 0; round < 12; ++round) {
    now += 5;
    if (!to_server.empty() && !server.closed() && !server.peer_closed()) {
      std::vector<std::string> batch;
      batch.swap(to_server);
      deliver_into(server, std::move(batch), now, &to_client);
    }
    if (!to_client.empty() && !client.closed() && !client.peer_closed()) {
      std::vector<std::string> batch;
      batch.swap(to_client);
      deliver_into(client, std::move(batch), now, &to_server);
    }
    if (to_server.empty() && to_client.empty()) {
      if (!client.closed() && !client.peer_closed()) {
        auto ca = client.receive({}, now);
        APPARCH_CHECK(ca.ok());
        if (ca.ok()) {
          for (auto& p : ca.value()) to_server.push_back(std::move(p));
        }
      }
      if (!server.closed() && !server.peer_closed()) {
        auto sa = server.receive({}, now);
        APPARCH_CHECK(sa.ok());
        if (sa.ok()) {
          for (auto& p : sa.value()) to_client.push_back(std::move(p));
        }
      }
    }
    if (server.shutdown_phase() == Http3ShutdownPhase::kClosed &&
        client.shutdown_phase() == Http3ShutdownPhase::kClosed) {
      break;
    }
  }
  APPARCH_CHECK_EQ(server.shutdown_phase(), Http3ShutdownPhase::kClosed);
  APPARCH_CHECK_EQ(client.shutdown_phase(), Http3ShutdownPhase::kClosed);
  APPARCH_CHECK(!server.shutdown_timed_out());
  APPARCH_CHECK(!client.shutdown_timed_out());
  APPARCH_CHECK(server.closed() || server.peer_closed());
  APPARCH_CHECK(client.closed() || client.peer_closed());
}

APPARCH_TEST_CASE("HTTP/3 over QUIC TLS 1.3 exchanges RFC 9297 Datagrams") {
  if (!quic_tls_available()) return;
  Http3SessionOptions h3_opts;
  h3_opts.enable_datagram = true;
  h3_opts.enable_connect_protocol = true;
  auto client_tls = make_client_options(true);
  auto server_tls = make_server_options();
  client_tls.transport_parameters.max_datagram_frame_size = 1200U;
  server_tls.transport_parameters.max_datagram_frame_size = 1200U;

  auto cr = QuicTlsSession::create(client_tls);
  auto sr = QuicTlsSession::create(server_tls);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client_r = Http3TlsClient::create(std::move(cr).take(), h3_opts);
  auto server_r = Http3TlsServer::create(std::move(sr).take(), h3_opts);
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();

  std::int64_t now = 11000;
  auto c0 = client.start(now);
  auto s0 = server.start(now);
  APPARCH_CHECK(c0.ok() && s0.ok());
  if (!c0.ok() || !s0.ok()) return;
  APPARCH_CHECK(pump_http3_handshake(now, client, server, std::move(c0).take(),
                                     std::move(s0).take()));
  APPARCH_CHECK(client.connected() && server.connected());
  APPARCH_CHECK(client.datagram_enabled() && server.datagram_enabled());

  auto cs = client.take_peer_settings();
  APPARCH_CHECK(cs.ok() && cs.value().has_value());
  bool negotiated = false;
  if (cs.ok() && cs.value().has_value()) {
    for (const auto& kv : cs.value().value()) {
      if (kv.first == kHttp3SettingH3Datagram && kv.second == 1U) {
        negotiated = true;
      }
    }
  }
  APPARCH_CHECK(negotiated);

  // A CONNECT request keeps both stream halves open (RFC 9297 section 2.1);
  // submit() returns the TLS bridge's packets directly for the caller to pump.
  Http3Request req;
  req.method = "CONNECT";
  req.authority = "example.com:443";
  req.protocol = "websocket";
  const std::uint64_t stream_id = 0U;
  auto submitted = client.submit(req, now);
  APPARCH_CHECK(submitted.ok());
  if (!submitted.ok()) return;
  std::vector<std::string> c2s = std::move(submitted).take();
  std::vector<std::string> s2c;
  for (int round = 0; round < 40; ++round) {
    now += 5;
    exchange_once(client, server, now, c2s, s2c);
    if (server.pending_request_streams().size() == 1U) break;
  }
  APPARCH_CHECK_EQ(server.pending_request_streams().size(), 1U);
  auto accepted = server.submit_response(stream_id, 200);
  APPARCH_CHECK(accepted.ok());
  if (!accepted.ok()) return;
  for (auto& packet : std::move(accepted).take()) s2c.push_back(std::move(packet));
  for (int round = 0; round < 40; ++round) {
    now += 5;
    exchange_once(client, server, now, c2s, s2c);
    if (client.take_connect_response(stream_id).ok()) break;
  }

  auto ping = client.send_datagram(stream_id, "ping", now);
  APPARCH_CHECK(ping.ok());
  if (!ping.ok()) return;
  deliver_into(server, std::move(ping).take(), now, &s2c);
  auto s_rx = server.take_datagrams();
  APPARCH_CHECK(s_rx.ok() && s_rx.value().size() == 1U);
  if (s_rx.ok() && s_rx.value().size() == 1U) {
    APPARCH_CHECK_EQ(s_rx.value()[0].quarter_stream_id, stream_id / 4U);
    APPARCH_CHECK_EQ(s_rx.value()[0].payload, std::string("ping"));
  }

  auto pong = server.send_datagram(stream_id, "pong", now);
  APPARCH_CHECK(pong.ok());
  if (!pong.ok()) return;
  deliver_into(client, std::move(pong).take(), now, &c2s);
  auto c_rx = client.take_datagrams();
  APPARCH_CHECK(c_rx.ok() && c_rx.value().size() == 1U);
  if (c_rx.ok() && c_rx.value().size() == 1U) {
    APPARCH_CHECK_EQ(c_rx.value()[0].quarter_stream_id, stream_id / 4U);
    APPARCH_CHECK_EQ(c_rx.value()[0].payload, std::string("pong"));
  }
}

APPARCH_TEST_CASE("HTTP/3 over QUIC TLS 1.3 exchanges RFC 9218 priorities") {
  if (!quic_tls_available()) return;
  Http3SessionOptions h3_opts;
  auto client_tls = QuicTlsSession::create(make_client_options(true));
  auto server_tls = QuicTlsSession::create(make_server_options());
  APPARCH_CHECK(client_tls.ok() && server_tls.ok());
  if (!client_tls.ok() || !server_tls.ok()) return;
  auto client_r =
      Http3TlsClient::create(std::move(client_tls).take(), h3_opts);
  APPARCH_CHECK(client_r.ok());
  if (!client_r.ok()) return;
  auto server_r =
      Http3TlsServer::create(std::move(server_tls).take(), h3_opts);
  APPARCH_CHECK(server_r.ok());
  if (!server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();

  std::int64_t now = 14000;
  auto c0 = client.start(now);
  auto s0 = server.start(now);
  APPARCH_CHECK(c0.ok() && s0.ok());
  if (!c0.ok() || !s0.ok()) return;
  APPARCH_CHECK(pump_http3_handshake(now, client, server, std::move(c0).take(),
                                     std::move(s0).take()));
  APPARCH_CHECK(client.connected() && server.connected());

  Http3Request req;
  req.authority = "example.com";
  req.path = "/priority";
  req.fields = {{"priority", "u=1, i"}};
  auto submitted = client.submit(req, now);
  APPARCH_CHECK(submitted.ok());
  if (!submitted.ok()) return;
  std::vector<std::string> c2s = std::move(submitted).take();
  std::vector<std::string> s2c;
  for (int round = 0; round < 40; ++round) {
    now += 5;
    exchange_once(client, server, now, c2s, s2c);
    if (server.pending_request_streams().size() == 1U) break;
  }
  APPARCH_CHECK_EQ(server.pending_request_streams().size(), 1U);
  auto initial = server.priority_for_stream(0U);
  APPARCH_CHECK_EQ(initial.urgency, std::uint8_t(1U));
  APPARCH_CHECK(initial.incremental);
  auto next = server.next_response_stream();
  APPARCH_CHECK(next.has_value() && next.value() == 0U);

  auto update = client.set_priority(0U, "u=0, i=?0", now);
  APPARCH_CHECK(update.ok());
  if (!update.ok()) return;
  deliver_into(server, std::move(update).take(), now, &s2c);
  auto updated = server.priority_for_stream(0U);
  APPARCH_CHECK_EQ(updated.urgency, std::uint8_t(0U));
  APPARCH_CHECK(!updated.incremental);
  auto local = client.priority_for_stream(0U);
  APPARCH_CHECK_EQ(local.urgency, std::uint8_t(0U));
  APPARCH_CHECK(!local.incremental);
}
