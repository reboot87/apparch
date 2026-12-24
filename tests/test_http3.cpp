// RFC 9204 QPACK (static table) and RFC 9114 HTTP/3 framing / session tests.
#include "support/test_helpers.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "platform/http3.hpp"
#include "platform/qpack.hpp"

namespace {

using apparch::platform::HpackHeader;
using apparch::platform::Http3Frame;
using apparch::platform::Http3FrameType;
using apparch::platform::Http3Request;
using apparch::platform::Http3Response;
using apparch::platform::Http3Session;
using apparch::platform::Http3SessionOptions;
using apparch::platform::QuicConnection;
using apparch::platform::QuicConnectionOptions;
using apparch::platform::QuicFrame;
using apparch::platform::QuicFrameType;
using apparch::platform::QuicHeader;
using apparch::platform::QuicKeys;
using apparch::platform::kHttp3ControlStreamType;
using apparch::platform::kHttp3SettingMaxFieldSectionSize;
using apparch::platform::kQuicStreamBitFin;
using apparch::platform::kQuicStreamBitLen;
using apparch::platform::kQuicStreamBitOff;
using apparch::platform::qpack_decode_field_section;
using apparch::platform::qpack_decode_prefixed_int;
using apparch::platform::qpack_encode_field_section;
using apparch::platform::qpack_encode_prefixed_int;
using apparch::platform::qpack_static_table_entry;
using apparch::platform::quic_decode_frames;
using apparch::platform::quic_encode_frame;
using apparch::platform::quic_encode_header;
using apparch::platform::quic_encode_packet_number;
using apparch::platform::quic_encode_varint;
using apparch::platform::quic_packet_number_length;
using apparch::platform::quic_protect_packet;
using apparch::platform::quic_unprotect;
using apparch::platform::http3_decode_frame;
using apparch::platform::http3_decode_frames;
using apparch::platform::http3_decode_settings;
using apparch::platform::http3_encode_control_stream;
using apparch::platform::http3_encode_frame;
using apparch::platform::http3_encode_request_headers;
using apparch::platform::http3_encode_response_headers;
using apparch::platform::http3_encode_settings;

std::string unhex(std::string_view text) {
  auto digit = [](char c) -> int {
    return c <= '9' ? c - '0' : (c <= 'f' ? c - 'a' + 10 : c - 'A' + 10);
  };
  std::string out;
  for (std::size_t i = 0U; i + 1U < text.size(); i += 2U) {
    out.push_back(static_cast<char>((digit(text[i]) << 4) | digit(text[i + 1])));
  }
  return out;
}

QuicKeys make_keys(unsigned char seed) {
  QuicKeys keys;
  for (int i = 0; i < 16; ++i) {
    keys.key.push_back(static_cast<char>(seed + i));
    keys.hp.push_back(static_cast<char>(seed + i + 32));
  }
  for (int i = 0; i < 12; ++i) {
    keys.iv.push_back(static_cast<char>(seed + i + 64));
  }
  return keys;
}

QuicConnectionOptions make_peer_options(bool client, const QuicKeys& c2s,
                                        const QuicKeys& s2c) {
  QuicConnectionOptions options;
  options.is_server = !client;
  options.dcid = client ? std::string("server-scid") : std::string("client-scid");
  options.scid = client ? std::string("client-scid") : std::string("server-scid");
  options.read_keys = client ? s2c : c2s;
  options.write_keys = client ? c2s : s2c;
  options.peer_max_data = 65535U;
  options.peer_max_stream_data = 65535U;
  options.max_data = 65535U;
  options.max_stream_data = 65535U;
  options.max_packet_payload = 1200U;
  return options;
}

std::string make_server_packet(const QuicKeys& s2c, std::uint64_t pn,
                               std::uint64_t stream_id, std::uint64_t offset,
                               std::string_view data, bool fin) {
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kStream) |
               kQuicStreamBitOff | kQuicStreamBitLen |
               (fin ? kQuicStreamBitFin : 0U);
  frame.stream_id = stream_id;
  frame.offset = offset;
  frame.fin = fin;
  frame.data.assign(data);
  std::string payload = quic_encode_frame(frame).value();
  QuicHeader hdr;
  hdr.long_header = false;
  hdr.dcid = "client-scid";
  hdr.packet_number = pn;
  auto enc = quic_encode_header(hdr, quic_packet_number_length(pn, 0U),
                                payload.size());
  return quic_protect_packet(s2c, false, enc.value().bytes,
                             enc.value().pn_offset, enc.value().pn_length, pn,
                             payload)
      .value();
}

}  // namespace

APPARCH_TEST_CASE("QPACK static table and prefixed integers") {
  auto first = qpack_static_table_entry(0U);
  APPARCH_CHECK(first.ok());
  APPARCH_CHECK_EQ(first.value().name, std::string(":authority"));
  APPARCH_CHECK_EQ(first.value().value, std::string());
  auto last = qpack_static_table_entry(98U);
  APPARCH_CHECK(last.ok());
  APPARCH_CHECK_EQ(last.value().name, std::string("x-frame-options"));
  APPARCH_CHECK_EQ(last.value().value, std::string("sameorigin"));
  APPARCH_CHECK(!qpack_static_table_entry(99U).ok());

  for (std::uint64_t v : {0ULL, 1ULL, 62ULL, 63ULL, 64ULL, 1000ULL, 16383ULL}) {
    const std::string encoded = qpack_encode_prefixed_int(v, 6U, 0xC0U);
    auto decoded = qpack_decode_prefixed_int(encoded, 0U, 6U);
    APPARCH_CHECK(decoded.ok());
    APPARCH_CHECK_EQ(decoded.value().first, v);
    APPARCH_CHECK_EQ(decoded.value().second, encoded.size());
  }
  APPARCH_CHECK(!qpack_decode_prefixed_int("", 0U, 6U).ok());
}

APPARCH_TEST_CASE("QPACK RFC 9204 Appendix B.1 literal with static name ref") {
  const std::string wire = unhex("0000510b2f696e6465782e68746d6c");
  auto decoded = qpack_decode_field_section(wire);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().size(), 1U);
  APPARCH_CHECK_EQ(decoded.value()[0].name, std::string(":path"));
  APPARCH_CHECK_EQ(decoded.value()[0].value, std::string("/index.html"));

  std::vector<HpackHeader> headers{{":path", "/index.html"}};
  auto encoded = qpack_encode_field_section(headers);
  APPARCH_CHECK(encoded.ok());
  auto roundtrip = qpack_decode_field_section(encoded.value());
  APPARCH_CHECK(roundtrip.ok());
  APPARCH_CHECK_EQ(roundtrip.value()[0].name, headers[0].name);
  APPARCH_CHECK_EQ(roundtrip.value()[0].value, headers[0].value);
}

APPARCH_TEST_CASE("QPACK field section roundtrips and dynamic-table rejection") {
  std::vector<HpackHeader> headers{
      {":method", "GET"},
      {":scheme", "https"},
      {":authority", "example.com"},
      {":path", "/sample/path"},
      {"content-type", "application/json"},
      {"x-custom-token", "opaque-value-123"},
  };
  auto encoded = qpack_encode_field_section(headers);
  APPARCH_CHECK(encoded.ok());
  auto decoded = qpack_decode_field_section(encoded.value());
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().size(), headers.size());
  for (std::size_t i = 0U; i < headers.size(); ++i) {
    APPARCH_CHECK_EQ(decoded.value()[i].name, headers[i].name);
    APPARCH_CHECK_EQ(decoded.value()[i].value, headers[i].value);
  }
  auto empty = qpack_encode_field_section({});
  APPARCH_CHECK(empty.ok());
  APPARCH_CHECK_EQ(empty.value(), std::string("\0\0", 2));
  APPARCH_CHECK_EQ(qpack_decode_field_section(empty.value()).value().size(), 0U);
  APPARCH_CHECK(!qpack_decode_field_section("").ok());
  APPARCH_CHECK(!qpack_decode_field_section(std::string(1, char{0})).ok());
  // Nonzero Required Insert Count -> dynamic table unsupported.
  APPARCH_CHECK(!qpack_decode_field_section(std::string("\1\0", 2)).ok());
  // Post-Base indexed field line (0001xxxx) -> dynamic table unsupported.
  APPARCH_CHECK(!qpack_decode_field_section(std::string("\0\0\x10", 3)).ok());
}

APPARCH_TEST_CASE("HTTP/3 frame layout and SETTINGS roundtrips") {
  Http3Frame data;
  data.type = static_cast<std::uint64_t>(Http3FrameType::kData);
  data.payload = "hello h3";
  auto encoded = http3_encode_frame(data);
  APPARCH_CHECK(encoded.ok());
  APPARCH_CHECK_EQ(encoded.value(), std::string("\0\x08hello h3", 10));
  std::size_t used = 0U;
  auto decoded = http3_decode_frame(encoded.value(), &used);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(used, encoded.value().size());
  APPARCH_CHECK_EQ(decoded.value().type, data.type);
  APPARCH_CHECK_EQ(decoded.value().payload, data.payload);
  APPARCH_CHECK(!http3_decode_frame(unhex("0010616263")).ok());

  Http3Frame goaway;
  goaway.type = static_cast<std::uint64_t>(Http3FrameType::kGoaway);
  goaway.payload = quic_encode_varint(4U).value();
  auto multi = http3_encode_frame(data).value() + http3_encode_frame(goaway).value();
  auto frames = http3_decode_frames(multi);
  APPARCH_CHECK(frames.ok());
  APPARCH_CHECK_EQ(frames.value().size(), 2U);
  APPARCH_CHECK_EQ(frames.value()[1].type,
                   static_cast<std::uint64_t>(Http3FrameType::kGoaway));
  APPARCH_CHECK(!http3_decode_frames(multi + std::string("\0\x10", 2)).ok());

  auto settings = http3_encode_settings(
      {{kHttp3SettingMaxFieldSectionSize, 16384U}, {0x21U, 1U}});
  APPARCH_CHECK(settings.ok());
  auto decoded_settings = http3_decode_settings(settings.value());
  APPARCH_CHECK(decoded_settings.ok());
  APPARCH_CHECK_EQ(decoded_settings.value().size(), 2U);
  APPARCH_CHECK_EQ(decoded_settings.value()[0].first,
                   kHttp3SettingMaxFieldSectionSize);
  APPARCH_CHECK_EQ(decoded_settings.value()[0].second, 16384U);
  APPARCH_CHECK(!http3_decode_settings(
                    quic_encode_varint(6U).value() + quic_encode_varint(1U).value() +
                    quic_encode_varint(6U).value() + quic_encode_varint(2U).value())
                     .ok());

  Http3Frame settings_frame;
  settings_frame.type = static_cast<std::uint64_t>(Http3FrameType::kSettings);
  settings_frame.payload = settings.value();
  auto control = http3_encode_control_stream({settings_frame});
  APPARCH_CHECK(control.ok());
  APPARCH_CHECK_EQ(control.value().substr(0, 1), std::string(1, char{0}));
  auto control_frames = http3_decode_frames(control.value().substr(1));
  APPARCH_CHECK(control_frames.ok());
  APPARCH_CHECK_EQ(control_frames.value().size(), 1U);
  APPARCH_CHECK_EQ(control_frames.value()[0].type,
                   static_cast<std::uint64_t>(Http3FrameType::kSettings));
}

APPARCH_TEST_CASE("HTTP/3 pseudo-header helpers") {
  auto req = http3_encode_request_headers("POST", "https", "example.com",
                                          "/api", {{"content-type", "text/plain"}});
  APPARCH_CHECK(req.ok());
  APPARCH_CHECK_EQ(req.value().size(), 5U);
  APPARCH_CHECK_EQ(req.value()[0].name, std::string(":method"));
  APPARCH_CHECK_EQ(req.value()[0].value, std::string("POST"));
  APPARCH_CHECK_EQ(req.value()[2].name, std::string(":authority"));
  APPARCH_CHECK_EQ(req.value()[4].name, std::string("content-type"));
  auto resp = http3_encode_response_headers(200, {{"content-length", "5"}});
  APPARCH_CHECK(resp.ok());
  APPARCH_CHECK_EQ(resp.value()[0].name, std::string(":status"));
  APPARCH_CHECK_EQ(resp.value()[0].value, std::string("200"));
}

APPARCH_TEST_CASE("HTTP/3 session request and response over QUIC") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client_quic = QuicConnection::create(make_peer_options(true, c2s, s2c));
  APPARCH_CHECK(client_quic.ok());
  auto session = Http3Session::create(std::move(client_quic.value()));
  APPARCH_CHECK(session.ok());

  // Client control stream carries stream type 0x00 + SETTINGS.
  auto control_packets = session.value().drain(0);
  APPARCH_CHECK(control_packets.ok());
  APPARCH_CHECK(!control_packets.value().empty());
  auto control_frames =
      quic_unprotect(c2s, control_packets.value().front(), 11U, 0U);
  APPARCH_CHECK(control_frames.ok());
  auto control_quic_frames = quic_decode_frames(control_frames.value().payload);
  APPARCH_CHECK(control_quic_frames.ok());
  APPARCH_CHECK_EQ(control_quic_frames.value().size(), 1U);
  const std::string& control_stream_bytes =
      control_quic_frames.value().front().data;
  APPARCH_CHECK_EQ(static_cast<unsigned char>(control_stream_bytes[0]), 0U);
  auto control_decoded =
      http3_decode_frames(control_stream_bytes.substr(1));
  APPARCH_CHECK(control_decoded.ok());
  APPARCH_CHECK_EQ(control_decoded.value().size(), 1U);
  auto control_settings =
      http3_decode_settings(control_decoded.value().front().payload);
  APPARCH_CHECK(control_settings.ok());
  APPARCH_CHECK_EQ(control_settings.value().front().first,
                   kHttp3SettingMaxFieldSectionSize);

  Http3Request request;
  request.method = "GET";
  request.scheme = "https";
  request.authority = "example.com";
  request.path = "/index.html";
  auto req_packets = session.value().submit(request);
  APPARCH_CHECK(req_packets.ok());
  APPARCH_CHECK(!req_packets.value().empty());
  APPARCH_CHECK_EQ(session.value().next_stream_id(), 4U);

  // Feed server control stream (id 3) with SETTINGS.
  Http3Frame server_settings;
  server_settings.type = static_cast<std::uint64_t>(Http3FrameType::kSettings);
  server_settings.payload = http3_encode_settings(
      {{kHttp3SettingMaxFieldSectionSize, 32768U}}).value();
  const std::string server_control =
      std::string(1, char{0}) + http3_encode_frame(server_settings).value();
  APPARCH_CHECK(session.value()
                    .receive_packet(make_server_packet(s2c, 0U, 3U, 0U, server_control, true))
                    .ok());
  auto peer_settings = session.value().take_peer_settings();
  APPARCH_CHECK(peer_settings.ok());
  APPARCH_CHECK(peer_settings.value().has_value());
  APPARCH_CHECK_EQ(peer_settings.value().value().front().second, 32768U);

  // Feed response HEADERS + DATA on request stream 0.
  auto resp_fields =
      http3_encode_response_headers(200, {{"content-type", "text/plain"}});
  APPARCH_CHECK(resp_fields.ok());
  auto qpack_headers = qpack_encode_field_section(resp_fields.value());
  APPARCH_CHECK(qpack_headers.ok());
  std::string response_payload =
      http3_encode_frame({static_cast<std::uint64_t>(Http3FrameType::kHeaders),
                          qpack_headers.value()})
          .value() +
      http3_encode_frame({static_cast<std::uint64_t>(Http3FrameType::kData),
                          "hello from h3"})
          .value();
  APPARCH_CHECK(session.value()
                    .receive_packet(make_server_packet(s2c, 1U, 0U, 0U, response_payload, true))
                    .ok());
  auto response = session.value().take_response(0U);
  APPARCH_CHECK(response.ok());
  APPARCH_CHECK(response.value().has_value());
  APPARCH_CHECK_EQ(response.value().value().status, 200);
  APPARCH_CHECK_EQ(response.value().value().body, std::string("hello from h3"));
  APPARCH_CHECK_EQ(response.value().value().fields.size(), 1U);
  APPARCH_CHECK_EQ(response.value().value().fields[0].name,
                   std::string("content-type"));
  APPARCH_CHECK(!session.value().take_response(0U).value().has_value());

  // ACKs are generated for received server packets.
  auto ack_packets = session.value().drain(0);
  APPARCH_CHECK(ack_packets.ok());
  APPARCH_CHECK(!ack_packets.value().empty());
}

APPARCH_TEST_CASE("HTTP/3 session splits response frames across packets") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client_quic = QuicConnection::create(make_peer_options(true, c2s, s2c));
  APPARCH_CHECK(client_quic.ok());
  auto session = Http3Session::create(std::move(client_quic.value()));
  APPARCH_CHECK(session.ok());

  Http3Request request;
  request.path = "/chunked";
  APPARCH_CHECK(session.value().submit(request).ok());

  auto resp_fields = http3_encode_response_headers(206);
  APPARCH_CHECK(resp_fields.ok());
  auto qpack_headers = qpack_encode_field_section(resp_fields.value());
  APPARCH_CHECK(qpack_headers.ok());
  const std::string headers_frame =
      http3_encode_frame({static_cast<std::uint64_t>(Http3FrameType::kHeaders),
                          qpack_headers.value()})
          .value();
  const std::string data_frame =
      http3_encode_frame({static_cast<std::uint64_t>(Http3FrameType::kData),
                          "chunk-body"})
          .value();
  APPARCH_CHECK(session.value()
                    .receive_packet(make_server_packet(s2c, 0U, 0U, 0U,
                                                       headers_frame.substr(0, 3),
                                                       false))
                    .ok());
  APPARCH_CHECK(!session.value().take_response(0U).value().has_value());
  APPARCH_CHECK(session.value()
                    .receive_packet(make_server_packet(s2c, 1U, 0U, 3U,
                                                       headers_frame.substr(3) +
                                                           data_frame,
                                                       true))
                    .ok());
  auto response = session.value().take_response(0U);
  APPARCH_CHECK(response.ok());
  APPARCH_CHECK(response.value().has_value());
  APPARCH_CHECK_EQ(response.value().value().status, 206);
  APPARCH_CHECK_EQ(response.value().value().body, std::string("chunk-body"));
}
