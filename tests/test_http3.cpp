// RFC 9204 QPACK (static and dynamic table) and RFC 9114 HTTP/3 tests.
#include "support/test_helpers.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/diagnostics/test.hpp"
#include "platform/http3.hpp"
#include "platform/qpack.hpp"

namespace {

using apparch::platform::HpackHeader;
using apparch::platform::Http3Datagram;
using apparch::platform::Http3Frame;
using apparch::platform::Http3FrameType;
using apparch::platform::Http3Priority;
using apparch::platform::http3_decode_priority_field;
using apparch::platform::http3_decode_priority_update;
using apparch::platform::http3_encode_priority_field;
using apparch::platform::http3_encode_priority_update;
using apparch::platform::Http3PushResponse;
using apparch::platform::Http3Request;
using apparch::platform::Http3Response;
using apparch::platform::Http3ServerSession;
using apparch::platform::Http3Session;
using apparch::platform::Http3ShutdownPhase;
using apparch::platform::Http3SessionOptions;
using apparch::platform::QuicConnection;
using apparch::platform::QuicConnectionOptions;
using apparch::platform::QuicFrame;
using apparch::platform::QuicFrameType;
using apparch::platform::QuicHeader;
using apparch::platform::QuicKeys;
using apparch::platform::kHttp3ControlStreamType;
using apparch::platform::kHttp3DatagramError;
using apparch::platform::kHttp3NoError;
using apparch::platform::kHttp3RequestCancelled;
using apparch::platform::kHttp3SettingEnableConnectProtocol;
using apparch::platform::kHttp3SettingH3Datagram;
using apparch::platform::kHttp3SettingMaxFieldSectionSize;
using apparch::platform::kHttp3SettingQpackBlockedStreams;
using apparch::platform::kHttp3SettingQpackMaxTableCapacity;
using apparch::platform::kQpackDecoderStreamType;
using apparch::platform::kQpackEncoderStreamType;
using apparch::platform::QpackDecoder;
using apparch::platform::QpackDecoderInstruction;
using apparch::platform::QpackDecoderOpcode;
using apparch::platform::QpackDynamicTable;
using apparch::platform::QpackEncoder;
using apparch::platform::QpackEncoderInstruction;
using apparch::platform::QpackEncoderOpcode;
using apparch::platform::QpackFieldSectionPrefix;
using apparch::platform::qpack_decode_decoder_stream;
using apparch::platform::qpack_decode_decoder_stream_prefix;
using apparch::platform::qpack_decode_encoder_stream;
using apparch::platform::qpack_decode_encoder_stream_prefix;
using apparch::platform::qpack_decode_field_section_prefix;
using apparch::platform::qpack_encode_decoder_instruction;
using apparch::platform::qpack_encode_encoder_instruction;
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
using apparch::platform::http3_decode_datagram;
using apparch::platform::http3_decode_frames;
using apparch::platform::http3_decode_settings;
using apparch::platform::http3_decode_cancel_push;
using apparch::platform::http3_decode_max_push_id;
using apparch::platform::http3_decode_push_promise;
using apparch::platform::http3_encode_cancel_push;
using apparch::platform::http3_encode_connect_headers;
using apparch::platform::http3_encode_control_stream;
using apparch::platform::http3_encode_frame;
using apparch::platform::http3_encode_max_push_id;
using apparch::platform::http3_encode_push_promise;
using apparch::platform::http3_encode_push_stream;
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

  // RFC 9114 section 4.4 CONNECT and RFC 9220 Extended CONNECT.
  auto plain = http3_encode_connect_headers("example.com:443");
  APPARCH_CHECK(plain.ok());
  APPARCH_CHECK_EQ(plain.value().size(), 2U);
  APPARCH_CHECK_EQ(plain.value()[0].name, std::string(":method"));
  APPARCH_CHECK_EQ(plain.value()[0].value, std::string("CONNECT"));
  APPARCH_CHECK_EQ(plain.value()[1].name, std::string(":authority"));
  APPARCH_CHECK_EQ(plain.value()[1].value, std::string("example.com:443"));
  auto extended =
      http3_encode_connect_headers("example.com:443", "websocket", {{"x-tag", "v"}});
  APPARCH_CHECK(extended.ok());
  APPARCH_CHECK_EQ(extended.value().size(), 4U);
  APPARCH_CHECK_EQ(extended.value()[2].name, std::string(":protocol"));
  APPARCH_CHECK_EQ(extended.value()[2].value, std::string("websocket"));
  APPARCH_CHECK_EQ(extended.value()[3].name, std::string("x-tag"));
  APPARCH_CHECK(!http3_encode_request_headers("CONNECT", "https", "example.com",
                                              "/", {}, "websocket")
                     .ok());
  APPARCH_CHECK(!http3_encode_request_headers("CONNECT", "", "", "/").ok());
  APPARCH_CHECK(!http3_encode_request_headers("GET", "https", "example.com",
                                              "/", {}, "websocket")
                     .ok());
  auto setting = http3_encode_settings({{kHttp3SettingEnableConnectProtocol, 1U}});
  APPARCH_CHECK(setting.ok());
  auto decoded_setting = http3_decode_settings(setting.value());
  APPARCH_CHECK(decoded_setting.ok());
  APPARCH_CHECK_EQ(decoded_setting.value().size(), 1U);
  APPARCH_CHECK_EQ(decoded_setting.value()[0].first,
                   kHttp3SettingEnableConnectProtocol);
  APPARCH_CHECK_EQ(decoded_setting.value()[0].second, 1U);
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

APPARCH_TEST_CASE("QPACK encoder and decoder stream instructions round-trip") {
  // RFC 9204 Appendix B.2: Set Dynamic Table Capacity 4096 -> 0x3fe11f.
  QpackEncoderInstruction capacity;
  capacity.opcode = QpackEncoderOpcode::kSetDynamicTableCapacity;
  capacity.capacity = 4096U;
  auto cap_bytes = qpack_encode_encoder_instruction(capacity);
  APPARCH_CHECK(cap_bytes.ok());
  APPARCH_CHECK_EQ(cap_bytes.value(), unhex("3fe11f"));
  auto cap_decoded = qpack_decode_encoder_stream(cap_bytes.value());
  APPARCH_CHECK(cap_decoded.ok());
  APPARCH_CHECK_EQ(cap_decoded.value().size(), 1U);
  APPARCH_CHECK_EQ(cap_decoded.value()[0].capacity, 4096U);

  // Insert With Static Name Reference index 1 (":path"), value "/index.html".
  QpackEncoderInstruction insert_ref;
  insert_ref.opcode = QpackEncoderOpcode::kInsertWithNameReference;
  insert_ref.static_ref = true;
  insert_ref.name_index = 1U;
  insert_ref.value = "/index.html";
  auto ref_bytes = qpack_encode_encoder_instruction(insert_ref);
  APPARCH_CHECK(ref_bytes.ok());
  APPARCH_CHECK_EQ(ref_bytes.value(), unhex("c10b2f696e6465782e68746d6c"));
  auto ref_decoded = qpack_decode_encoder_stream(ref_bytes.value());
  APPARCH_CHECK(ref_decoded.ok());
  APPARCH_CHECK_EQ(ref_decoded.value().size(), 1U);
  APPARCH_CHECK_EQ(ref_decoded.value()[0].name_index, 1U);
  APPARCH_CHECK(ref_decoded.value()[0].static_ref);
  APPARCH_CHECK_EQ(ref_decoded.value()[0].value, std::string("/index.html"));

  // Insert With Literal Name and Duplicate.
  QpackEncoderInstruction insert_lit;
  insert_lit.opcode = QpackEncoderOpcode::kInsertWithLiteralName;
  insert_lit.name = "custom-key";
  insert_lit.value = "custom-value";
  auto lit_bytes = qpack_encode_encoder_instruction(insert_lit);
  APPARCH_CHECK(lit_bytes.ok());
  QpackEncoderInstruction duplicate;
  duplicate.opcode = QpackEncoderOpcode::kDuplicate;
  duplicate.name_index = 0U;
  auto dup_bytes = qpack_encode_encoder_instruction(duplicate);
  APPARCH_CHECK(dup_bytes.ok());
  APPARCH_CHECK_EQ(dup_bytes.value(), std::string("\0", 1));
  auto mixed = qpack_decode_encoder_stream(lit_bytes.value() + dup_bytes.value());
  APPARCH_CHECK(mixed.ok());
  APPARCH_CHECK_EQ(mixed.value().size(), 2U);
  APPARCH_CHECK_EQ(mixed.value()[0].name, std::string("custom-key"));
  APPARCH_CHECK_EQ(mixed.value()[0].value, std::string("custom-value"));
  APPARCH_CHECK_EQ(mixed.value()[1].opcode, QpackEncoderOpcode::kDuplicate);
  APPARCH_CHECK_EQ(mixed.value()[1].name_index, 0U);

  // Prefix parsing tolerates trailing incomplete instruction bytes.
  const std::string partial = cap_bytes.value() + std::string("\x81\x20", 2);
  std::size_t consumed = 0U;
  auto prefix = qpack_decode_encoder_stream_prefix(partial, &consumed);
  APPARCH_CHECK(prefix.ok());
  APPARCH_CHECK_EQ(consumed, cap_bytes.value().size());
  APPARCH_CHECK_EQ(prefix.value().size(), 1U);
  APPARCH_CHECK(!qpack_decode_encoder_stream(partial).ok());

  // Decoder stream instructions.
  QpackDecoderInstruction inc;
  inc.opcode = QpackDecoderOpcode::kInsertCountIncrement;
  inc.value = 3U;
  QpackDecoderInstruction ack;
  ack.opcode = QpackDecoderOpcode::kSectionAcknowledgment;
  ack.value = 4U;
  QpackDecoderInstruction cancel;
  cancel.opcode = QpackDecoderOpcode::kStreamCancellation;
  cancel.value = 8U;
  auto dec_bytes = qpack_encode_decoder_instruction(inc).value() +
                   qpack_encode_decoder_instruction(ack).value() +
                   qpack_encode_decoder_instruction(cancel).value();
  APPARCH_CHECK_EQ(dec_bytes, unhex("038448"));
  std::size_t dec_consumed = 0U;
  auto dec_prefix = qpack_decode_decoder_stream_prefix(dec_bytes, &dec_consumed);
  APPARCH_CHECK(dec_prefix.ok());
  APPARCH_CHECK_EQ(dec_consumed, dec_bytes.size());
  APPARCH_CHECK_EQ(dec_prefix.value().size(), 3U);
  APPARCH_CHECK_EQ(dec_prefix.value()[0].value, 3U);
  APPARCH_CHECK_EQ(dec_prefix.value()[1].value, 4U);
  APPARCH_CHECK_EQ(dec_prefix.value()[2].value, 8U);
}

APPARCH_TEST_CASE("QPACK RFC 9204 Appendix B.2 and B.3 wire vectors") {
  // Set Dynamic Table Capacity = 220 -> 3fbd01.
  QpackEncoderInstruction cap;
  cap.opcode = QpackEncoderOpcode::kSetDynamicTableCapacity;
  cap.capacity = 220U;
  auto cap_bytes = qpack_encode_encoder_instruction(cap);
  APPARCH_CHECK(cap_bytes.ok());
  APPARCH_CHECK_EQ(cap_bytes.value(), unhex("3fbd01"));

  QpackEncoder encoder(220U);
  QpackDecoder decoder(220U);
  APPARCH_CHECK(decoder.receive_encoder_stream(unhex("3fbd01")).ok());
  APPARCH_CHECK(encoder.set_capacity(220U).ok());

  // Insert With Name Reference: static :authority -> "www.example.com".
  QpackEncoderInstruction ins0;
  ins0.opcode = QpackEncoderOpcode::kInsertWithNameReference;
  ins0.static_ref = true;
  ins0.name_index = 0U;
  ins0.value = "www.example.com";
  auto ins0_bytes = qpack_encode_encoder_instruction(ins0);
  APPARCH_CHECK(ins0_bytes.ok());
  APPARCH_CHECK_EQ(ins0_bytes.value(),
                   unhex("c00f7777772e6578616d706c652e636f6d"));

  QpackEncoderInstruction ins1;
  ins1.opcode = QpackEncoderOpcode::kInsertWithNameReference;
  ins1.static_ref = true;
  ins1.name_index = 1U;
  ins1.value = "/sample/path";
  auto ins1_bytes = qpack_encode_encoder_instruction(ins1);
  APPARCH_CHECK(ins1_bytes.ok());
  APPARCH_CHECK_EQ(ins1_bytes.value(),
                   unhex("c10c2f73616d706c652f70617468"));

  auto inserted = decoder.receive_encoder_stream(ins0_bytes.value() +
                                                 ins1_bytes.value());
  APPARCH_CHECK(inserted.ok());
  APPARCH_CHECK_EQ(inserted.value(), 2U);
  APPARCH_CHECK_EQ(decoder.entry_count(), 2U);
  // Table size: (10+15+32) + (5+12+32) = 57 + 49 = 106 (RFC Appendix B.2).
  // Field section: RIC=2, Base=0 (sign=1, delta=1) + two post-base lines.
  auto section = decoder.decode_field_section(unhex("03811011"));
  APPARCH_CHECK(section.ok());
  APPARCH_CHECK(section.value().has_value());
  if (section.value().has_value()) {
    APPARCH_CHECK_EQ(section.value().value().size(), 2U);
    APPARCH_CHECK_EQ(section.value().value()[0].name, std::string(":authority"));
    APPARCH_CHECK_EQ(section.value().value()[0].value,
                     std::string("www.example.com"));
    APPARCH_CHECK_EQ(section.value().value()[1].name, std::string(":path"));
    APPARCH_CHECK_EQ(section.value().value()[1].value,
                     std::string("/sample/path"));
  }

  // Decoder stream: Section Acknowledgment (stream=4) -> 84.
  QpackDecoderInstruction ack;
  ack.opcode = QpackDecoderOpcode::kSectionAcknowledgment;
  ack.value = 4U;
  auto ack_bytes = qpack_encode_decoder_instruction(ack);
  APPARCH_CHECK(ack_bytes.ok());
  APPARCH_CHECK_EQ(ack_bytes.value(), unhex("84"));

  // B.3: Insert With Literal Name (custom-key=custom-value) and Increment(1).
  QpackEncoderInstruction ins2;
  ins2.opcode = QpackEncoderOpcode::kInsertWithLiteralName;
  ins2.name = "custom-key";
  ins2.value = "custom-value";
  auto ins2_bytes = qpack_encode_encoder_instruction(ins2);
  APPARCH_CHECK(ins2_bytes.ok());
  APPARCH_CHECK_EQ(
      ins2_bytes.value(),
      unhex("4a637573746f6d2d6b65790c637573746f6d2d76616c7565"));
  APPARCH_CHECK(decoder.receive_encoder_stream(ins2_bytes.value()).ok());
  APPARCH_CHECK_EQ(decoder.entry_count(), 3U);
  QpackDecoderInstruction inc;
  inc.opcode = QpackDecoderOpcode::kInsertCountIncrement;
  inc.value = 1U;
  auto inc_bytes = qpack_encode_decoder_instruction(inc);
  APPARCH_CHECK(inc_bytes.ok());
  APPARCH_CHECK_EQ(inc_bytes.value(), unhex("01"));
}

APPARCH_TEST_CASE("QPACK dynamic table eviction and relative indices") {
  QpackDynamicTable table(100U);
  APPARCH_CHECK(table.insert("custom-key", "custom-value"));  // 10+12+32=54
  APPARCH_CHECK_EQ(table.insert_count(), 1U);
  APPARCH_CHECK_EQ(table.size(), 54U);
  APPARCH_CHECK_EQ(table.entry_count(), 1U);
  APPARCH_CHECK(table.insert("x", "y"));  // 1+1+32=34, total 88 <= 100
  APPARCH_CHECK_EQ(table.insert_count(), 2U);
  APPARCH_CHECK_EQ(table.size(), 88U);
  const auto* newest = table.relative(0U);
  APPARCH_CHECK(newest != nullptr);
  APPARCH_CHECK_EQ(newest->name, std::string("x"));
  const auto* oldest = table.relative(1U);
  APPARCH_CHECK(oldest != nullptr);
  APPARCH_CHECK_EQ(oldest->name, std::string("custom-key"));
  APPARCH_CHECK(table.entry(0U) == oldest);
  APPARCH_CHECK(table.entry(2U) == nullptr);
  // Adding a 54-byte entry evicts the oldest (54+34+54 > 100; drop 54).
  APPARCH_CHECK(table.insert("custom-key", "custom-value"));
  APPARCH_CHECK_EQ(table.insert_count(), 3U);
  APPARCH_CHECK_EQ(table.entry_count(), 2U);
  APPARCH_CHECK_EQ(table.entry(0U), nullptr);
  APPARCH_CHECK_EQ(table.size(), 88U);
  APPARCH_CHECK(!QpackDynamicTable(40U).insert("custom-key", "custom-value"));
}

APPARCH_TEST_CASE("QPACK field section prefix wrapped RIC and signed Base") {
  // RFC 9204 section 4.5.1.1/4.5.1.2: max_entries=64 -> full_range=128.
  // total_inserts=10 -> MaxValue=74, MaxWrapped=0.
  // EncInsertCount=2 -> RIC=1, Sign=0 Delta=0 -> Base=1.
  auto p1 = qpack_decode_field_section_prefix(unhex("0200"), 64U, 10U);
  APPARCH_CHECK(p1.ok());
  APPARCH_CHECK_EQ(p1.value().required_insert_count, 1U);
  APPARCH_CHECK_EQ(p1.value().base, 1U);
  APPARCH_CHECK_EQ(p1.value().encoded_size, 2U);

  // EncInsertCount=3 -> RIC=2, Sign=1 Delta=0 -> Base=2-0-1=1.
  auto p2 = qpack_decode_field_section_prefix(unhex("0380"), 64U, 10U);
  APPARCH_CHECK(p2.ok());
  APPARCH_CHECK_EQ(p2.value().required_insert_count, 2U);
  APPARCH_CHECK_EQ(p2.value().base, 1U);

  // EncInsertCount=4 -> RIC=3, Sign=0 Delta=2 -> Base=3+2=5.
  auto p3 = qpack_decode_field_section_prefix(unhex("0402"), 64U, 10U);
  APPARCH_CHECK(p3.ok());
  APPARCH_CHECK_EQ(p3.value().required_insert_count, 3U);
  APPARCH_CHECK_EQ(p3.value().base, 5U);

  // Zero RIC ignores Delta Base sign (Base=0).
  auto p4 = qpack_decode_field_section_prefix(unhex("0000"), 64U, 10U);
  APPARCH_CHECK(p4.ok());
  APPARCH_CHECK_EQ(p4.value().required_insert_count, 0U);
  APPARCH_CHECK_EQ(p4.value().base, 0U);
  // EncInsertCount=1 with MaxWrapped=0 decodes to RIC=0 -> invalid.
  APPARCH_CHECK(!qpack_decode_field_section_prefix(unhex("0100"), 64U, 10U).ok());
  // Sign=1 with Delta >= RIC -> negative Base.
  APPARCH_CHECK(!qpack_decode_field_section_prefix(unhex("0281"), 64U, 10U).ok());
  APPARCH_CHECK(!qpack_decode_field_section_prefix("", 64U, 10U).ok());
}

APPARCH_TEST_CASE("QPACK encoder and decoder dynamic table round-trip") {
  QpackEncoder encoder(1024U);
  QpackDecoder decoder(1024U);
  auto cap = encoder.set_capacity(1024U);
  APPARCH_CHECK(cap.ok());
  auto cap_applied = decoder.receive_encoder_stream(cap.value());
  APPARCH_CHECK(cap_applied.ok());
  APPARCH_CHECK_EQ(cap_applied.value(), 0U);
  APPARCH_CHECK_EQ(decoder.capacity(), 1024U);

  std::vector<HpackHeader> headers{
      {":method", "GET"},
      {":scheme", "https"},
      {":authority", "example.com"},
      {":path", "/index.html"},
      {"content-type", "application/json"},
      {"x-custom-token", "opaque-value-123"},
      {"x-other", "value-2"},
      {"x-third", "value-3"},
  };
  auto first = encoder.encode_field_section(headers);
  APPARCH_CHECK(first.ok());
  APPARCH_CHECK(!first.value().encoder_stream.empty());
  APPARCH_CHECK_EQ(encoder.insert_count(), 3U);
  auto first_applied =
      decoder.receive_encoder_stream(first.value().encoder_stream);
  APPARCH_CHECK(first_applied.ok());
  APPARCH_CHECK_EQ(first_applied.value(), 3U);
  auto decoded = decoder.decode_field_section(first.value().field_section);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK(decoded.value().has_value());
  APPARCH_CHECK_EQ(decoded.value().value().size(), headers.size());
  for (std::size_t i = 0U; i < headers.size(); ++i) {
    APPARCH_CHECK_EQ(decoded.value().value()[i].name, headers[i].name);
    APPARCH_CHECK_EQ(decoded.value().value()[i].value, headers[i].value);
  }
  APPARCH_CHECK_EQ(decoder.insert_count(), 3U);
  APPARCH_CHECK_EQ(decoder.entry_count(), 3U);

  // Second section reuses a dynamic entry; Insert Count Increment lets the
  // encoder acknowledge insertions and keep the table in sync.
  QpackDecoderInstruction ack;
  ack.opcode = QpackDecoderOpcode::kInsertCountIncrement;
  ack.value = 3U;
  auto ack_bytes = qpack_encode_decoder_instruction(ack);
  APPARCH_CHECK(ack_bytes.ok());
  APPARCH_CHECK(encoder.receive_decoder_stream(ack_bytes.value()).ok());
  APPARCH_CHECK_EQ(encoder.known_received_count(), 3U);
  auto second = encoder.encode_field_section(
      {{"x-custom-token", "opaque-value-123"}, {"content-type", "text/plain"}});
  APPARCH_CHECK(second.ok());
  auto second_applied =
      decoder.receive_encoder_stream(second.value().encoder_stream);
  APPARCH_CHECK(second_applied.ok());
  APPARCH_CHECK_EQ(second_applied.value(), 0U);
  auto decoded2 = decoder.decode_field_section(second.value().field_section);
  APPARCH_CHECK(decoded2.ok());
  APPARCH_CHECK(decoded2.value().has_value());
  APPARCH_CHECK_EQ(decoded2.value().value().size(), 2U);
  APPARCH_CHECK_EQ(decoded2.value().value()[0].name,
                   std::string("x-custom-token"));
  APPARCH_CHECK_EQ(decoded2.value().value()[1].value, std::string("text/plain"));
}

APPARCH_TEST_CASE("QPACK blocked field section decodes after insertions") {
  QpackEncoder encoder(1024U);
  QpackDecoder decoder(1024U);
  auto cap = encoder.set_capacity(1024U);
  APPARCH_CHECK(cap.ok());
  auto cap_applied = decoder.receive_encoder_stream(cap.value());
  APPARCH_CHECK(cap_applied.ok());
  auto encoded = encoder.encode_field_section(
      {{"x-blocked-name", "x-blocked-value"}});
  APPARCH_CHECK(encoded.ok());
  APPARCH_CHECK_EQ(encoder.insert_count(), 1U);
  // Field section arrives before the encoder stream: blocked, not an error.
  auto blocked = decoder.decode_field_section(encoded.value().field_section);
  APPARCH_CHECK(blocked.ok());
  APPARCH_CHECK(!blocked.value().has_value());
  APPARCH_CHECK_EQ(decoder.insert_count(), 0U);
  // Once the encoder-stream insertion arrives, retry succeeds.
  auto applied = decoder.receive_encoder_stream(encoded.value().encoder_stream);
  APPARCH_CHECK(applied.ok());
  APPARCH_CHECK_EQ(applied.value(), 1U);
  auto unblocked = decoder.decode_field_section(encoded.value().field_section);
  APPARCH_CHECK(unblocked.ok());
  APPARCH_CHECK(unblocked.value().has_value());
  APPARCH_CHECK_EQ(unblocked.value().value().size(), 1U);
  APPARCH_CHECK_EQ(unblocked.value().value()[0].name,
                   std::string("x-blocked-name"));
  APPARCH_CHECK_EQ(unblocked.value().value()[0].value,
                   std::string("x-blocked-value"));
}

APPARCH_TEST_CASE("QPACK post-base indexed and name-reference field lines") {
  QpackDecoder decoder(2048U);
  auto cap_set = qpack_encode_encoder_instruction(
      {QpackEncoderOpcode::kSetDynamicTableCapacity, 2048U, 0U, true, {}, {}});
  APPARCH_CHECK(cap_set.ok());
  auto cap_applied = decoder.receive_encoder_stream(cap_set.value());
  APPARCH_CHECK(cap_applied.ok());
  APPARCH_CHECK_EQ(cap_applied.value(), 0U);
  QpackEncoderInstruction ins;
  ins.opcode = QpackEncoderOpcode::kInsertWithLiteralName;
  ins.name = "custom-key";
  ins.value = "custom-value";
  auto i0 = qpack_encode_encoder_instruction(ins);
  ins.name = "other-key";
  ins.value = "other-value";
  auto i1 = qpack_encode_encoder_instruction(ins);
  ins.name = "third-key";
  ins.value = "third-value";
  auto i2 = qpack_encode_encoder_instruction(ins);
  auto inserted = decoder.receive_encoder_stream(i0.value() + i1.value() +
                                                 i2.value());
  APPARCH_CHECK(inserted.ok());
  APPARCH_CHECK_EQ(inserted.value(), 3U);
  // Prefix: EncInsertCount=4 -> RIC=4-1=3 (max_entries=64, total_inserts=3),
  // Delta Base=0, Sign=1 -> Base=3-0-1=2. Post-base index 0 => abs 2.
  const std::string prefix = unhex("0480");
  const std::string post_base_indexed = prefix + unhex("10");  // 0001 Index(0)
  auto indexed = decoder.decode_field_section(post_base_indexed);
  APPARCH_CHECK(indexed.ok());
  APPARCH_CHECK(indexed.value().has_value());
  APPARCH_CHECK_EQ(indexed.value().value().size(), 1U);
  APPARCH_CHECK_EQ(indexed.value().value()[0].name, std::string("third-key"));
  APPARCH_CHECK_EQ(indexed.value().value()[0].value, std::string("third-value"));
  // Post-base name reference: 0000 N NameIdx(0) + value string "new".
  const std::string post_base_name = prefix + unhex("00") + unhex("036e6577");
  auto named = decoder.decode_field_section(post_base_name);
  APPARCH_CHECK(named.ok());
  APPARCH_CHECK(named.value().has_value());
  APPARCH_CHECK_EQ(named.value().value()[0].name, std::string("third-key"));
  APPARCH_CHECK_EQ(named.value().value()[0].value, std::string("new"));
}

APPARCH_TEST_CASE("HTTP/3 session uses QPACK dynamic table and QPACK streams") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client_quic = QuicConnection::create(make_peer_options(true, c2s, s2c));
  APPARCH_CHECK(client_quic.ok());
  Http3SessionOptions options;
  options.qpack_max_table_capacity = 1024U;
  auto session = Http3Session::create(std::move(client_quic.value()), options);
  APPARCH_CHECK(session.ok());

  // drain() emits control stream (id 2) and QPACK encoder stream (id 6).
  auto initial = session.value().drain(0);
  APPARCH_CHECK(initial.ok());
  APPARCH_CHECK_EQ(initial.value().size(), 2U);
  auto c2 = quic_unprotect(c2s, initial.value()[0], 11U, 0U);
  APPARCH_CHECK(c2.ok());
  auto c2_frames = quic_decode_frames(c2.value().payload);
  APPARCH_CHECK(c2_frames.ok());
  APPARCH_CHECK_EQ(c2_frames.value().front().stream_id, 2U);
  auto control_settings = http3_decode_settings(
      http3_decode_frames(c2_frames.value().front().data.substr(1))
          .value()
          .front()
          .payload);
  APPARCH_CHECK(control_settings.ok());
  bool saw_capacity = false;
  for (const auto& setting : control_settings.value()) {
    if (setting.first == kHttp3SettingQpackMaxTableCapacity) {
      saw_capacity = true;
      APPARCH_CHECK_EQ(setting.second, 1024U);
    }
  }
  APPARCH_CHECK(saw_capacity);
  auto e2 = quic_unprotect(c2s, initial.value()[1], 11U, 0U);
  APPARCH_CHECK(e2.ok());
  auto e2_frames = quic_decode_frames(e2.value().payload);
  APPARCH_CHECK(e2_frames.ok());
  APPARCH_CHECK_EQ(e2_frames.value().front().stream_id, 6U);
  APPARCH_CHECK_EQ(static_cast<unsigned char>(e2_frames.value().front().data[0]),
                   kQpackEncoderStreamType);
  auto set_cap = qpack_decode_encoder_stream(
      e2_frames.value().front().data.substr(1));
  APPARCH_CHECK(set_cap.ok());
  APPARCH_CHECK_EQ(set_cap.value().size(), 1U);
  APPARCH_CHECK_EQ(set_cap.value()[0].capacity, 1024U);

  // Submit a request: HEADERS field section uses the dynamic table, and the
  // encoder instructions arrive on stream 6 in an earlier datagram.
  Http3Request request;
  request.path = "/dynamic";
  request.fields = {{"x-custom-token", "opaque-value-123"}};
  auto req_packets = session.value().submit(request);
  APPARCH_CHECK(req_packets.ok());
  if (!req_packets.ok()) return;
  // Group outbound STREAM data per stream; encoder instructions must be
  // emitted before the HEADERS field section that references them.
  std::map<std::uint64_t, std::string> req_streams;
  std::vector<std::uint64_t> req_stream_order;
  for (const auto& datagram : req_packets.value()) {
    auto unwrapped = quic_unprotect(c2s, datagram, 11U, 0U);
    APPARCH_CHECK(unwrapped.ok());
    if (!unwrapped.ok()) continue;
    auto frames = quic_decode_frames(unwrapped.value().payload);
    APPARCH_CHECK(frames.ok());
    if (!frames.ok()) continue;
    for (const auto& frame : frames.value()) {
      if (req_streams.find(frame.stream_id) == req_streams.end()) {
        req_stream_order.push_back(frame.stream_id);
      }
      req_streams[frame.stream_id].append(frame.data);
    }
  }
  APPARCH_CHECK(req_streams.count(6U) == 1U);
  APPARCH_CHECK(req_streams.count(0U) == 1U);
  if (req_streams.count(6U) != 1U || req_streams.count(0U) != 1U) return;
  auto first_of = [&](std::uint64_t id) {
    for (std::size_t i = 0; i < req_stream_order.size(); ++i) {
      if (req_stream_order[i] == id) return i;
    }
    return req_stream_order.size();
  };
  APPARCH_CHECK(first_of(6U) < first_of(0U));
  auto req_ins = qpack_decode_encoder_stream(req_streams[6U]);
  APPARCH_CHECK(req_ins.ok());
  APPARCH_CHECK(!req_ins.value().empty());
  auto req_h3 = http3_decode_frames(req_streams[0U]);
  APPARCH_CHECK(req_h3.ok());
  if (!req_h3.ok() || req_h3.value().empty()) return;
  APPARCH_CHECK_EQ(req_h3.value().front().type,
                   static_cast<std::uint64_t>(Http3FrameType::kHeaders));
  APPARCH_CHECK(req_h3.value().front().payload[0] != 0 ||
                req_h3.value().front().payload[1] != 0);

  // Server uses its own QpackEncoder to produce a dynamic response. Feed the
  // HEADERS first (blocked), then the server QPACK encoder stream (id 7).
  QpackEncoder server_encoder(1024U);
  APPARCH_CHECK(server_encoder.set_capacity(1024U).ok());
  auto server_resp = server_encoder.encode_field_section(
      http3_encode_response_headers(200, {{"x-server-field", "server-value"}})
          .value());
  APPARCH_CHECK(server_resp.ok());
  auto server_section = http3_encode_frame(
      {static_cast<std::uint64_t>(Http3FrameType::kHeaders),
       server_resp.value().field_section});
  APPARCH_CHECK(server_section.ok());
  APPARCH_CHECK(session.value()
                    .receive_packet(make_server_packet(
                        s2c, 0U, 0U, 0U, server_section.value(), true))
                    .ok());
  APPARCH_CHECK(!session.value().take_response(0U).value().has_value());

  const std::string server_qpack_stream =
      std::string(1, char{kQpackEncoderStreamType}) +
      server_encoder.set_capacity(1024U).value() +
      server_resp.value().encoder_stream;
  APPARCH_CHECK(session.value()
                    .receive_packet(make_server_packet(
                        s2c, 1U, 7U, 0U, server_qpack_stream, true))
                    .ok());
  auto response = session.value().take_response(0U);
  APPARCH_CHECK(response.ok());
  APPARCH_CHECK(response.value().has_value());
  APPARCH_CHECK_EQ(response.value().value().status, 200);
  APPARCH_CHECK_EQ(response.value().value().fields.size(), 1U);
  APPARCH_CHECK_EQ(response.value().value().fields[0].name,
                   std::string("x-server-field"));
  APPARCH_CHECK_EQ(response.value().value().fields[0].value,
                   std::string("server-value"));

  // Decoder stream (id 10) carries Insert Count Increment for server inserts.
  auto out = session.value().drain(100);
  APPARCH_CHECK(out.ok());
  bool saw_decoder_ack = false;
  for (const auto& datagram : out.value()) {
    auto unwrapped = quic_unprotect(c2s, datagram, 11U, 0U);
    if (!unwrapped) continue;
    auto frames = quic_decode_frames(unwrapped.value().payload);
    if (!frames) continue;
    for (const auto& frame : frames.value()) {
      if (frame.stream_id == 10U && frame.data.size() > 1U) {
        saw_decoder_ack = true;
      }
    }
  }
  APPARCH_CHECK(saw_decoder_ack);
}

APPARCH_TEST_CASE("QPACK Section Acknowledgment drives known received count") {
  QpackEncoder encoder(256U);
  QpackDecoder decoder(256U);
  auto cap = encoder.set_capacity(256U);
  APPARCH_CHECK(cap.ok());
  APPARCH_CHECK(decoder.receive_encoder_stream(cap.value()).ok());

  auto a = encoder.encode_field_section(
      {{"x-alpha", "one"}, {"x-beta", "two"}}, 4U);
  APPARCH_CHECK(a.ok());
  APPARCH_CHECK_EQ(encoder.insert_count(), 2U);
  APPARCH_CHECK_EQ(encoder.outstanding_section_count(), 1U);
  APPARCH_CHECK_EQ(encoder.known_received_count(), 0U);

  APPARCH_CHECK(decoder.receive_encoder_stream(a.value().encoder_stream).ok());
  auto dec_a = decoder.decode_field_section(a.value().field_section, 4U);
  APPARCH_CHECK(dec_a.ok());
  APPARCH_CHECK(dec_a.value().has_value());
  const std::string sec_ack_bytes = decoder.take_decoder_stream();
  APPARCH_CHECK(!sec_ack_bytes.empty());
  auto dec_insts = qpack_decode_decoder_stream(sec_ack_bytes);
  APPARCH_CHECK(dec_insts.ok());
  APPARCH_CHECK_EQ(dec_insts.value().size(), 1U);
  APPARCH_CHECK(dec_insts.value()[0].opcode ==
                QpackDecoderOpcode::kSectionAcknowledgment);
  APPARCH_CHECK_EQ(dec_insts.value()[0].value, 4U);
  APPARCH_CHECK(decoder.take_decoder_stream().empty());

  // Pure static section has RIC = 0, adds no outstanding entry and emits no
  // Section Acknowledgment.
  auto st = encoder.encode_field_section({{":method", "GET"}}, 4U);
  APPARCH_CHECK(st.ok());
  APPARCH_CHECK_EQ(encoder.outstanding_section_count(), 1U);
  APPARCH_CHECK(decoder.decode_field_section(st.value().field_section, 4U).ok());
  APPARCH_CHECK(decoder.take_decoder_stream().empty());

  // While KRC is 0, table fills and cannot evict unacknowledged entries.
  std::size_t extra_after_full = 0U;
  std::string fill_stream;
  for (int i = 0; i < 20; ++i) {
    auto sec = encoder.encode_field_section(
        {{"x-fill-header", "value-" + std::to_string(i)}});
    APPARCH_CHECK(sec.ok());
    fill_stream.append(sec.value().encoder_stream);
    if (sec.value().encoder_stream.empty()) {
      ++extra_after_full;
      if (extra_after_full >= 2U) break;
    }
  }
  APPARCH_CHECK_EQ(extra_after_full, 2U);

  // Feeding Section Ack raises KRC to RIC (2) and unlocks eviction of acked
  // entries; new insertions flow again.
  APPARCH_CHECK(encoder.receive_decoder_stream(sec_ack_bytes).ok());
  APPARCH_CHECK_EQ(encoder.known_received_count(), 2U);
  APPARCH_CHECK_EQ(encoder.outstanding_section_count(), 0U);
  const std::uint64_t insert_before = encoder.insert_count();
  auto unlocked = encoder.encode_field_section(
      {{"x-unlocked-key", "fresh-value"}});
  APPARCH_CHECK(unlocked.ok());
  APPARCH_CHECK(!unlocked.value().encoder_stream.empty());
  APPARCH_CHECK(encoder.insert_count() > insert_before);
  fill_stream.append(unlocked.value().encoder_stream);
  APPARCH_CHECK(decoder.receive_encoder_stream(fill_stream).ok());
  auto dec_u = decoder.decode_field_section(unlocked.value().field_section);
  APPARCH_CHECK(dec_u.ok());
  APPARCH_CHECK(dec_u.value().has_value());
  if (dec_u.value().has_value()) {
    APPARCH_CHECK_EQ(dec_u.value().value().front().name,
                     std::string("x-unlocked-key"));
  }

  // Earliest-unacknowledged order on stream 16 (fresh roomy table):
  // base inserts abs 0 -> RIC 1; s1 reuses abs 0 -> RIC 1; s2 inserts abs 1
  // and references it -> RIC 2. Stream 16 queue is [1, 1, 2] with KRC = 0.
  QpackEncoder e2(1024U);
  APPARCH_CHECK(e2.set_capacity(1024U).ok());
  auto base = e2.encode_field_section({{"x-s16-base", "b"}}, 16U);
  APPARCH_CHECK(base.ok());
  APPARCH_CHECK_EQ(e2.insert_count(), 1U);
  auto s1 = e2.encode_field_section({{"x-s16-base", "b"}}, 16U);
  APPARCH_CHECK(s1.ok());
  APPARCH_CHECK_EQ(e2.insert_count(), 1U);  // reused, no new insert
  auto s2 = e2.encode_field_section({{"x-s16-newer", "n"}}, 16U);
  APPARCH_CHECK(s2.ok());
  APPARCH_CHECK_EQ(e2.insert_count(), 2U);
  APPARCH_CHECK_EQ(e2.outstanding_section_count(), 3U);
  APPARCH_CHECK_EQ(e2.known_received_count(), 0U);

  QpackDecoderInstruction ack;
  ack.opcode = QpackDecoderOpcode::kSectionAcknowledgment;
  ack.value = 16U;
  auto ack16 = qpack_encode_decoder_instruction(ack);
  APPARCH_CHECK(ack16.ok());
  APPARCH_CHECK(e2.receive_decoder_stream(ack16.value()).ok());
  APPARCH_CHECK_EQ(e2.outstanding_section_count(), 2U);
  APPARCH_CHECK_EQ(e2.known_received_count(), 1U);
  APPARCH_CHECK(e2.receive_decoder_stream(ack16.value()).ok());
  APPARCH_CHECK_EQ(e2.outstanding_section_count(), 1U);
  APPARCH_CHECK_EQ(e2.known_received_count(), 1U);
  APPARCH_CHECK(e2.receive_decoder_stream(ack16.value()).ok());
  APPARCH_CHECK_EQ(e2.outstanding_section_count(), 0U);
  APPARCH_CHECK_EQ(e2.known_received_count(), 2U);

  // Excess Section Ack for stream 16 or unknown stream 999 is a stream error.
  APPARCH_CHECK(!e2.receive_decoder_stream(ack16.value()).ok());
  QpackDecoderInstruction ack999;
  ack999.opcode = QpackDecoderOpcode::kSectionAcknowledgment;
  ack999.value = 999U;
  auto ack999_bytes = qpack_encode_decoder_instruction(ack999);
  APPARCH_CHECK(!e2.receive_decoder_stream(ack999_bytes.value()).ok());

  // Stream Cancellation drops outstanding references without changing KRC.
  auto c1 = e2.encode_field_section({{"x-cancel-me", "data"}}, 20U);
  APPARCH_CHECK(c1.ok());
  APPARCH_CHECK_EQ(e2.outstanding_section_count(), 1U);
  const std::uint64_t krc_before_cancel = e2.known_received_count();
  QpackDecoderInstruction cancel;
  cancel.opcode = QpackDecoderOpcode::kStreamCancellation;
  cancel.value = 20U;
  auto cancel_bytes = qpack_encode_decoder_instruction(cancel);
  APPARCH_CHECK(e2.receive_decoder_stream(cancel_bytes.value()).ok());
  APPARCH_CHECK_EQ(e2.outstanding_section_count(), 0U);
  APPARCH_CHECK_EQ(e2.known_received_count(), krc_before_cancel);
  // After cancellation the stream has no outstanding sections to ack.
  QpackDecoderInstruction ack20;
  ack20.opcode = QpackDecoderOpcode::kSectionAcknowledgment;
  ack20.value = 20U;
  auto ack20_bytes = qpack_encode_decoder_instruction(ack20);
  APPARCH_CHECK(!e2.receive_decoder_stream(ack20_bytes.value()).ok());
}

APPARCH_TEST_CASE("HTTP/3 session QPACK Section Acknowledgment stream flow") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client_quic = QuicConnection::create(make_peer_options(true, c2s, s2c));
  APPARCH_CHECK(client_quic.ok());
  Http3SessionOptions options;
  options.qpack_max_table_capacity = 1024U;
  auto session = Http3Session::create(std::move(client_quic.value()), options);
  APPARCH_CHECK(session.ok());
  APPARCH_CHECK(session.value().drain(0).ok());
  APPARCH_CHECK_EQ(session.value().qpack_known_received_count(), 0U);

  QpackEncoder server_enc(1024U);
  auto cap = server_enc.set_capacity(1024U);
  APPARCH_CHECK(cap.ok());
  auto headers = http3_encode_response_headers(
      200, {{"x-srv-dyn", "value-1"}});
  APPARCH_CHECK(headers.ok());
  auto server_resp = server_enc.encode_field_section(headers.value());
  APPARCH_CHECK(server_resp.ok());
  auto section_frame = http3_encode_frame(
      {static_cast<std::uint64_t>(Http3FrameType::kHeaders),
       server_resp.value().field_section});
  APPARCH_CHECK(section_frame.ok());

  // HEADERS before server encoder stream: blocked, no Section Ack emitted.
  APPARCH_CHECK(session.value()
                    .receive_packet(make_server_packet(
                        s2c, 0U, 0U, 0U, section_frame.value(), true))
                    .ok());
  APPARCH_CHECK(!session.value().take_response(0U).value().has_value());
  auto drain_blocked = session.value().drain(10);
  APPARCH_CHECK(drain_blocked.ok());
  bool ack_while_blocked = false;
  for (const auto& datagram : drain_blocked.value()) {
    auto u = quic_unprotect(c2s, datagram, 11U, 0U);
    if (!u.ok()) continue;
    auto fs = quic_decode_frames(u.value().payload);
    if (!fs.ok()) continue;
    for (const auto& f : fs.value()) {
      if (f.stream_id == 10U && f.data.size() >= 2U &&
          static_cast<unsigned char>(f.data[0]) == kQpackDecoderStreamType &&
          (static_cast<unsigned char>(f.data[1]) & 0x80U) != 0U) {
        ack_while_blocked = true;
      }
    }
  }
  APPARCH_CHECK(!ack_while_blocked);

  // Server QPACK encoder stream (id 7, type 0x02) unblocks HEADERS: client
  // emits both Insert Count Increment and Section Ack on stream 10.
  const std::string server_qpack =
      std::string(1, char{kQpackEncoderStreamType}) + cap.value() +
      server_resp.value().encoder_stream;
  APPARCH_CHECK(session.value()
                    .receive_packet(make_server_packet(
                        s2c, 1U, 7U, 0U, server_qpack, true))
                    .ok());
  auto response = session.value().take_response(0U);
  APPARCH_CHECK(response.ok());
  APPARCH_CHECK(response.value().has_value());
  APPARCH_CHECK_EQ(response.value().value().status, 200);

  bool saw_increment = false;
  bool saw_section_ack0 = false;
  auto out = session.value().drain(50);
  APPARCH_CHECK(out.ok());
  bool first_dec_stream_frame = true;
  for (const auto& datagram : out.value()) {
    auto u = quic_unprotect(c2s, datagram, 11U, 0U);
    if (!u.ok()) continue;
    auto fs = quic_decode_frames(u.value().payload);
    if (!fs.ok()) continue;
    for (const auto& f : fs.value()) {
      if (f.stream_id != 10U) continue;
      std::string_view bytes = f.data;
      if (first_dec_stream_frame) {
        auto type = apparch::platform::quic_decode_varint(bytes);
        APPARCH_CHECK(type.ok());
        APPARCH_CHECK_EQ(type.value().first, kQpackDecoderStreamType);
        bytes.remove_prefix(type.value().second);
        first_dec_stream_frame = false;
      }
      auto insts = qpack_decode_decoder_stream(bytes);
      APPARCH_CHECK(insts.ok());
      if (!insts.ok()) continue;
      for (const auto& ins : insts.value()) {
        if (ins.opcode == QpackDecoderOpcode::kInsertCountIncrement) {
          saw_increment = true;
        } else if (ins.opcode == QpackDecoderOpcode::kSectionAcknowledgment &&
                   ins.value == 0U) {
          saw_section_ack0 = true;
        }
      }
    }
  }
  APPARCH_CHECK(saw_increment);
  APPARCH_CHECK(saw_section_ack0);

  // Client encodes a dynamic request on stream 0: encoder KRC stays 0 until a
  // Section Ack arrives from the peer on an inbound QPACK decoder stream
  // (stream id 11, type 0x03).
  Http3Request req;
  req.path = "/ack-target";
  req.fields = {{"x-client-dyn", "client-value"}};
  auto sent_req = session.value().submit(req);
  APPARCH_CHECK(sent_req.ok());
  APPARCH_CHECK_EQ(session.value().qpack_known_received_count(), 0U);

  QpackDecoderInstruction peer_ack;
  peer_ack.opcode = QpackDecoderOpcode::kSectionAcknowledgment;
  peer_ack.value = 0U;
  auto peer_ack_bytes = qpack_encode_decoder_instruction(peer_ack);
  APPARCH_CHECK(peer_ack_bytes.ok());
  const std::string inbound_decoder_stream =
      std::string(1, char{kQpackDecoderStreamType}) + peer_ack_bytes.value();
  APPARCH_CHECK(session.value()
                    .receive_packet(make_server_packet(
                        s2c, 5U, 11U, 0U, inbound_decoder_stream, true))
                    .ok());
  APPARCH_CHECK_EQ(session.value().qpack_known_received_count(), 1U);

  // Duplicate Section Ack on stream 0 (nothing outstanding left) is rejected.
  const std::string duplicate_ack =
      std::string(1, char{kQpackDecoderStreamType}) + peer_ack_bytes.value();
  APPARCH_CHECK(!session.value()
                     .receive_packet(make_server_packet(
                         s2c, 6U, 11U, 0U, duplicate_ack, true))
                     .ok());
}

QuicConnection create_quic_or_throw(const QuicConnectionOptions& opts) {
  auto r = QuicConnection::create(opts);
  if (!r.ok()) throw std::runtime_error("QuicConnection::create failed");
  return std::move(r.value());
}

APPARCH_TEST_CASE("HTTP/3 server session full exchange with dynamic QPACK and Section Ack") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);

  auto server_qopts = make_peer_options(false, c2s, s2c);
  auto client_qopts = make_peer_options(true, c2s, s2c);
  server_qopts.max_data = server_qopts.max_stream_data =
      server_qopts.peer_max_data = server_qopts.peer_max_stream_data = 4194304U;
  client_qopts.max_data = client_qopts.max_stream_data =
      client_qopts.peer_max_data = client_qopts.peer_max_stream_data = 4194304U;

  // Client control stream opens without FIN (RFC 9114 section 6.2.1).
  {
    auto raw_quic = create_quic_or_throw(client_qopts);
    auto raw_h3 = Http3Session::create(std::move(raw_quic));
    APPARCH_CHECK(raw_h3.ok());
    auto first_out = raw_h3.value().drain(0);
    APPARCH_CHECK(first_out.ok());
    if (!first_out.ok() || first_out.value().empty()) return;
    auto unwrapped = quic_unprotect(c2s, first_out.value().front(), 11U, 0U);
    APPARCH_CHECK(unwrapped.ok());
    if (!unwrapped.ok()) return;
    auto qframes = quic_decode_frames(unwrapped.value().payload);
    APPARCH_CHECK(qframes.ok());
    if (!qframes.ok() || qframes.value().empty()) return;
    APPARCH_CHECK_EQ(qframes.value().front().stream_id, 2U);
    APPARCH_CHECK(!qframes.value().front().fin);
  }

  Http3SessionOptions sopts;
  sopts.qpack_max_table_capacity = 1024U;
  sopts.qpack_blocked_streams = 16U;
  Http3SessionOptions copts = sopts;

  auto server = Http3ServerSession::create(create_quic_or_throw(server_qopts), sopts);
  auto client = Http3Session::create(create_quic_or_throw(client_qopts), copts);
  APPARCH_CHECK(server.ok());
  APPARCH_CHECK(client.ok());
  if (!server.ok() || !client.ok()) return;

  auto pump = [&](int rounds, std::int64_t start_ms) {
    std::int64_t now = start_ms;
    for (int i = 0; i < rounds; ++i) {
      auto c_out = client.value().drain(now);
      if (!c_out.ok()) return false;
      for (const auto& p : c_out.value()) {
        if (!server.value().receive_packet(p, now).ok()) return false;
      }
      auto s_out = server.value().drain(now);
      if (!s_out.ok()) return false;
      for (const auto& p : s_out.value()) {
        if (!client.value().receive_packet(p, now).ok()) return false;
      }
      now += 5;
    }
    return true;
  };

  APPARCH_CHECK(pump(3, 1000));
  auto c_peer_s = client.value().take_peer_settings();
  APPARCH_CHECK(c_peer_s.ok() && c_peer_s.value().has_value());
  bool c_saw_cap = false;
  bool c_saw_blocked = false;
  if (c_peer_s.ok() && c_peer_s.value().has_value()) {
    for (const auto& kv : c_peer_s.value().value()) {
      if (kv.first == kHttp3SettingQpackMaxTableCapacity) c_saw_cap = kv.second == 1024U;
      if (kv.first == kHttp3SettingQpackBlockedStreams) c_saw_blocked = kv.second == 16U;
    }
  }
  APPARCH_CHECK(c_saw_cap && c_saw_blocked);
  auto s_peer_s = server.value().take_peer_settings();
  APPARCH_CHECK(s_peer_s.ok() && s_peer_s.value().has_value());

  Http3Request req;
  req.method = "POST";
  req.scheme = "https";
  req.authority = "example.com";
  req.path = "/api/items";
  req.fields = {{"x-trace-token", "abcdef0123456789"}};
  req.body.assign(3000U, 'B');
  auto req_pkts = client.value().submit(req);
  APPARCH_CHECK(req_pkts.ok());
  if (!req_pkts.ok()) return;
  for (const auto& p : req_pkts.value()) {
    APPARCH_CHECK(server.value().receive_packet(p, 1100).ok());
  }
  APPARCH_CHECK(pump(4, 1110));

  APPARCH_CHECK_EQ(server.value().pending_request_streams().size(), 1U);
  auto got_req = server.value().take_request(0U);
  APPARCH_CHECK(got_req.ok() && got_req.value().has_value());
  if (!got_req.ok() || !got_req.value().has_value()) return;
  APPARCH_CHECK_EQ(got_req.value().value().method, std::string("POST"));
  APPARCH_CHECK_EQ(got_req.value().value().path, std::string("/api/items"));
  APPARCH_CHECK_EQ(got_req.value().value().body.size(), 3000U);
  bool found_tag = false;
  for (const auto& f : got_req.value().value().fields) {
    if (f.name == "x-trace-token" && f.value == "abcdef0123456789") found_tag = true;
  }
  APPARCH_CHECK(found_tag);
  APPARCH_CHECK(!server.value().take_request(0U).value().has_value());

  auto resp_pkts = server.value().submit_response(
      0U, 201, std::string(2000U, 'R'), {{"x-server-meta", "meta-value-987654"}}, 1200);
  APPARCH_CHECK(resp_pkts.ok());
  if (!resp_pkts.ok()) return;
  for (const auto& p : resp_pkts.value()) {
    APPARCH_CHECK(client.value().receive_packet(p, 1200).ok());
  }
  APPARCH_CHECK(pump(6, 1210));

  auto got_resp = client.value().take_response(0U);
  APPARCH_CHECK(got_resp.ok() && got_resp.value().has_value());
  if (!got_resp.ok() || !got_resp.value().has_value()) return;
  APPARCH_CHECK_EQ(got_resp.value().value().status, 201);
  APPARCH_CHECK_EQ(got_resp.value().value().body.size(), 2000U);
  bool found_meta = false;
  for (const auto& f : got_resp.value().value().fields) {
    if (f.name == "x-server-meta" && f.value == "meta-value-987654") found_meta = true;
  }
  APPARCH_CHECK(found_meta);
  APPARCH_CHECK(server.value().qpack_known_received_count() > 0U);

  APPARCH_CHECK(!server.value().submit_response(0U, 200).ok());
  APPARCH_CHECK(!server.value().submit_response(4U, 200).ok());
  APPARCH_CHECK(!server.value().submit_response(1U, 200).ok());
}

APPARCH_TEST_CASE("HTTP/3 server QPACK blocked-stream limit and request validation") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);

  QpackEncoder enc(1024U);
  auto cap_res = enc.set_capacity(1024U);
  APPARCH_CHECK(cap_res.ok());
  if (!cap_res.ok()) return;
  const std::string cap_instr = cap_res.value();

  auto build_section = [](const std::string& path, const std::string& k,
                          const std::string& v, std::uint64_t sid,
                          QpackEncoder* encoder,
                          std::string* enc_stream) -> std::string {
    std::vector<HpackHeader> hdrs{{":method", "POST"},
                                  {":scheme", "https"},
                                  {":path", path},
                                  {k, v}};
    auto enc_sec = encoder->encode_field_section(hdrs, sid);
    if (!enc_sec) return std::string{};
    if (enc_stream != nullptr) enc_stream->append(enc_sec.value().encoder_stream);
    return http3_encode_frame(
               {static_cast<std::uint64_t>(Http3FrameType::kHeaders),
                enc_sec.value().field_section})
        .value();
  };

  // Limit = 1: stream 0 blocks; stream 4 exceeds the advertised limit.
  {
    Http3SessionOptions sopts;
    sopts.qpack_max_table_capacity = 1024U;
    sopts.qpack_blocked_streams = 1U;
    auto server = Http3ServerSession::create(
        create_quic_or_throw(make_peer_options(false, c2s, s2c)), sopts);
    APPARCH_CHECK(server.ok());
    if (!server.ok()) return;
    server.value().drain(0);
    auto sender = create_quic_or_throw(make_peer_options(true, c2s, s2c));

    std::string cap_stream = quic_encode_varint(kQpackEncoderStreamType).value() + cap_instr;
    auto p0 = sender.send_stream(6U, cap_stream, false, 1000);
    APPARCH_CHECK(p0.ok());
    if (p0.ok()) {
      for (const auto& p : p0.value()) APPARCH_CHECK(server.value().receive_packet(p, 1000).ok());
    }

    auto h_a = build_section("/a", "x-item-a", "value-a-1", 0U, &enc, nullptr);
    auto p1 = sender.send_stream(0U, h_a, true, 1010);
    APPARCH_CHECK(p1.ok());
    if (p1.ok()) {
      for (const auto& p : p1.value()) APPARCH_CHECK(server.value().receive_packet(p, 1010).ok());
    }
    APPARCH_CHECK(!server.value().take_request(0U).value().has_value());

    auto h_b = build_section("/b", "x-item-b", "value-b-1", 4U, &enc, nullptr);
    auto p2 = sender.send_stream(4U, h_b, true, 1020);
    APPARCH_CHECK(p2.ok());
    if (p2.ok()) {
      for (const auto& p : p2.value()) APPARCH_CHECK(!server.value().receive_packet(p, 1020).ok());
    }
  }

  // Limit = 2: two blocked streams unblock on encoder instructions and trigger
    QpackEncoder enc_local(1024U);
    auto cap_local = enc_local.set_capacity(1024U);
    const std::string cap_instr_local = cap_local.ok() ? cap_local.value() : std::string{};

  // Increment + Section Ack on server decoder stream 11.
  {
    Http3SessionOptions sopts;
    sopts.qpack_max_table_capacity = 1024U;
    sopts.qpack_blocked_streams = 2U;
    auto server = Http3ServerSession::create(
        create_quic_or_throw(make_peer_options(false, c2s, s2c)), sopts);
    APPARCH_CHECK(server.ok());
    if (!server.ok()) return;
    server.value().drain(0);
    auto sender = create_quic_or_throw(make_peer_options(true, c2s, s2c));

    std::string cap_stream = quic_encode_varint(kQpackEncoderStreamType).value() + cap_instr_local;
    auto p0 = sender.send_stream(6U, cap_stream, false, 2000);
    APPARCH_CHECK(p0.ok());
    if (p0.ok()) {
      for (const auto& p : p0.value()) server.value().receive_packet(p, 2000);
    }

    std::string ins_stream;
    auto h_a = build_section("/a", "x-item-a", "value-a-2", 0U, &enc_local, &ins_stream);
    auto h_b = build_section("/b", "x-item-b", "value-b-2", 4U, &enc_local, &ins_stream);
    auto pa = sender.send_stream(0U, h_a, true, 2010);
    auto pb = sender.send_stream(4U, h_b, true, 2011);
    APPARCH_CHECK(pa.ok() && pb.ok());
    if (pa.ok() && pb.ok()) {
      for (const auto& p : pa.value()) APPARCH_CHECK(server.value().receive_packet(p, 2010).ok());
      for (const auto& p : pb.value()) APPARCH_CHECK(server.value().receive_packet(p, 2011).ok());
    }
    APPARCH_CHECK(server.value().pending_request_streams().empty());

    auto pi = sender.send_stream(6U, ins_stream, false, 2020);
    APPARCH_CHECK(pi.ok());
    if (pi.ok()) {
      for (const auto& p : pi.value()) APPARCH_CHECK(server.value().receive_packet(p, 2020).ok());
    }
    APPARCH_CHECK_EQ(server.value().pending_request_streams().size(), 2U);
    auto ra = server.value().take_request(0U);
    auto rb = server.value().take_request(4U);
    APPARCH_CHECK(ra.ok() && ra.value().has_value());
    APPARCH_CHECK(rb.ok() && rb.value().has_value());
    if (ra.ok() && ra.value().has_value()) APPARCH_CHECK_EQ(ra.value().value().path, std::string("/a"));
    if (rb.ok() && rb.value().has_value()) APPARCH_CHECK_EQ(rb.value().value().path, std::string("/b"));

    auto s_out = server.value().drain(2030);
    APPARCH_CHECK(s_out.ok());
    std::string dec_bytes;
    if (s_out.ok()) {
      for (const auto& p : s_out.value()) {
        auto u = quic_unprotect(s2c, p, 11U, 0U);
        if (!u.ok()) { fprintf(stderr, "DBG idle unprotect failed\n"); continue; }
        auto qf = quic_decode_frames(u.value().payload);
        if (!qf.ok()) { fprintf(stderr, "DBG idle decode frames failed payload size=%zu\n", u.value().payload.size()); continue; }

        for (const auto& f : qf.value()) {
          if (f.stream_id == 11U) dec_bytes.append(f.data);
        }
      }
    }
    APPARCH_CHECK(!dec_bytes.empty());
    if (!dec_bytes.empty() &&
        static_cast<unsigned char>(dec_bytes[0]) == kQpackDecoderStreamType) {
      dec_bytes.erase(0U, 1U);
    }
    auto insts = qpack_decode_decoder_stream(dec_bytes);
    APPARCH_CHECK(insts.ok());
    bool saw_inc = false;
    bool saw_sec_ack = false;
    if (insts.ok()) {
      for (const auto& in : insts.value()) {
        if (in.opcode == QpackDecoderOpcode::kInsertCountIncrement) saw_inc = true;
        if (in.opcode == QpackDecoderOpcode::kSectionAcknowledgment) saw_sec_ack = true;
      }
    }
    APPARCH_CHECK(saw_inc && saw_sec_ack);
  }

  // Missing :path pseudo-header and DATA on control stream both fail.
  {
    auto server = Http3ServerSession::create(
        create_quic_or_throw(make_peer_options(false, c2s, s2c)));
    APPARCH_CHECK(server.ok());
    server.value().drain(0);
    auto sender = create_quic_or_throw(make_peer_options(true, c2s, s2c));
    auto bad_qpack = qpack_encode_field_section({{":method", "GET"}, {":scheme", "https"}});
    APPARCH_CHECK(bad_qpack.ok());
    if (bad_qpack.ok()) {
      auto h3_bad = http3_encode_frame(
          {static_cast<std::uint64_t>(Http3FrameType::kHeaders), bad_qpack.value()});
      auto pb = sender.send_stream(0U, h3_bad.value(), true, 100);
      if (pb.ok()) {
        for (const auto& p : pb.value()) APPARCH_CHECK(!server.value().receive_packet(p, 100).ok());
      }
    }
  }
  {
    auto server = Http3ServerSession::create(
        create_quic_or_throw(make_peer_options(false, c2s, s2c)));
    APPARCH_CHECK(server.ok());
    server.value().drain(0);
    auto sender = create_quic_or_throw(make_peer_options(true, c2s, s2c));
    std::string ctrl = std::string(1, char{0}) + http3_encode_frame(
        {static_cast<std::uint64_t>(Http3FrameType::kData), "x"}).value();
    auto pc = sender.send_stream(2U, ctrl, false, 100);
    if (pc.ok()) {
      for (const auto& p : pc.value()) APPARCH_CHECK(!server.value().receive_packet(p, 100).ok());
    }
  }

  auto bad_goaway = apparch::platform::http3_decode_goaway(
      quic_encode_varint(4U).value() + quic_encode_varint(5U).value());
  APPARCH_CHECK(!bad_goaway.ok());
}

APPARCH_TEST_CASE("HTTP/3 GOAWAY enforcement and CONNECTION_CLOSE propagation") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);

  // Client GOAWAY parsing, non-increasing ID rule and submit blocking.
  {
    auto client = Http3Session::create(create_quic_or_throw(make_peer_options(true, c2s, s2c)));
    APPARCH_CHECK(client.ok());
    client.value().drain(0);

    Http3Frame s0;
    s0.type = static_cast<std::uint64_t>(Http3FrameType::kSettings);
    s0.payload = http3_encode_settings({{kHttp3SettingMaxFieldSectionSize, 16384U}}).value();
    const std::string ctrl0 = std::string(1, char{0}) + http3_encode_frame(s0).value();
    const std::size_t off0 = ctrl0.size();
    APPARCH_CHECK(client.value().receive_packet(make_server_packet(s2c, 0U, 3U, 0U, ctrl0, false), 100).ok());

    auto g8 = apparch::platform::http3_encode_goaway(8U);
    APPARCH_CHECK(g8.ok());
    const std::string g8_bytes = http3_encode_frame(g8.value()).value();
    APPARCH_CHECK(client.value().receive_packet(make_server_packet(s2c, 1U, 3U, off0, g8_bytes, false), 101).ok());
    APPARCH_CHECK(client.value().peer_goaway().value_or(0U) == 8U);

    auto g4 = apparch::platform::http3_encode_goaway(4U);
    APPARCH_CHECK(g4.ok());
    const std::string g4_bytes = http3_encode_frame(g4.value()).value();
    APPARCH_CHECK(client.value().receive_packet(
                      make_server_packet(s2c, 2U, 3U, off0 + g8_bytes.size(), g4_bytes, false), 102).ok());
    APPARCH_CHECK(client.value().peer_goaway().value_or(99U) == 4U);

    const std::string g12_bytes = http3_encode_frame(apparch::platform::http3_encode_goaway(12U).value()).value();
    APPARCH_CHECK(!client.value().receive_packet(make_server_packet(
        s2c, 3U, 3U, off0 + g8_bytes.size() + g4_bytes.size(), g12_bytes, false), 103).ok());

    Http3Request req;
    req.path = "/before-goaway";
    APPARCH_CHECK(client.value().submit(req).ok());   // stream 0 < 4
    APPARCH_CHECK(!client.value().submit(req).ok());  // stream 4 >= 4
  }

  // Server goaway() monotonicity and ignoring requests beyond GOAWAY ID.
  {
    auto server = Http3ServerSession::create(
        create_quic_or_throw(make_peer_options(false, c2s, s2c)));
    auto client = Http3Session::create(
        create_quic_or_throw(make_peer_options(true, c2s, s2c)));
    APPARCH_CHECK(server.ok() && client.ok());
    if (!server.ok() || !client.ok()) return;
    auto c0 = client.value().drain(0);
    for (const auto& p : c0.value()) server.value().receive_packet(p, 0);

    auto g8 = server.value().goaway(8U, 10);
    APPARCH_CHECK(g8.ok());
    if (g8.ok()) {
      for (const auto& p : g8.value()) APPARCH_CHECK(client.value().receive_packet(p, 10).ok());
    }
    APPARCH_CHECK(client.value().peer_goaway().value_or(0U) == 8U);
    APPARCH_CHECK(!server.value().goaway(16U, 11).ok());

    auto g4 = server.value().goaway(4U, 12);
    APPARCH_CHECK(g4.ok());
    if (g4.ok()) {
      for (const auto& p : g4.value()) APPARCH_CHECK(client.value().receive_packet(p, 12).ok());
    }
    APPARCH_CHECK(client.value().peer_goaway().value_or(0U) == 4U);

    auto server2 = Http3ServerSession::create(
        create_quic_or_throw(make_peer_options(false, c2s, s2c)));
    APPARCH_CHECK(server2.ok());
    server2.value().drain(0);
    APPARCH_CHECK(server2.value().goaway(4U, 10).ok());
    auto raw_sender2 = create_quic_or_throw(make_peer_options(true, c2s, s2c));
    auto req_fields = http3_encode_request_headers("GET", "https", "example.com", "/late");
    auto sec = qpack_encode_field_section(req_fields.value());
    APPARCH_CHECK(sec.ok());
    auto frame_bytes = http3_encode_frame(
        {static_cast<std::uint64_t>(Http3FrameType::kHeaders), sec.value()});
    auto s_late = raw_sender2.send_stream(4U, frame_bytes.value(), true, 20);
    if (s_late.ok()) {
      for (const auto& p : s_late.value()) APPARCH_CHECK(server2.value().receive_packet(p, 20).ok());
    }
    APPARCH_CHECK(server2.value().pending_request_streams().empty());
    APPARCH_CHECK(!server2.value().take_request(4U).value().has_value());

    auto s_early = raw_sender2.send_stream(0U, frame_bytes.value(), true, 21);
    APPARCH_CHECK(s_early.ok());
    if (s_early.ok()) {
      for (const auto& p : s_early.value()) APPARCH_CHECK(server2.value().receive_packet(p, 21).ok());
    }
    APPARCH_CHECK(server2.value().take_request(0U).value().has_value());
  }

  // Application close propagation client -> server and idempotency.
  {
    auto client = Http3Session::create(
        create_quic_or_throw(make_peer_options(true, c2s, s2c)));
    auto server = Http3ServerSession::create(
        create_quic_or_throw(make_peer_options(false, c2s, s2c)));
    APPARCH_CHECK(client.ok() && server.ok());
    if (!client.ok() || !server.ok()) return;
    auto cp = client.value().close(kHttp3RequestCancelled, "client cancel");
    APPARCH_CHECK(cp.ok() && !cp.value().empty());
    if (cp.ok()) {
      for (const auto& p : cp.value()) APPARCH_CHECK(server.value().receive_packet(p, 200).ok());
    }
    APPARCH_CHECK(server.value().connection_closed());
    APPARCH_CHECK_EQ(server.value().close_error_code(), kHttp3RequestCancelled);
    APPARCH_CHECK_EQ(server.value().close_reason(), std::string("client cancel"));
    APPARCH_CHECK(client.value().connection_closed());
    APPARCH_CHECK(!client.value().submit(Http3Request{}).ok());
    auto again = client.value().close(kHttp3NoError, "");
    APPARCH_CHECK(again.ok() && again.value().empty());
  }

  // Transport CONNECTION_CLOSE (type 0x1C) via QuicConnection::close.
  {
    auto c = create_quic_or_throw(make_peer_options(true, c2s, s2c));
    auto s = create_quic_or_throw(make_peer_options(false, c2s, s2c));
    auto pkts = c.close(42U, "transport reason", false);
    APPARCH_CHECK(pkts.ok() && pkts.value().size() == 1U);
    if (pkts.ok() && !pkts.value().empty()) {
      APPARCH_CHECK(s.receive_packet(pkts.value().front(), 50).ok());
      APPARCH_CHECK(s.closed() && s.peer_closed());
      APPARCH_CHECK_EQ(s.close_error_code(), 42U);
      APPARCH_CHECK_EQ(s.close_reason(), std::string("transport reason"));
    }
  }
}

APPARCH_TEST_CASE("HTTP/3 idle timeout closes connection and resets on activity") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);

  Http3Frame s0;
  s0.type = static_cast<std::uint64_t>(Http3FrameType::kSettings);
  s0.payload = http3_encode_settings({{kHttp3SettingMaxFieldSectionSize, 16384U}}).value();
  const std::string ctrl0 = std::string(1, char{0}) + http3_encode_frame(s0).value();

  auto make_idle_client = [&]() {
    auto qopts = make_peer_options(true, c2s, s2c);
    qopts.idle_timeout_ms = 1000;
    return Http3Session::create(create_quic_or_throw(qopts));
  };

  {
    auto client = make_idle_client();
    APPARCH_CHECK(client.ok());
    client.value().drain(0);
    APPARCH_CHECK(client.value().receive_packet(make_server_packet(s2c, 0U, 3U, 0U, ctrl0, false), 1000).ok());
    auto d1 = client.value().drain(1999);
    APPARCH_CHECK(d1.ok());
    APPARCH_CHECK(!client.value().idle_timed_out());
    APPARCH_CHECK(!client.value().connection_closed());

    auto d2 = client.value().drain(2000);
    APPARCH_CHECK(d2.ok());
    APPARCH_CHECK(client.value().idle_timed_out());
    APPARCH_CHECK(client.value().connection_closed());

    bool saw_close = false;
    if (d2.ok()) {
      for (const auto& p : d2.value()) {
        auto u = quic_unprotect(c2s, p, 11U, 0U);
        if (!u.ok()) continue;
        auto qf = quic_decode_frames(u.value().payload);
        if (!qf.ok()) continue;
        for (const auto& f : qf.value()) {
          if (f.type == static_cast<std::uint64_t>(QuicFrameType::kConnectionClose) &&
              f.data == "idle timeout") {
            saw_close = true;
          }
        }
      }
    }
    APPARCH_CHECK(saw_close);
  }

  {
    auto client = make_idle_client();
    APPARCH_CHECK(client.ok());
    client.value().drain(0);
    APPARCH_CHECK(client.value().receive_packet(make_server_packet(s2c, 0U, 3U, 0U, ctrl0, false), 1000).ok());
    client.value().drain(1800);
    APPARCH_CHECK(!client.value().idle_timed_out());
    APPARCH_CHECK(client.value().receive_packet(
                      make_server_packet(s2c, 1U, 3U, ctrl0.size(), "", false), 1850).ok());
    client.value().drain(2800);
    APPARCH_CHECK(!client.value().idle_timed_out());
    APPARCH_CHECK(!client.value().connection_closed());
    client.value().drain(2850);
    APPARCH_CHECK(client.value().idle_timed_out());
  }
}

APPARCH_TEST_CASE("QPACK encoder honors peer blocked streams limit and Stream Cancellation") {
  QpackEncoder enc(1024U);
  QpackDecoder dec(1024U);
  auto cap = enc.set_capacity(1024U);
  APPARCH_CHECK(cap.ok());
  APPARCH_CHECK(dec.receive_encoder_stream(cap.value()).ok());
  APPARCH_CHECK(enc.set_max_blocked_streams(1U).ok());

  auto s0 = enc.encode_field_section({{"x-alpha", "1"}}, 0U);
  APPARCH_CHECK(s0.ok());
  APPARCH_CHECK_EQ(enc.blocked_stream_count(), 1U);
  auto s4 = enc.encode_field_section({{"x-beta", "2"}}, 4U);
  APPARCH_CHECK(!s4.ok());  // would block a second stream
  APPARCH_CHECK_EQ(enc.insert_count(), 1U);  // rejected call did not mutate table
  auto s0b = enc.encode_field_section({{"x-gamma", "3"}}, 0U);
  APPARCH_CHECK(s0b.ok());  // same already-blocked stream may add sections
  APPARCH_CHECK_EQ(enc.blocked_stream_count(), 1U);

  std::string estream =
      cap.value() + s0.value().encoder_stream + s0b.value().encoder_stream;
  APPARCH_CHECK(dec.receive_encoder_stream(estream).ok());
  auto d0 = dec.decode_field_section(s0.value().field_section, 0U);
  APPARCH_CHECK(d0.ok() && d0.value().has_value());
  auto d0b = dec.decode_field_section(s0b.value().field_section, 0U);
  APPARCH_CHECK(d0b.ok() && d0b.value().has_value());
  auto acks = dec.take_decoder_stream();
  APPARCH_CHECK(enc.receive_decoder_stream(acks).ok());
  APPARCH_CHECK_EQ(enc.blocked_stream_count(), 0U);
  APPARCH_CHECK_EQ(enc.outstanding_section_count(), 0U);

  APPARCH_CHECK(enc.set_max_blocked_streams(0U).ok());
  auto stat = enc.encode_field_section({{":method", "GET"}, {":path", "/"}}, 8U);
  APPARCH_CHECK(stat.ok());
  auto dyn = enc.encode_field_section({{"x-delta", "4"}}, 8U);
  APPARCH_CHECK(!dyn.ok());

  auto krc_before = enc.known_received_count();
  APPARCH_CHECK(dec.cancel_stream(20U).ok());
  auto cancel_bytes = dec.take_decoder_stream();
  auto cinstr = qpack_decode_decoder_stream(cancel_bytes);
  APPARCH_CHECK(cinstr.ok());
  APPARCH_CHECK_EQ(cinstr.value().size(), 1U);
  APPARCH_CHECK(cinstr.value().front().opcode ==
                QpackDecoderOpcode::kStreamCancellation);
  APPARCH_CHECK_EQ(cinstr.value().front().value, 20U);
  APPARCH_CHECK(enc.receive_decoder_stream(cancel_bytes).ok());
  APPARCH_CHECK_EQ(enc.known_received_count(), krc_before);
}

APPARCH_TEST_CASE("HTTP/3 peer SETTINGS blocked-stream limit and cancel_stream") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto server_qopts = make_peer_options(false, c2s, s2c);
  auto client_qopts = make_peer_options(true, c2s, s2c);
  server_qopts.max_data = server_qopts.max_stream_data =
      server_qopts.peer_max_data = server_qopts.peer_max_stream_data = 4194304U;
  client_qopts.max_data = client_qopts.max_stream_data =
      client_qopts.peer_max_data = client_qopts.peer_max_stream_data = 4194304U;

  Http3SessionOptions copts;
  copts.qpack_max_table_capacity = 1024U;
  copts.qpack_blocked_streams = 0U;  // client forbids server from blocking streams
  Http3SessionOptions sopts;
  sopts.qpack_max_table_capacity = 1024U;
  sopts.qpack_blocked_streams = 16U;

  auto server = Http3ServerSession::create(create_quic_or_throw(server_qopts), sopts);
  auto client = Http3Session::create(create_quic_or_throw(client_qopts), copts);
  APPARCH_CHECK(server.ok());
  APPARCH_CHECK(client.ok());
  if (!server.ok() || !client.ok()) return;

  auto pump = [&](int rounds, std::int64_t start_ms) {
    std::int64_t now = start_ms;
    for (int i = 0; i < rounds; ++i) {
      auto c_out = client.value().drain(now);
      if (!c_out.ok()) return false;
      for (const auto& p : c_out.value()) {
        if (!server.value().receive_packet(p, now).ok()) return false;
      }
      auto s_out = server.value().drain(now);
      if (!s_out.ok()) return false;
      for (const auto& p : s_out.value()) {
        if (!client.value().receive_packet(p, now).ok()) return false;
      }
      now += 5;
    }
    return true;
  };
  APPARCH_CHECK(pump(2, 1000));

  Http3Request req;
  req.method = "GET";
  req.scheme = "https";
  req.authority = "example.com";
  req.path = "/";
  auto req_pkts = client.value().submit(req);
  APPARCH_CHECK(req_pkts.ok());
  if (!req_pkts.ok()) return;
  for (const auto& p : req_pkts.value()) {
    APPARCH_CHECK(server.value().receive_packet(p, 1010).ok());
  }
  APPARCH_CHECK(pump(3, 1010));
  auto pending = server.value().pending_request_streams();
  APPARCH_CHECK_EQ(pending.size(), 1U);

  // Server's encoder learned client's SETTINGS_QPACK_BLOCKED_STREAMS=0 and
  // refuses a response that would insert a dynamic entry / block a stream.
  auto denied =
      server.value().submit_response(0U, 200, "body", {{"x-dynamic-only", "abcdefghij"}});
  APPARCH_CHECK(!denied.ok());
  // Static-only response still works.
  auto ok = server.value().submit_response(0U, 200, "ok");
  APPARCH_CHECK(ok.ok());
  if (!ok.ok()) return;
  for (const auto& p : ok.value()) {
    APPARCH_CHECK(client.value().receive_packet(p, 1020).ok());
  }
  APPARCH_CHECK(pump(2, 1020));
  auto resp = client.value().take_response(0U);
  APPARCH_CHECK(resp.ok() && resp.value().has_value());
  if (resp.ok() && resp.value().has_value()) {
    APPARCH_CHECK_EQ(resp.value().value().status, 200);
    APPARCH_CHECK_EQ(resp.value().value().body, std::string("ok"));
  }

  // cancel_stream() emits a QPACK Stream Cancellation on the decoder stream.
  auto client_cancel = client.value().cancel_stream(0U);
  APPARCH_CHECK(client_cancel.ok());
  bool saw_client_cancel = false;
  for (const auto& p : client_cancel.value()) {
    auto u = quic_unprotect(c2s, p, 11U, 0U);
    if (!u.ok()) continue;
    auto qframes = quic_decode_frames(u.value().payload);
    if (!qframes.ok()) continue;
    for (const auto& qf : qframes.value()) {
      if (qf.stream_id != 10U || qf.data.empty() ||
          static_cast<unsigned char>(qf.data[0]) != kQpackDecoderStreamType) {
        continue;
      }
      auto instr = qpack_decode_decoder_stream_prefix(qf.data.substr(1U), nullptr);
      if (!instr.ok()) continue;
      for (const auto& ci : instr.value()) {
        if (ci.opcode == QpackDecoderOpcode::kStreamCancellation &&
            ci.value == 0U) {
          saw_client_cancel = true;
        }
      }
    }
    APPARCH_CHECK(server.value().receive_packet(p, 1030).ok());
  }
  APPARCH_CHECK(saw_client_cancel);

  auto server_cancel = server.value().cancel_stream(4U);
  APPARCH_CHECK(server_cancel.ok());
  bool saw_server_cancel = false;
  for (const auto& p : server_cancel.value()) {
    auto u = quic_unprotect(s2c, p, 11U, 0U);
    if (!u.ok()) continue;
    auto qframes = quic_decode_frames(u.value().payload);
    if (!qframes.ok()) continue;
    for (const auto& qf : qframes.value()) {
      if (qf.stream_id != 11U || qf.data.empty() ||
          static_cast<unsigned char>(qf.data[0]) != kQpackDecoderStreamType) {
        continue;
      }
      auto instr = qpack_decode_decoder_stream_prefix(qf.data.substr(1U), nullptr);
      if (!instr.ok()) continue;
      for (const auto& ci : instr.value()) {
        if (ci.opcode == QpackDecoderOpcode::kStreamCancellation &&
            ci.value == 4U) {
          saw_server_cancel = true;
        }
      }
    }
    APPARCH_CHECK(client.value().receive_packet(p, 1035).ok());
  }
  APPARCH_CHECK(saw_server_cancel);
}

APPARCH_TEST_CASE("HTTP/3 CONNECT and Extended CONNECT tunnel over QUIC") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client_qopts = make_peer_options(true, c2s, s2c);
  auto server_qopts = make_peer_options(false, c2s, s2c);
  client_qopts.max_data = client_qopts.max_stream_data =
      client_qopts.peer_max_data = client_qopts.peer_max_stream_data = 1U << 20;
  server_qopts.max_data = server_qopts.max_stream_data =
      server_qopts.peer_max_data = server_qopts.peer_max_stream_data = 1U << 20;

  Http3SessionOptions sopts;
  sopts.enable_connect_protocol = true;
  auto server =
      Http3ServerSession::create(create_quic_or_throw(server_qopts), sopts);
  auto client = Http3Session::create(create_quic_or_throw(client_qopts));
  APPARCH_CHECK(server.ok() && client.ok());
  if (!server.ok() || !client.ok()) return;

  auto pump = [&](int rounds, std::int64_t start_ms) {
    std::int64_t now = start_ms;
    for (int i = 0; i < rounds; ++i) {
      auto c_out = client.value().drain(now);
      if (!c_out.ok()) return false;
      for (const auto& p : c_out.value()) {
        if (!server.value().receive_packet(p, now).ok()) return false;
      }
      auto s_out = server.value().drain(now);
      if (!s_out.ok()) return false;
      for (const auto& p : s_out.value()) {
        if (!client.value().receive_packet(p, now).ok()) return false;
      }
      now += 5;
    }
    return true;
  };
  auto deliver = [](auto& dst,
                    const apparch::foundation::Result<std::vector<std::string>>& out,
                    std::int64_t now) {
    if (!out.ok()) return false;
    for (const auto& p : out.value()) {
      if (!dst.receive_packet(p, now).ok()) return false;
    }
    return true;
  };

  APPARCH_CHECK(pump(3, 1000));
  auto c_settings = client.value().take_peer_settings();
  APPARCH_CHECK(c_settings.ok() && c_settings.value().has_value());
  bool saw_enable_connect = false;
  if (c_settings.ok() && c_settings.value().has_value()) {
    for (const auto& kv : c_settings.value().value()) {
      if (kv.first == kHttp3SettingEnableConnectProtocol) {
        saw_enable_connect = kv.second == 1U;
      }
    }
  }
  APPARCH_CHECK(saw_enable_connect);

  // Extended CONNECT is refused before the peer advertises 0x08.
  {
    auto unnegotiated = Http3Session::create(create_quic_or_throw(client_qopts));
    APPARCH_CHECK(unnegotiated.ok());
    if (unnegotiated.ok()) {
      APPARCH_CHECK(!unnegotiated.value()
                         .submit_connect("example.com:443", "websocket")
                         .ok());
    }
  }

  // Plain CONNECT rejected with 403 + body + FIN.
  auto sid0 = client.value().submit_connect("blocked.example:443");
  APPARCH_CHECK(sid0.ok() && sid0.value() == 0U);
  APPARCH_CHECK(pump(3, 1100));
  auto rejected_req = server.value().take_request(0U);
  APPARCH_CHECK(rejected_req.ok() && rejected_req.value().has_value());
  if (rejected_req.ok() && rejected_req.value().has_value()) {
    APPARCH_CHECK_EQ(rejected_req.value().value().method, std::string("CONNECT"));
    APPARCH_CHECK_EQ(rejected_req.value().value().authority,
                     std::string("blocked.example:443"));
    APPARCH_CHECK(rejected_req.value().value().protocol.empty());
  }
  auto deny = server.value().submit_response(0U, 403, "forbidden");
  APPARCH_CHECK(deliver(client.value(), deny, 1150));
  auto deny_resp = client.value().take_connect_response(0U);
  APPARCH_CHECK(deny_resp.ok() && deny_resp.value().has_value());
  if (deny_resp.ok() && deny_resp.value().has_value()) {
    APPARCH_CHECK_EQ(deny_resp.value().value().status, 403);
    APPARCH_CHECK_EQ(deny_resp.value().value().body, std::string("forbidden"));
  }
  APPARCH_CHECK(client.value().connect_closed(0U));
  APPARCH_CHECK(!client.value().send_connect_data(0U, "nope").ok());

  // Extended CONNECT tunnel accepted with 200 and bidirectional DATA.
  auto sid4 = client.value().submit_connect("example.com:443", "websocket",
                                            {{"x-proxy-tag", "tunnel-1"}});
  APPARCH_CHECK(sid4.ok() && sid4.value() == 4U);
  APPARCH_CHECK(pump(3, 1200));
  auto tunnel_req = server.value().take_request(4U);
  APPARCH_CHECK(tunnel_req.ok() && tunnel_req.value().has_value());
  if (tunnel_req.ok() && tunnel_req.value().has_value()) {
    APPARCH_CHECK_EQ(tunnel_req.value().value().method, std::string("CONNECT"));
    APPARCH_CHECK_EQ(tunnel_req.value().value().authority,
                     std::string("example.com:443"));
    APPARCH_CHECK_EQ(tunnel_req.value().value().protocol,
                     std::string("websocket"));
    APPARCH_CHECK_EQ(tunnel_req.value().value().fields.size(), 1U);
  }
  APPARCH_CHECK(!server.value().connect_closed(4U));
  APPARCH_CHECK(!client.value().send_connect_data(4U, "early").ok());

  auto accept = server.value().submit_response(4U, 200);
  APPARCH_CHECK(deliver(client.value(), accept, 1250));
  auto accept_resp = client.value().take_connect_response(4U);
  APPARCH_CHECK(accept_resp.ok() && accept_resp.value().has_value());
  if (accept_resp.ok() && accept_resp.value().has_value()) {
    APPARCH_CHECK_EQ(accept_resp.value().value().status, 200);
    APPARCH_CHECK(accept_resp.value().value().body.empty());
  }
  APPARCH_CHECK(!client.value().connect_closed(4U));
  APPARCH_CHECK(!server.value().connect_closed(4U));

  auto c_data = client.value().send_connect_data(4U, "hello tunnel from client");
  APPARCH_CHECK(deliver(server.value(), c_data, 1300));
  APPARCH_CHECK_EQ(server.value().take_connect_data(4U),
                   std::string("hello tunnel from client"));
  APPARCH_CHECK(server.value().take_connect_data(4U).empty());

  auto s_data = server.value().send_connect_data(4U, "hello tunnel from server");
  APPARCH_CHECK(deliver(client.value(), s_data, 1310));
  APPARCH_CHECK_EQ(client.value().take_connect_data(4U),
                   std::string("hello tunnel from server"));

  auto c_fin = client.value().finish_connect(4U);
  APPARCH_CHECK(deliver(server.value(), c_fin, 1320));
  APPARCH_CHECK(server.value().connect_closed(4U));
  APPARCH_CHECK(!client.value().send_connect_data(4U, "late").ok());

  auto s_fin = server.value().finish_connect(4U);
  APPARCH_CHECK(deliver(client.value(), s_fin, 1330));
  APPARCH_CHECK(client.value().connect_closed(4U));
  APPARCH_CHECK(!server.value().send_connect_data(4U, "late").ok());
  APPARCH_CHECK(pump(2, 1340));
}

APPARCH_TEST_CASE(
    "HTTP/3 server rejects Extended CONNECT without SETTINGS_ENABLE_CONNECT_PROTOCOL") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto server = Http3ServerSession::create(
      create_quic_or_throw(make_peer_options(false, c2s, s2c)));
  APPARCH_CHECK(server.ok());
  if (!server.ok()) return;
  auto server_ctl = server.value().drain(0);
  APPARCH_CHECK(server_ctl.ok() && !server_ctl.value().empty());
  for (const auto& p : server_ctl.value()) {
    auto u = quic_unprotect(s2c, p, 11U, 0U);
    APPARCH_CHECK(u.ok());
    if (!u.ok()) continue;
    auto qf = quic_decode_frames(u.value().payload);
    APPARCH_CHECK(qf.ok());
    if (!qf.ok()) continue;
    for (const auto& frame : qf.value()) {
      if (frame.stream_id != 3U) continue;
      auto h3 = http3_decode_frames(frame.data.substr(1U));
      APPARCH_CHECK(h3.ok());
      if (!h3.ok() || h3.value().empty()) continue;
      auto settings = http3_decode_settings(h3.value().front().payload);
      APPARCH_CHECK(settings.ok());
      if (!settings.ok()) continue;
      bool advertised = false;
      for (const auto& entry : settings.value()) {
        if (entry.first == kHttp3SettingEnableConnectProtocol) advertised = true;
      }
      APPARCH_CHECK(!advertised);
    }
  }

  auto sender = create_quic_or_throw(make_peer_options(true, c2s, s2c));
  auto hdrs = http3_encode_connect_headers("example.com:443", "websocket");
  APPARCH_CHECK(hdrs.ok());
  auto section = qpack_encode_field_section(hdrs.value());
  APPARCH_CHECK(section.ok());
  auto h3_frame = http3_encode_frame(
      {static_cast<std::uint64_t>(Http3FrameType::kHeaders),
       section.value()});
  APPARCH_CHECK(h3_frame.ok());
  auto sent = sender.send_stream(0U, h3_frame.value(), true, 100);
  APPARCH_CHECK(sent.ok());
  if (sent.ok()) {
    for (const auto& p : sent.value()) {
      APPARCH_CHECK(!server.value().receive_packet(p, 100).ok());
    }
  }
}

APPARCH_TEST_CASE("HTTP/3 server push frame helpers") {
  auto section = qpack_encode_field_section({{":method", "GET"},
                                             {":scheme", "https"},
                                             {":authority", "example.com"},
                                             {":path", "/app.js"}});
  APPARCH_CHECK(section.ok());
  if (!section.ok()) return;
  auto promise = http3_encode_push_promise(7U, section.value());
  APPARCH_CHECK(promise.ok());
  if (!promise.ok()) return;
  APPARCH_CHECK_EQ(promise.value().type,
                   static_cast<std::uint64_t>(Http3FrameType::kPushPromise));
  auto decoded = http3_decode_push_promise(promise.value().payload);
  APPARCH_CHECK(decoded.ok());
  if (decoded.ok()) {
    APPARCH_CHECK_EQ(decoded.value().first, 7U);
    APPARCH_CHECK_EQ(decoded.value().second, std::string_view(section.value()));
  }
  const std::string odd_payload = quic_encode_varint(1U).value() +
                                  quic_encode_varint(2U).value();
  auto odd = http3_decode_push_promise(odd_payload);
  APPARCH_CHECK(odd.ok() && odd.value().first == 1U &&
                odd.value().second == std::string_view("\x02", 1));
  APPARCH_CHECK(!http3_decode_push_promise("").ok());

  auto cancel = http3_encode_cancel_push(3U);
  APPARCH_CHECK(cancel.ok());
  APPARCH_CHECK_EQ(cancel.value().type,
                   static_cast<std::uint64_t>(Http3FrameType::kCancelPush));
  auto cancel_id = http3_decode_cancel_push(cancel.value().payload);
  APPARCH_CHECK(cancel_id.ok() && cancel_id.value() == 3U);
  APPARCH_CHECK(!http3_decode_cancel_push(std::string("\x00\x00", 2)).ok());

  auto max_push = http3_encode_max_push_id(15U);
  APPARCH_CHECK(max_push.ok());
  APPARCH_CHECK_EQ(max_push.value().type,
                   static_cast<std::uint64_t>(Http3FrameType::kMaxPushId));
  auto max_id = http3_decode_max_push_id(max_push.value().payload);
  APPARCH_CHECK(max_id.ok() && max_id.value() == 15U);
  APPARCH_CHECK(!http3_decode_max_push_id("").ok());

  std::vector<Http3Frame> push_frames;
  push_frames.push_back(
      {static_cast<std::uint64_t>(Http3FrameType::kHeaders), section.value()});
  push_frames.push_back(
      {static_cast<std::uint64_t>(Http3FrameType::kData), "payload"});
  auto push_stream = http3_encode_push_stream(4U, push_frames);
  APPARCH_CHECK(push_stream.ok());
  if (push_stream.ok()) {
    APPARCH_CHECK_EQ(push_stream.value().substr(0U, 2U),
                     std::string("\x01\x04", 2));
    auto frames = http3_decode_frames(push_stream.value().substr(2U));
    APPARCH_CHECK(frames.ok());
    if (frames.ok()) {
      APPARCH_CHECK_EQ(frames.value().size(), 2U);
      APPARCH_CHECK_EQ(frames.value()[0].type,
                       static_cast<std::uint64_t>(Http3FrameType::kHeaders));
      APPARCH_CHECK_EQ(frames.value()[1].payload, std::string("payload"));
    }
  }
}

APPARCH_TEST_CASE(
    "HTTP/3 server push PUSH_PROMISE, push stream and CANCEL_PUSH over QUIC") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client_qopts = make_peer_options(true, c2s, s2c);
  auto server_qopts = make_peer_options(false, c2s, s2c);
  client_qopts.max_data = client_qopts.max_stream_data =
      client_qopts.peer_max_data = client_qopts.peer_max_stream_data = 1U << 20;
  server_qopts.max_data = server_qopts.max_stream_data =
      server_qopts.peer_max_data = server_qopts.peer_max_stream_data = 1U << 20;

  Http3SessionOptions copts;
  copts.max_push_id = 3U;
  auto server =
      Http3ServerSession::create(create_quic_or_throw(server_qopts));
  auto client =
      Http3Session::create(create_quic_or_throw(client_qopts), copts);
  APPARCH_CHECK(server.ok() && client.ok());
  if (!server.ok() || !client.ok()) return;

  auto deliver = [](auto& dst,
                    const apparch::foundation::Result<std::vector<std::string>>& out,
                    std::int64_t now) {
    if (!out.ok()) return false;
    for (const auto& p : out.value()) {
      if (!dst.receive_packet(p, now).ok()) return false;
    }
    return true;
  };
  auto pump = [&](int rounds, std::int64_t start_ms) {
    std::int64_t now = start_ms;
    for (int i = 0; i < rounds; ++i) {
      if (!deliver(server.value(), client.value().drain(now), now)) return false;
      if (!deliver(client.value(), server.value().drain(now), now)) return false;
      now += 5;
    }
    return true;
  };

  APPARCH_CHECK(pump(3, 1000));
  auto advertised = server.value().client_max_push_id();
  APPARCH_CHECK(advertised.has_value() && advertised.value() == 3U);

  Http3Request app_js;
  app_js.method = "GET";
  app_js.scheme = "https";
  app_js.authority = "example.com";
  app_js.path = "/app.js";
  APPARCH_CHECK(!server.value().promise_push(0U, app_js).ok());

  Http3Request index;
  index.method = "GET";
  index.scheme = "https";
  index.authority = "example.com";
  index.path = "/index.html";
  Http3Request page2 = index;
  page2.path = "/page2.html";
  APPARCH_CHECK(deliver(server.value(), client.value().submit(index), 1080));
  APPARCH_CHECK(deliver(server.value(), client.value().submit(page2), 1085));
  APPARCH_CHECK(pump(3, 1100));
  auto req0 = server.value().take_request(0U);
  auto req4 = server.value().take_request(4U);
  APPARCH_CHECK(req0.ok() && req0.value().has_value());
  APPARCH_CHECK(req4.ok() && req4.value().has_value());

  // PUSH_PROMISE frames must precede the final responses on request streams.
  auto push0 = server.value().promise_push(0U, app_js);
  APPARCH_CHECK(push0.ok() && push0.value() == 0U);
  auto duplicate = server.value().promise_push(4U, app_js, 0U);
  APPARCH_CHECK(duplicate.ok() && duplicate.value() == 0U);
  Http3Request other_js = app_js;
  other_js.path = "/other.js";
  APPARCH_CHECK(!server.value().promise_push(0U, other_js, 0U).ok());
  Http3Request unsafe;
  unsafe.method = "POST";
  unsafe.scheme = "https";
  unsafe.authority = "example.com";
  unsafe.path = "/app.js";
  APPARCH_CHECK(!server.value().promise_push(0U, unsafe).ok());

  Http3Request css = app_js;
  css.path = "/style.css";
  auto push1 = server.value().promise_push(0U, css);
  APPARCH_CHECK(push1.ok() && push1.value() == 1U);
  Http3Request icon = app_js;
  icon.path = "/icon.png";
  auto push2 = server.value().promise_push(0U, icon);
  APPARCH_CHECK(push2.ok() && push2.value() == 2U);
  Http3Request extra = app_js;
  extra.path = "/extra.js";
  auto push3 = server.value().promise_push(0U, extra);
  APPARCH_CHECK(push3.ok() && push3.value() == 3U);
  extra.path = "/overflow.js";
  APPARCH_CHECK(!server.value().promise_push(0U, extra).ok());
  APPARCH_CHECK(deliver(client.value(), server.value().drain(1120), 1120));
  auto promised = client.value().promised_push_ids();
  APPARCH_CHECK_EQ(promised.size(), 4U);

  // Client cancels push 1 before the server opens its push stream.
  APPARCH_CHECK(!client.value().cancel_push(99U).ok());
  auto client_cancel = client.value().cancel_push(1U);
  APPARCH_CHECK(deliver(server.value(), client_cancel, 1150));
  APPARCH_CHECK(!server.value().submit_push_response(1U, 200, "body{}").ok());

  // Server fulfills push 0 and cancels push 2.
  auto fulfilled = server.value().submit_push_response(
      0U, 200, "console.log(1);",
      {{"content-type", "application/javascript"}});
  APPARCH_CHECK(fulfilled.ok());
  APPARCH_CHECK(deliver(client.value(), fulfilled, 1170));
  APPARCH_CHECK(!server.value().submit_push_response(0U, 200, "again").ok());
  auto server_cancel = server.value().cancel_push(2U);
  APPARCH_CHECK(server_cancel.ok());
  APPARCH_CHECK(deliver(client.value(), server_cancel, 1175));
  APPARCH_CHECK(!server.value().cancel_push(2U).ok());

  // Final responses on the triggering request streams.
  auto main_resp = server.value().submit_response(0U, 200, "<html>ok</html>");
  APPARCH_CHECK(deliver(client.value(), main_resp, 1180));
  auto page2_resp = server.value().submit_response(4U, 200, "<html>two</html>");
  APPARCH_CHECK(deliver(client.value(), page2_resp, 1185));

  auto ready = client.value().pending_push_ids();
  APPARCH_CHECK_EQ(ready.size(), 1U);
  if (!ready.empty()) APPARCH_CHECK_EQ(ready[0], 0U);
  auto taken = client.value().take_push_response(0U);
  APPARCH_CHECK(taken.ok() && taken.value().has_value());
  if (taken.ok() && taken.value().has_value()) {
    const Http3PushResponse& push = taken.value().value();
    APPARCH_CHECK_EQ(push.push_id, 0U);
    APPARCH_CHECK_EQ(push.request.path, std::string("/app.js"));
    APPARCH_CHECK_EQ(push.request.authority, std::string("example.com"));
    APPARCH_CHECK_EQ(push.response.status, 200);
    APPARCH_CHECK_EQ(push.response.body, std::string("console.log(1);"));
    APPARCH_CHECK_EQ(push.response.fields.size(), 1U);
    APPARCH_CHECK_EQ(push.response.fields[0].name, std::string("content-type"));
    APPARCH_CHECK_EQ(push.associated_request_streams.size(), 2U);
    APPARCH_CHECK_EQ(push.associated_request_streams[0], 0U);
    APPARCH_CHECK_EQ(push.associated_request_streams[1], 4U);
  }
  APPARCH_CHECK(!client.value().take_push_response(0U).value().has_value());
  promised = client.value().promised_push_ids();
  APPARCH_CHECK_EQ(promised.size(), 1U);
  if (!promised.empty()) APPARCH_CHECK_EQ(promised[0], 3U);

  // MAX_PUSH_ID can be raised but never lowered.
  APPARCH_CHECK(!client.value().increase_max_push_id(2U).ok());
  auto raised = client.value().increase_max_push_id(7U);
  APPARCH_CHECK(deliver(server.value(), raised, 1200));
  advertised = server.value().client_max_push_id();
  APPARCH_CHECK(advertised.has_value() && advertised.value() == 7U);
  Http3Request page3 = index;
  page3.path = "/page3.html";
  APPARCH_CHECK(deliver(server.value(), client.value().submit(page3), 1210));
  APPARCH_CHECK(pump(3, 1250));
  auto req8 = server.value().take_request(8U);
  APPARCH_CHECK(req8.ok() && req8.value().has_value());
  extra.path = "/extra.js";
  auto push4 = server.value().promise_push(8U, extra);
  APPARCH_CHECK(push4.ok() && push4.value() == 4U);
  APPARCH_CHECK(deliver(client.value(), server.value().drain(1270), 1270));
  APPARCH_CHECK(deliver(client.value(),
                        server.value().submit_push_response(4U, 200, "more"),
                        1275));
  APPARCH_CHECK(deliver(client.value(),
                        server.value().submit_response(8U, 200, "<html>3</html>"),
                        1280));
  auto taken4 = client.value().take_push_response(4U);
  APPARCH_CHECK(taken4.ok() && taken4.value().has_value());
  if (taken4.ok() && taken4.value().has_value()) {
    APPARCH_CHECK_EQ(taken4.value().value().request.path, std::string("/extra.js"));
    APPARCH_CHECK_EQ(taken4.value().value().response.body, std::string("more"));
  }
  APPARCH_CHECK(pump(2, 1300));
}

APPARCH_TEST_CASE("HTTP/3 server push protocol errors") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto packet = [](const QuicKeys& keys, std::string_view dcid,
                   std::uint64_t pn, std::uint64_t stream_id,
                   std::string_view data, bool fin) {
    QuicFrame frame;
    frame.type = static_cast<std::uint64_t>(QuicFrameType::kStream) |
                 kQuicStreamBitOff | kQuicStreamBitLen |
                 (fin ? kQuicStreamBitFin : 0U);
    frame.stream_id = stream_id;
    frame.offset = 0U;
    frame.fin = fin;
    frame.data.assign(data);
    std::string payload = quic_encode_frame(frame).value();
    QuicHeader hdr;
    hdr.long_header = false;
    hdr.dcid.assign(dcid);
    hdr.packet_number = pn;
    auto enc = quic_encode_header(hdr, quic_packet_number_length(pn, 0U),
                                  payload.size());
    return quic_protect_packet(keys, false, enc.value().bytes,
                               enc.value().pn_offset, enc.value().pn_length, pn,
                               payload)
        .value();
  };
  auto settings_frame = []() {
    return http3_encode_frame(
               {static_cast<std::uint64_t>(Http3FrameType::kSettings),
                http3_encode_settings(
                    {{kHttp3SettingMaxFieldSectionSize, 16384U}})
                    .value()})
        .value();
  };

  // Client rejects MAX_PUSH_ID sent by the server on the control stream.
  {
    auto client = Http3Session::create(create_quic_or_throw(
        make_peer_options(true, c2s, s2c)));
    APPARCH_CHECK(client.ok());
    if (!client.ok()) return;
    std::string data = quic_encode_varint(kHttp3ControlStreamType).value();
    data.append(settings_frame());
    data.append(http3_encode_frame(http3_encode_max_push_id(5U).value()).value());
    APPARCH_CHECK(!client.value()
                       .receive_packet(packet(s2c, "client-scid", 1U, 3U, data,
                                              false),
                                       100)
                       .ok());
  }
  // Client rejects a push stream referencing a push ID above MAX_PUSH_ID.
  {
    Http3SessionOptions opts;
    opts.max_push_id = 1U;
    auto client = Http3Session::create(
        create_quic_or_throw(make_peer_options(true, c2s, s2c)), opts);
    APPARCH_CHECK(client.ok());
    if (!client.ok()) return;
    auto frames = std::vector<Http3Frame>{
        {static_cast<std::uint64_t>(Http3FrameType::kHeaders), "section"}};
    auto stream = http3_encode_push_stream(9U, frames);
    APPARCH_CHECK(stream.ok());
    if (stream.ok()) {
      APPARCH_CHECK(!client.value()
                         .receive_packet(packet(s2c, "client-scid", 1U, 15U,
                                                stream.value(), true),
                                         100)
                         .ok());
    }
  }
  // Server rejects a decreasing MAX_PUSH_ID and an unpromised CANCEL_PUSH.
  {
    auto server = Http3ServerSession::create(create_quic_or_throw(
        make_peer_options(false, c2s, s2c)));
    APPARCH_CHECK(server.ok());
    if (!server.ok()) return;
    std::string data = quic_encode_varint(kHttp3ControlStreamType).value();
    data.append(settings_frame());
    data.append(http3_encode_frame(http3_encode_max_push_id(5U).value()).value());
    data.append(http3_encode_frame(http3_encode_max_push_id(3U).value()).value());
    APPARCH_CHECK(!server.value()
                       .receive_packet(packet(c2s, "server-scid", 1U, 2U, data,
                                              false),
                                       100)
                       .ok());
  }
  {
    auto server = Http3ServerSession::create(create_quic_or_throw(
        make_peer_options(false, c2s, s2c)));
    APPARCH_CHECK(server.ok());
    if (!server.ok()) return;
    std::string data = quic_encode_varint(kHttp3ControlStreamType).value();
    data.append(settings_frame());
    data.append(http3_encode_frame(http3_encode_max_push_id(5U).value()).value());
    data.append(http3_encode_frame(http3_encode_cancel_push(2U).value()).value());
    APPARCH_CHECK(!server.value()
                       .receive_packet(packet(c2s, "server-scid", 1U, 2U, data,
                                              false),
                                       100)
                       .ok());
  }
}

APPARCH_TEST_CASE(
    "HTTP/3 server push with QPACK dynamic table and Section Acknowledgment") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client_qopts = make_peer_options(true, c2s, s2c);
  auto server_qopts = make_peer_options(false, c2s, s2c);
  client_qopts.max_data = client_qopts.max_stream_data =
      client_qopts.peer_max_data = client_qopts.peer_max_stream_data = 1U << 20;
  server_qopts.max_data = server_qopts.max_stream_data =
      server_qopts.peer_max_data = server_qopts.peer_max_stream_data = 1U << 20;

  Http3SessionOptions opts;
  opts.qpack_max_table_capacity = 1024U;
  opts.qpack_blocked_streams = 16U;
  Http3SessionOptions copts = opts;
  copts.max_push_id = 2U;
  auto server = Http3ServerSession::create(
      create_quic_or_throw(server_qopts), opts);
  auto client = Http3Session::create(
      create_quic_or_throw(client_qopts), copts);
  APPARCH_CHECK(server.ok() && client.ok());
  if (!server.ok() || !client.ok()) return;

  auto deliver = [](auto& dst,
                    const apparch::foundation::Result<std::vector<std::string>>& out,
                    std::int64_t now) {
    if (!out.ok()) return false;
    for (const auto& p : out.value()) {
      if (!dst.receive_packet(p, now).ok()) return false;
    }
    return true;
  };
  auto pump = [&](int rounds, std::int64_t start_ms) {
    std::int64_t now = start_ms;
    for (int i = 0; i < rounds; ++i) {
      if (!deliver(server.value(), client.value().drain(now), now)) return false;
      if (!deliver(client.value(), server.value().drain(now), now)) return false;
      now += 5;
    }
    return true;
  };

  APPARCH_CHECK(pump(3, 1000));
  Http3Request index;
  index.method = "GET";
  index.scheme = "https";
  index.authority = "example.com";
  index.path = "/index.html";
  auto sent = client.value().submit(index);
  APPARCH_CHECK(sent.ok());
  APPARCH_CHECK(deliver(server.value(), sent, 1080));
  APPARCH_CHECK(pump(3, 1100));
  auto req = server.value().take_request(0U);
  APPARCH_CHECK(req.ok() && req.value().has_value());
  Http3Request pushed;
  pushed.method = "GET";
  pushed.scheme = "https";
  pushed.authority = "example.com";
  pushed.path = "/generated/app.js";
  auto id = server.value().promise_push(0U, pushed);
  APPARCH_CHECK(id.ok() && id.value() == 0U);
  auto fulfilled = server.value().submit_push_response(
      0U, 200, "let x = 'dynamic qpack';",
      {{"content-type", "application/javascript"},
       {"cache-control", "max-age=600"}});
  APPARCH_CHECK(fulfilled.ok());
  APPARCH_CHECK(deliver(client.value(), fulfilled, 1150));
  APPARCH_CHECK(deliver(client.value(),
                        server.value().submit_response(0U, 200, "<html/>"),
                        1155));
  APPARCH_CHECK(pump(4, 1200));
  APPARCH_CHECK(server.value().qpack_known_received_count() > 0U);
  auto push = client.value().take_push_response(0U);
  APPARCH_CHECK(push.ok() && push.value().has_value());
  if (push.ok() && push.value().has_value()) {
    APPARCH_CHECK_EQ(push.value().value().request.path,
                     std::string("/generated/app.js"));
    APPARCH_CHECK_EQ(push.value().value().response.status, 200);
    APPARCH_CHECK_EQ(push.value().value().response.body,
                     std::string("let x = 'dynamic qpack';"));
    APPARCH_CHECK_EQ(push.value().value().response.fields.size(), 2U);
  }
}

APPARCH_TEST_CASE("HTTP/3 graceful shutdown drains in-flight request before CONNECTION_CLOSE") {
  const QuicKeys c2s = make_keys(7);
  const QuicKeys s2c = make_keys(71);
  auto server = Http3ServerSession::create(
      create_quic_or_throw(make_peer_options(false, c2s, s2c)));
  auto client = Http3Session::create(
      create_quic_or_throw(make_peer_options(true, c2s, s2c)));
  APPARCH_CHECK(server.ok() && client.ok());
  if (!server.ok() || !client.ok()) return;

  auto deliver = [](auto& dst,
                    const apparch::foundation::Result<std::vector<std::string>>& out,
                    std::int64_t now) {
    if (!out.ok()) return false;
    for (const auto& p : out.value()) {
      if (!dst.receive_packet(p, now).ok()) return false;
    }
    return true;
  };
  APPARCH_CHECK(deliver(server.value(), client.value().drain(100), 100));
  APPARCH_CHECK(deliver(client.value(), server.value().drain(105), 105));
  APPARCH_CHECK(deliver(server.value(), client.value().drain(110), 110));

  Http3Request req;
  req.authority = "example.com";
  req.path = "/slow";
  auto sent = client.value().submit(req);
  APPARCH_CHECK(sent.ok());
  APPARCH_CHECK(deliver(server.value(), sent, 120));
  auto taken = server.value().take_request(0U);
  APPARCH_CHECK(taken.ok() && taken.value().has_value());

  auto shutdown = server.value().initiate_shutdown(130, 5000);
  APPARCH_CHECK(shutdown.ok());
  if (!shutdown.ok()) return;
  APPARCH_CHECK_EQ(server.value().shutdown_phase(),
                   Http3ShutdownPhase::kDraining);
  APPARCH_CHECK_EQ(server.value().draining_request_count(), std::size_t(1U));
  APPARCH_CHECK(deliver(client.value(), shutdown, 135));
  APPARCH_CHECK_EQ(client.value().peer_goaway().value_or(99U), 4U);
  APPARCH_CHECK(client.value().retryable_streams().empty());
  APPARCH_CHECK(!client.value().submit(req).ok());

  APPARCH_CHECK(deliver(server.value(), client.value().drain(140), 140));
  auto still = server.value().drain(150);
  APPARCH_CHECK(still.ok());
  APPARCH_CHECK_EQ(server.value().shutdown_phase(),
                   Http3ShutdownPhase::kDraining);

  auto resp = server.value().submit_response(0U, 200, "done", {}, 160);
  APPARCH_CHECK(resp.ok());
  APPARCH_CHECK(deliver(client.value(), resp, 165));
  auto done = client.value().take_response(0U);
  APPARCH_CHECK(done.ok() && done.value().has_value());
  if (done.ok() && done.value().has_value()) {
    APPARCH_CHECK_EQ(done.value().value().body, std::string("done"));
  }

  auto closing = server.value().drain(170);
  APPARCH_CHECK(closing.ok() && !closing.value().empty());
  APPARCH_CHECK_EQ(server.value().shutdown_phase(), Http3ShutdownPhase::kClosed);
  APPARCH_CHECK(!server.value().shutdown_timed_out());
  APPARCH_CHECK_EQ(server.value().shutdown_close_error_code(),
                   std::uint64_t(kHttp3NoError));
  APPARCH_CHECK(deliver(client.value(), closing, 175));
  APPARCH_CHECK(client.value().connection_closed());
}

APPARCH_TEST_CASE("HTTP/3 graceful shutdown timeout force-closes stalled request") {
  const QuicKeys c2s = make_keys(9);
  const QuicKeys s2c = make_keys(91);
  auto server = Http3ServerSession::create(
      create_quic_or_throw(make_peer_options(false, c2s, s2c)));
  auto client = Http3Session::create(
      create_quic_or_throw(make_peer_options(true, c2s, s2c)));
  APPARCH_CHECK(server.ok() && client.ok());
  if (!server.ok() || !client.ok()) return;

  auto deliver = [](auto& dst,
                    const apparch::foundation::Result<std::vector<std::string>>& out,
                    std::int64_t now) {
    if (!out.ok()) return false;
    for (const auto& p : out.value()) {
      if (!dst.receive_packet(p, now).ok()) return false;
    }
    return true;
  };
  APPARCH_CHECK(deliver(server.value(), client.value().drain(200), 200));
  APPARCH_CHECK(deliver(client.value(), server.value().drain(205), 205));
  APPARCH_CHECK(deliver(server.value(), client.value().drain(210), 210));

  Http3Request req;
  req.authority = "example.com";
  req.path = "/stalled";
  auto sent = client.value().submit(req);
  APPARCH_CHECK(sent.ok());
  APPARCH_CHECK(deliver(server.value(), sent, 215));
  APPARCH_CHECK(server.value().take_request(0U).ok());

  auto shutdown = server.value().initiate_shutdown(220, 50, kHttp3RequestCancelled);
  APPARCH_CHECK(shutdown.ok());
  APPARCH_CHECK_EQ(server.value().shutdown_phase(),
                   Http3ShutdownPhase::kDraining);
  APPARCH_CHECK(server.value().drain(260).ok());
  APPARCH_CHECK_EQ(server.value().shutdown_phase(),
                   Http3ShutdownPhase::kDraining);
  auto closing = server.value().drain(270);
  APPARCH_CHECK(closing.ok() && !closing.value().empty());
  APPARCH_CHECK_EQ(server.value().shutdown_phase(), Http3ShutdownPhase::kClosed);
  APPARCH_CHECK(server.value().shutdown_timed_out());
  APPARCH_CHECK_EQ(server.value().shutdown_close_error_code(),
                   std::uint64_t(kHttp3RequestCancelled));
  APPARCH_CHECK_EQ(server.value().close_error_code(),
                   std::uint64_t(kHttp3RequestCancelled));
}

APPARCH_TEST_CASE("HTTP/3 client auto-close on GOAWAY exposes retryable streams") {
  const QuicKeys c2s = make_keys(11);
  const QuicKeys s2c = make_keys(111);
  Http3SessionOptions copts;
  copts.shutdown_grace_ms = 1000;
  auto server = Http3ServerSession::create(
      create_quic_or_throw(make_peer_options(false, c2s, s2c)));
  auto client = Http3Session::create(
      create_quic_or_throw(make_peer_options(true, c2s, s2c)), copts);
  APPARCH_CHECK(server.ok() && client.ok());
  if (!server.ok() || !client.ok()) return;

  auto deliver = [](auto& dst,
                    const apparch::foundation::Result<std::vector<std::string>>& out,
                    std::int64_t now) {
    if (!out.ok()) return false;
    for (const auto& p : out.value()) {
      if (!dst.receive_packet(p, now).ok()) return false;
    }
    return true;
  };
  APPARCH_CHECK(deliver(server.value(), client.value().drain(300), 300));
  APPARCH_CHECK(deliver(client.value(), server.value().drain(305), 305));
  APPARCH_CHECK(deliver(server.value(), client.value().drain(310), 310));

  Http3Request req;
  req.authority = "example.com";
  req.path = "/inflight";
  APPARCH_CHECK(deliver(server.value(), client.value().submit(req), 315));
  APPARCH_CHECK(deliver(server.value(), client.value().submit(req), 316));
  APPARCH_CHECK(server.value().take_request(0U).ok());
  APPARCH_CHECK(server.value().take_request(4U).ok());

  auto go = server.value().goaway(4U, 320);
  APPARCH_CHECK(go.ok());
  APPARCH_CHECK(deliver(client.value(), go, 325));
  APPARCH_CHECK_EQ(client.value().shutdown_phase(),
                   Http3ShutdownPhase::kDraining);
  APPARCH_CHECK_EQ(client.value().peer_goaway().value_or(99U), 4U);
  const auto retryable = client.value().retryable_streams();
  APPARCH_CHECK_EQ(retryable.size(), std::size_t(1U));
  APPARCH_CHECK_EQ(retryable.front(), 4U);
  APPARCH_CHECK(client.value().drain(330).ok());
  APPARCH_CHECK_EQ(client.value().shutdown_phase(),
                   Http3ShutdownPhase::kDraining);

  auto resp = server.value().submit_response(0U, 200, "ok", {}, 335);
  APPARCH_CHECK(resp.ok());
  APPARCH_CHECK(deliver(client.value(), resp, 340));
  auto done = client.value().take_response(0U);
  APPARCH_CHECK(done.ok() && done.value().has_value());

  auto closing = client.value().drain(345);
  APPARCH_CHECK(closing.ok() && !closing.value().empty());
  APPARCH_CHECK_EQ(client.value().shutdown_phase(), Http3ShutdownPhase::kClosed);
  APPARCH_CHECK(!client.value().shutdown_timed_out());
  APPARCH_CHECK_EQ(client.value().shutdown_close_error_code(),
                   std::uint64_t(kHttp3NoError));
  APPARCH_CHECK_EQ(client.value().retryable_streams().size(), std::size_t(1U));
  APPARCH_CHECK(deliver(server.value(), closing, 350));
  APPARCH_CHECK(server.value().connection_closed());
}

APPARCH_TEST_CASE("HTTP/3 client graceful drain timeout closes stalled request") {
  const QuicKeys c2s = make_keys(13);
  const QuicKeys s2c = make_keys(131);
  Http3SessionOptions copts;
  copts.shutdown_grace_ms = 50;
  auto server = Http3ServerSession::create(
      create_quic_or_throw(make_peer_options(false, c2s, s2c)));
  auto client = Http3Session::create(
      create_quic_or_throw(make_peer_options(true, c2s, s2c)), copts);
  APPARCH_CHECK(server.ok() && client.ok());
  if (!server.ok() || !client.ok()) return;

  auto deliver = [](auto& dst,
                    const apparch::foundation::Result<std::vector<std::string>>& out,
                    std::int64_t now) {
    if (!out.ok()) return false;
    for (const auto& p : out.value()) {
      if (!dst.receive_packet(p, now).ok()) return false;
    }
    return true;
  };
  APPARCH_CHECK(deliver(server.value(), client.value().drain(400), 400));
  APPARCH_CHECK(deliver(client.value(), server.value().drain(405), 405));
  APPARCH_CHECK(deliver(server.value(), client.value().drain(410), 410));

  Http3Request req;
  req.authority = "example.com";
  req.path = "/stalled";
  APPARCH_CHECK(deliver(server.value(), client.value().submit(req), 415));
  APPARCH_CHECK(server.value().take_request(0U).ok());
  auto go = server.value().goaway(4U, 420);
  APPARCH_CHECK(go.ok());
  APPARCH_CHECK(deliver(client.value(), go, 425));
  APPARCH_CHECK_EQ(client.value().shutdown_phase(),
                   Http3ShutdownPhase::kDraining);
  APPARCH_CHECK(client.value().drain(465).ok());
  APPARCH_CHECK_EQ(client.value().shutdown_phase(),
                   Http3ShutdownPhase::kDraining);
  auto closing = client.value().drain(475);
  APPARCH_CHECK(closing.ok() && !closing.value().empty());
  APPARCH_CHECK_EQ(client.value().shutdown_phase(), Http3ShutdownPhase::kClosed);
  APPARCH_CHECK(client.value().shutdown_timed_out());
  APPARCH_CHECK_EQ(client.value().shutdown_close_error_code(),
                   std::uint64_t(kHttp3RequestCancelled));
}

APPARCH_TEST_CASE("HTTP/3 DATAGRAM RFC 9297 codec and SETTINGS validation") {
  // Quarter Stream ID = client bidi stream ID / 4; max legal value 2^60-1.
  Http3Datagram d;
  d.quarter_stream_id = 17U;
  d.payload = "hello datagram";
  auto encoded = http3_encode_datagram(d);
  APPARCH_CHECK(encoded.ok());
  if (encoded.ok()) {
    auto decoded = http3_decode_datagram(encoded.value());
    APPARCH_CHECK(decoded.ok());
    if (decoded.ok()) {
      APPARCH_CHECK_EQ(decoded.value().quarter_stream_id, 17U);
      APPARCH_CHECK_EQ(decoded.value().payload, std::string("hello datagram"));
    }
  }

  Http3Datagram max_d;
  max_d.quarter_stream_id = (1ULL << 60) - 1ULL;
  auto max_enc = http3_encode_datagram(max_d);
  APPARCH_CHECK(max_enc.ok());
  if (max_enc.ok()) {
    auto max_dec = http3_decode_datagram(max_enc.value());
    APPARCH_CHECK(max_dec.ok() && max_dec.value().quarter_stream_id ==
                                      max_d.quarter_stream_id);
  }

  max_d.quarter_stream_id = 1ULL << 60;
  APPARCH_CHECK(!http3_encode_datagram(max_d).ok());
  APPARCH_CHECK(!http3_decode_datagram("").ok());
  APPARCH_CHECK(!http3_decode_datagram(quic_encode_varint(1ULL << 60).value())
                     .ok());
  APPARCH_CHECK_EQ(kHttp3SettingH3Datagram, kHttp3DatagramError);
  APPARCH_CHECK(!http3_decode_settings(
                     http3_encode_settings({{kHttp3SettingH3Datagram, 2U}})
                         .value())
                     .ok());
  APPARCH_CHECK(http3_decode_settings(
                    http3_encode_settings({{kHttp3SettingH3Datagram, 1U}})
                        .value())
                    .ok());
}

APPARCH_TEST_CASE("HTTP/3 DATAGRAM negotiation and bidirectional exchange") {
  const QuicKeys keys_c2s = make_keys(1);
  const QuicKeys keys_s2c = make_keys(40);
  auto client_qopts = make_peer_options(true, keys_c2s, keys_s2c);
  auto server_qopts = make_peer_options(false, keys_c2s, keys_s2c);
  client_qopts.max_datagram_frame_size = client_qopts.peer_max_datagram_frame_size =
      1200U;
  server_qopts.max_datagram_frame_size = server_qopts.peer_max_datagram_frame_size =
      1200U;

  Http3SessionOptions sopts;
  sopts.enable_datagram = true;
  sopts.enable_connect_protocol = true;
  Http3SessionOptions copts;
  copts.enable_datagram = true;
  auto server =
      Http3ServerSession::create(create_quic_or_throw(server_qopts), sopts);
  auto client = Http3Session::create(create_quic_or_throw(client_qopts), copts);
  APPARCH_CHECK(server.ok() && client.ok());
  if (!server.ok() || !client.ok()) return;

  auto deliver = [](auto& dst,
                    const apparch::foundation::Result<std::vector<std::string>>& out,
                    std::int64_t now) {
    if (!out.ok()) return false;
    for (const auto& p : out.value()) {
      if (!dst.receive_packet(p, now).ok()) return false;
    }
    return true;
  };
  auto pump = [&](int rounds, std::int64_t start_ms) {
    std::int64_t now = start_ms;
    for (int i = 0; i < rounds; ++i) {
      if (!deliver(server.value(), client.value().drain(now), now)) return false;
      if (!deliver(client.value(), server.value().drain(now), now)) return false;
      now += 5;
    }
    return true;
  };

  APPARCH_CHECK(pump(3, 1000));
  APPARCH_CHECK(client.value().datagram_enabled());
  APPARCH_CHECK(server.value().datagram_enabled());
  auto c_settings = client.value().take_peer_settings();
  APPARCH_CHECK(c_settings.ok() && c_settings.value().has_value());
  bool negotiated = false;
  if (c_settings.ok() && c_settings.value().has_value()) {
    for (const auto& kv : c_settings.value().value()) {
      if (kv.first == kHttp3SettingH3Datagram && kv.second == 1U) {
        negotiated = true;
      }
    }
  }
  APPARCH_CHECK(negotiated);

  // No datagrams before the request stream exists.
  APPARCH_CHECK(!client.value().send_datagram(0U, "early").ok());
  APPARCH_CHECK(!client.value().send_datagram(2U, "uni").ok());

  // RFC 9297: GET/POST streams end with FIN and have no datagram semantics;
  // use an Extended CONNECT tunnel so both stream halves stay open.
  auto opened = client.value().submit_connect("example.com:443", "websocket");
  APPARCH_CHECK(opened.ok() && opened.value() == 0U);
  APPARCH_CHECK(pump(3, 1020));
  APPARCH_CHECK(server.value().pending_request_streams().size() == 1U);
  auto accept = server.value().submit_response(0U, 200);
  APPARCH_CHECK(deliver(client.value(), accept, 1022));
  APPARCH_CHECK(client.value().connect_closed(0U) == false);
  APPARCH_CHECK(server.value().connect_closed(0U) == false);

  auto c2s = client.value().send_datagram(0U, "ping");
  APPARCH_CHECK(c2s.ok() && !c2s.value().empty());
  APPARCH_CHECK(deliver(server.value(), c2s, 1025));
  auto s_rx = server.value().take_datagrams();
  APPARCH_CHECK(s_rx.ok() && s_rx.value().size() == 1U);
  if (s_rx.ok() && s_rx.value().size() == 1U) {
    APPARCH_CHECK_EQ(s_rx.value()[0].quarter_stream_id, 0U);
    APPARCH_CHECK_EQ(s_rx.value()[0].payload, std::string("ping"));
  }

  auto s2c = server.value().send_datagram(0U, "pong");
  APPARCH_CHECK(s2c.ok() && !s2c.value().empty());
  APPARCH_CHECK(deliver(client.value(), s2c, 1030));
  auto c_rx = client.value().take_datagrams();
  APPARCH_CHECK(c_rx.ok() && c_rx.value().size() == 1U);
  if (c_rx.ok() && c_rx.value().size() == 1U) {
    APPARCH_CHECK_EQ(c_rx.value()[0].quarter_stream_id, 0U);
    APPARCH_CHECK_EQ(c_rx.value()[0].payload, std::string("pong"));
  }

  // Malformed datagram (truncated Quarter Stream ID) is rejected.
  APPARCH_CHECK(!server.value().receive_datagram("").ok());
  APPARCH_CHECK(!server.value().receive_datagram(
                      quic_encode_varint(1ULL << 60).value())
                     .ok());

  // RFC 9297 section 2.1: datagrams arriving after the receive side closed
  // are silently dropped.
  auto c_fin = client.value().finish_connect(0U);
  APPARCH_CHECK(deliver(server.value(), c_fin, 1040));
  APPARCH_CHECK(server.value().connect_closed(0U));
  auto dropped = server.value().receive_datagram(
      http3_encode_datagram(Http3Datagram{0U, "late"}).value());
  APPARCH_CHECK(dropped.ok() && dropped.value() == 0U);
  auto s_late = server.value().take_datagrams();
  APPARCH_CHECK(s_late.ok() && s_late.value().empty());

  // Datagrams on a request without negotiated semantics are refused.
  Http3SessionOptions disabled_opts;
  auto no_dgram =
      Http3ServerSession::create(create_quic_or_throw(server_qopts),
                                 disabled_opts);
  APPARCH_CHECK(no_dgram.ok());
  if (no_dgram.ok()) {
    APPARCH_CHECK(!no_dgram.value().datagram_enabled());
    auto bad = no_dgram.value().receive_datagram(
        http3_encode_datagram(Http3Datagram{0U, "x"}).value());
    APPARCH_CHECK(!bad.ok());
  }
}

APPARCH_TEST_CASE("HTTP/3 Extensible Priorities Priority field and frame codec") {
  auto def = http3_decode_priority_field("");
  APPARCH_CHECK(def.ok());
  if (def.ok()) {
    APPARCH_CHECK_EQ(def.value().urgency, std::uint8_t(3U));
    APPARCH_CHECK(!def.value().incremental);
  }
  auto p1 = http3_decode_priority_field("u=0, i");
  APPARCH_CHECK(p1.ok());
  if (p1.ok()) {
    APPARCH_CHECK_EQ(p1.value().urgency, std::uint8_t(0U));
    APPARCH_CHECK(p1.value().incremental);
  }
  // Unknown parameters, out-of-range urgency and wrongly typed values ignored.
  auto p2 = http3_decode_priority_field("u=9, u2=42, i=?0, x=foo");
  APPARCH_CHECK(p2.ok());
  if (p2.ok()) {
    APPARCH_CHECK_EQ(p2.value().urgency, std::uint8_t(3U));
    APPARCH_CHECK(!p2.value().incremental);
  }
  auto p3 = http3_decode_priority_field("u=\"high\", i=1");
  APPARCH_CHECK(p3.ok());
  if (p3.ok()) {
    APPARCH_CHECK_EQ(p3.value().urgency, std::uint8_t(3U));
    APPARCH_CHECK(!p3.value().incremental);
  }
  APPARCH_CHECK(!http3_decode_priority_field("u=3, u=4").ok());
  APPARCH_CHECK(!http3_decode_priority_field(", i").ok());
  auto wrong_type = http3_decode_priority_field("u=?1");
  APPARCH_CHECK(wrong_type.ok());
  if (wrong_type.ok()) APPARCH_CHECK_EQ(wrong_type.value().urgency, std::uint8_t(3U));

  auto encoded = http3_encode_priority_field(Http3Priority{5U, true});
  APPARCH_CHECK(encoded.ok());
  if (encoded.ok()) {
    auto decoded = http3_decode_priority_field(encoded.value());
    APPARCH_CHECK(decoded.ok());
    if (decoded.ok()) {
      APPARCH_CHECK_EQ(decoded.value().urgency, std::uint8_t(5U));
      APPARCH_CHECK(decoded.value().incremental);
    }
    auto frame = http3_encode_priority_update(
        static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdateRequest),
        8U, encoded.value());
    APPARCH_CHECK(frame.ok());
    if (frame.ok()) {
      auto wire = http3_encode_frame(frame.value());
      APPARCH_CHECK(wire.ok());
      if (wire.ok()) {
        auto decoded_frame = http3_decode_frame(wire.value());
        APPARCH_CHECK(decoded_frame.ok());
        if (decoded_frame.ok()) {
          auto body = http3_decode_priority_update(
              decoded_frame.value().type, decoded_frame.value().payload);
          APPARCH_CHECK(body.ok());
          if (body.ok()) {
            APPARCH_CHECK_EQ(body.value().first, 8U);
            auto p = http3_decode_priority_field(body.value().second);
            APPARCH_CHECK(p.ok());
            if (p.ok()) {
              APPARCH_CHECK_EQ(p.value().urgency, std::uint8_t(5U));
              APPARCH_CHECK(p.value().incremental);
            }
          }
        }
      }
    }
    auto ignored_frame = http3_encode_priority_update(
        static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdatePush), 8U,
        "u=99, i");
    APPARCH_CHECK(ignored_frame.ok());
  }
}

APPARCH_TEST_CASE(
    "HTTP/3 PRIORITY_UPDATE drives urgency and incremental scheduling") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client_qopts = make_peer_options(true, c2s, s2c);
  auto server_qopts = make_peer_options(false, c2s, s2c);

  Http3SessionOptions sopts;
  Http3SessionOptions copts;
  copts.max_push_id = 16U;
  auto server =
      Http3ServerSession::create(create_quic_or_throw(server_qopts), sopts);
  auto client =
      Http3Session::create(create_quic_or_throw(client_qopts), copts);
  APPARCH_CHECK(server.ok() && client.ok());
  if (!server.ok() || !client.ok()) return;

  auto deliver = [](auto& dst,
                    const apparch::foundation::Result<std::vector<std::string>>& out,
                    std::int64_t now) {
    if (!out.ok()) return false;
    for (const auto& p : out.value()) {
      if (!dst.receive_packet(p, now).ok()) return false;
    }
    return true;
  };
  auto pump = [&](int rounds, std::int64_t start_ms) {
    std::int64_t now = start_ms;
    for (int i = 0; i < rounds; ++i) {
      if (!deliver(server.value(), client.value().drain(now), now)) return false;
      if (!deliver(client.value(), server.value().drain(now), now)) return false;
      now += 5;
    }
    return true;
  };
  auto submit = [&](std::uint64_t expected_id, std::string_view path,
                    const std::vector<HpackHeader>& fields, std::int64_t now) {
    Http3Request req;
    req.authority = "example.com";
    req.path = path;
    req.fields = fields;
    auto out = client.value().submit(req);
    APPARCH_CHECK(out.ok());
    if (!out.ok()) return false;
    const bool delivered = deliver(server.value(), out, now);
    APPARCH_CHECK(delivered);
    APPARCH_CHECK_EQ(client.value().next_stream_id(), expected_id + 4U);
    return delivered;
  };

  APPARCH_CHECK(pump(3, 1000));
  // Submit three requests with Priority headers:
  // stream 0 u=6, stream 4 u=0 incremental, stream 8 u=0 non-incremental.
  APPARCH_CHECK(submit(0U, "/low", {{"priority", "u=6"}}, 1020));
  APPARCH_CHECK(submit(4U, "/inc", {{"priority", "u=0, i"}}, 1021));
  APPARCH_CHECK(submit(8U, "/high", {{"priority", "u=0"}}, 1022));
  auto prio = server.value().priority_for_stream(0U);
  APPARCH_CHECK_EQ(prio.urgency, std::uint8_t(6U));
  APPARCH_CHECK(!prio.incremental);
  prio = server.value().priority_for_stream(4U);
  APPARCH_CHECK_EQ(prio.urgency, std::uint8_t(0U));
  APPARCH_CHECK(prio.incremental);
  prio = server.value().priority_for_stream(8U);
  APPARCH_CHECK_EQ(prio.urgency, std::uint8_t(0U));
  APPARCH_CHECK(!prio.incremental);

  // RFC 9218 section 4.3: non-incremental u=0 first, then incremental u=0,
  // and only then u=6.
  auto next = server.value().next_response_stream();
  APPARCH_CHECK(next.has_value() && next.value() == 8U);
  auto accepted = server.value().submit_response(next.value(), 200, "high");
  APPARCH_CHECK(accepted.ok());
  APPARCH_CHECK(deliver(client.value(), accepted, 1030));
  next = server.value().next_response_stream();
  APPARCH_CHECK(next.has_value() && next.value() == 4U);
  accepted = server.value().submit_response(next.value(), 200, "inc");
  APPARCH_CHECK(accepted.ok());
  APPARCH_CHECK(deliver(client.value(), accepted, 1031));
  next = server.value().next_response_stream();
  APPARCH_CHECK(next.has_value() && next.value() == 0U);

  // Client PRIORITY_UPDATE overrides the initial header priority.
  auto upd = client.value().set_priority(4U, "u=7, i=?0");
  APPARCH_CHECK(upd.ok());
  APPARCH_CHECK(deliver(server.value(), upd, 1040));
  prio = server.value().priority_for_stream(4U);
  APPARCH_CHECK_EQ(prio.urgency, std::uint8_t(7U));
  APPARCH_CHECK(!prio.incremental);
  prio = client.value().priority_for_stream(4U);
  APPARCH_CHECK_EQ(prio.urgency, std::uint8_t(7U));
  APPARCH_CHECK(!prio.incremental);

  // RFC 9218 section 4.2: PRIORITY_UPDATE may arrive before the request
  // stream is created; the server buffers the latest signal for that stream.
  auto early = client.value().set_priority(12U, "u=1, i");
  APPARCH_CHECK(early.ok());
  APPARCH_CHECK(deliver(server.value(), early, 1050));
  prio = server.value().priority_for_stream(12U);
  APPARCH_CHECK_EQ(prio.urgency, std::uint8_t(1U));
  APPARCH_CHECK(prio.incremental);
  APPARCH_CHECK(submit(12U, "/early", {{"priority", "u=5"}}, 1051));
  prio = server.value().priority_for_stream(12U);
  APPARCH_CHECK_EQ(prio.urgency, std::uint8_t(1U));
  APPARCH_CHECK(prio.incremental);

  // Push PRIORITY_UPDATE on an already promised push ID.
  auto pushed_req = Http3Request{};
  pushed_req.authority = "example.com";
  pushed_req.path = "/pushed";
  auto push_id = server.value().promise_push(0U, pushed_req);
  APPARCH_CHECK(push_id.ok());
  if (push_id.ok()) {
    APPARCH_CHECK(deliver(client.value(), server.value().drain(1060), 1060));
    auto push_upd = client.value().set_push_priority(
        push_id.value(), "u=2, i=?0");
    APPARCH_CHECK(push_upd.ok());
    APPARCH_CHECK(deliver(server.value(), push_upd, 1061));
    auto pp = server.value().priority_for_push(push_id.value());
    APPARCH_CHECK_EQ(pp.urgency, std::uint8_t(2U));
    APPARCH_CHECK(!pp.incremental);
    pp = client.value().priority_for_push(push_id.value());
    APPARCH_CHECK_EQ(pp.urgency, std::uint8_t(2U));
  }

  // Out-of-range urgency is ignored (RFC 9218 section 4.1), leaving defaults.
  auto ignored = client.value().set_priority(4U, "u=9");
  APPARCH_CHECK(ignored.ok());
  if (ignored.ok()) {
    APPARCH_CHECK(deliver(server.value(), ignored, 1070));
    prio = server.value().priority_for_stream(4U);
    APPARCH_CHECK_EQ(prio.urgency, std::uint8_t(3U));
  }
}

APPARCH_TEST_CASE("HTTP/3 client rejects inbound PRIORITY_UPDATE frames") {
  auto frame = http3_encode_priority_update(
      static_cast<std::uint64_t>(Http3FrameType::kPriorityUpdateRequest), 0U,
      "u=0");
  APPARCH_CHECK(frame.ok());
  if (!frame.ok()) return;
  auto encoded = http3_encode_frame(frame.value());
  APPARCH_CHECK(encoded.ok());
  if (!encoded.ok()) return;
  // Server control stream (id 3) delivers a forged PRIORITY_UPDATE: RFC 9218
  // requires clients to treat either variant as H3_FRAME_UNEXPECTED.
  std::string stream = std::string(1U, '\x00') + encoded.value();
  apparch::platform::Http3StreamTransport transport;
  transport.write_stream = [](std::uint64_t, std::string_view, bool) {
    return apparch::foundation::Result<void>{};
  };
  transport.read_stream = [&](std::uint64_t id)
      -> apparch::foundation::Result<apparch::platform::QuicStreamData> {
    if (id != 3U) {
      return apparch::foundation::Error(apparch::foundation::ErrorCode::kNotFound,
                                        "no stream");
    }
    apparch::platform::QuicStreamData data;
    data.stream_id = id;
    data.data = stream;
    return data;
  };
  transport.inbound_streams = []() { return std::vector<std::uint64_t>{3U}; };
  auto client = Http3Session::create_with_transport(transport);
  APPARCH_CHECK(client.ok());
  if (client.ok()) APPARCH_CHECK(!client.value().poll_streams().ok());
}
