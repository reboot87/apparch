// QUIC v1 (RFC 9001) packet protection coverage: HKDF-Expand-Label, Initial
// key derivation, header protection and AEAD against the official Appendix A
// Client/Server Initial vectors, plus short-header roundtrips and tamper checks.
#include "support/test_helpers.hpp"

#include <chrono>
#include <cmath>
#include <cmath>
#include <cstdint>
#include <string>
#include <string_view>

#include "foundation/diagnostics/test.hpp"
#include "foundation/text/checksum.hpp"
#include "platform/quic.hpp"
#include "platform/quic_crypto.hpp"

namespace {

using apparch::platform::QuicAckRange;
using apparch::platform::QuicConnection;
using apparch::platform::QuicCongestionAlgorithm;
using apparch::platform::QuicCongestionOptions;
using apparch::platform::QuicConnectionOptions;
using apparch::platform::QuicEcnCodepoint;
using apparch::platform::QuicEcnStats;
using apparch::platform::QuicFrame;
using apparch::platform::QuicFrameType;
using apparch::platform::QuicHeader;
using apparch::platform::QuicKeys;
using apparch::platform::kQuicVersion1;
using apparch::platform::QuicLongPacketType;
using apparch::platform::QuicPathStatus;
using apparch::platform::QuicStreamData;
using apparch::platform::kQuicStreamBitFin;
using apparch::platform::kQuicStreamBitLen;
using apparch::platform::kQuicStreamBitOff;
using apparch::platform::quic_aes128_ecb_encrypt;
using apparch::platform::quic_aes128_gcm_decrypt;
using apparch::platform::quic_aes128_gcm_encrypt;
using apparch::platform::quic_decode_frames;
using apparch::platform::quic_decode_retry_packet;
using apparch::platform::quic_decode_version_negotiation;
using apparch::platform::quic_encode_retry_packet;
using apparch::platform::quic_encode_version_negotiation;
using apparch::platform::quic_retry_integrity_tag;
using apparch::platform::quic_verify_retry_integrity_tag;
using apparch::platform::quic_decode_packet_number;
using apparch::platform::quic_decode_varint;
using apparch::platform::quic_encode_frame;
using apparch::platform::quic_encode_header;
using apparch::platform::quic_encode_packet_number;
using apparch::platform::quic_coalesce_datagrams;
using apparch::platform::quic_encode_varint;
using apparch::platform::quic_split_coalesced_datagram;
using apparch::platform::quic_header_protection_mask;
using apparch::platform::quic_hkdf_expand_label;
using apparch::platform::quic_initial_keys;
using apparch::platform::quic_packet_number_length;
using apparch::platform::quic_packet_pn_offset;
using apparch::platform::quic_protect;
using apparch::platform::quic_protect_packet;
using apparch::platform::quic_unprotect;
using apparch::platform::quic_unprotect_packet;
using apparch::platform::kQuicAddressTokenLifetimeMs;
using apparch::platform::quic_derive_stateless_reset_token;
using apparch::platform::quic_generate_address_token;
using apparch::platform::quic_verify_address_token;
using apparch::platform::quic_encode_stateless_reset;
using apparch::platform::quic_is_stateless_reset;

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

std::string hex(const std::string& data) {
  static const char* digits = "0123456789abcdef";
  std::string out;
  for (unsigned char c : data) {
    out.push_back(digits[c >> 4]);
    out.push_back(digits[c & 0x0FU]);
  }
  return out;
}

constexpr char kA2Unprot[] =
    "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c0000"
    "0413011302010000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d0017"
    "001800100007000504616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559f"
    "edba753de171fa71f50f1ce15d43e994ec74d748002b0003020304000d0010000e0403050306030203080408"
    "050806002d00020101001c00024001003900320408ffffffffffffffff05048000ffff07048000ffff080110"
    "0104800075300901100f088394c8f03e51570806048000ffff";

constexpr char kA2Hdr[] =
    "c300000001088394c8f03e5157080000449e00000002";

constexpr char kA2Prot[] =
    "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d"
    "92ec356c0bab7df5976d27cd449f63300099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad"
    "67500cadb8e7378c8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df621230c83711"
    "b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae81215"
    "4682e9cf012f9021a6f0be17ddd0c2084dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948"
    "838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3"
    "fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db059ae0648db2f64264ed5e39be2e20d82df566da"
    "8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8"
    "9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556be52afe3f565636ad1b17d50"
    "8b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7fe942b330407abf8"
    "2a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00f064c99e"
    "3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf"
    "330f2c603a9d48c0fcb5699dbfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2"
    "c25e50fd14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ffef132eef2fa09346"
    "aee33c28eb130ff28f5b766953334113211996d20011a198e3fc433f9f2541010ae17c1bf202580f6047472f"
    "b36857fe843b19f5984009ddc324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73"
    "203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db8763"
    "2cf3d8b4dae6e705769d1de354270123cb11450efc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d06"
    "9fc33bd801b03adea2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e72404790a21810"
    "14f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2162f40a29f0c3c8745c0f50fba3852e5"
    "66d44575c29d39a03f0cda721984b6f440591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b6"
    "5bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e8f2e6ff5800175f1"
    "13253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8"
    "078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab"
    "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9f96f3ca9ec1dde434da7d2d3"
    "92b905ddf3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a39013137aac6d4"
    "04f518cfd46840647e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44"
    "860018ab0856972e194cd934";

constexpr char kA2Sample[] =
    "d1b1c98dd7689fb8ec11d242b123dc9b";

constexpr char kA2Mask[] =
    "437b9aec36";

constexpr char kA3Unprot[] =
    "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a"
    "045a1200130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bc"
    "f32bb9da1a002b00020304";

constexpr char kA3Hdr[] =
    "c1000000010008f067a5502a4262b50040750001";

constexpr char kA3Prot[] =
    "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c697975"
    "54780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bde"
    "d74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407d"
    "d074ee";

constexpr char kA3Sample[] =
    "2cd0991cd25b0aac406a5816b6394100";

constexpr char kA3Mask[] =
    "2ec0d8356a";

std::int64_t steady_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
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
  options.rto_ms = 200;
  return options;
}

}  // namespace

APPARCH_TEST_CASE("QUIC AES-128-GCM NIST SP 800-38D Test Case 2") {
  const std::string key = unhex("feffe9928665731c6d6a8f9467308308");
  const std::string nonce = unhex("cafebabefacedbaddecaf888");
  const std::string pt = unhex(
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
  const std::string expected = unhex(
      "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
      "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
      "cc15abcc191161501aabab46b8fbac85");
  auto ct = quic_aes128_gcm_encrypt(key, nonce, {}, pt);
  APPARCH_CHECK(ct.ok());
  APPARCH_CHECK_EQ(hex(ct.value()), hex(expected));
}

APPARCH_TEST_CASE("QUIC RFC 9001 Initial keys and HKDF-Expand-Label vectors") {
  // HkdfLabel prefix for "client in" / "quic key" / "quic iv" / "quic hp".
  auto label = quic_hkdf_expand_label(
      unhex("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"),
      "client in", "", 32U);
  APPARCH_CHECK(label.ok());
  APPARCH_CHECK_EQ(hex(label.value()),
                   std::string("c00cf151ca5be075ed0ebfb5c80323c4"
                               "2d6b7db67881289af4008f1f6c357aea"));

  auto keys = quic_initial_keys(unhex("8394c8f03e515708"));
  APPARCH_CHECK(keys.ok());
  APPARCH_CHECK_EQ(hex(keys.value().client.key),
                   std::string("1f369613dd76d5467730efcbe3b1a22d"));
  APPARCH_CHECK_EQ(hex(keys.value().client.iv),
                   std::string("fa044b2f42a3fd3b46fb255c"));
  APPARCH_CHECK_EQ(hex(keys.value().client.hp),
                   std::string("9f50449e04a0e810283a1e9933adedd2"));
  APPARCH_CHECK_EQ(hex(keys.value().server.key),
                   std::string("cf3a5331653c364c88f0f379b6067e37"));
  APPARCH_CHECK_EQ(hex(keys.value().server.iv),
                   std::string("0ac1493ca1905853b0bba03e"));
  APPARCH_CHECK_EQ(hex(keys.value().server.hp),
                   std::string("c206b8d9b9f0f37644430b490eeaa314"));
  APPARCH_CHECK(!quic_initial_keys("").ok());
  APPARCH_CHECK(!quic_initial_keys(unhex("8394c8f03e515708"), 0x12345678U).ok());
}

APPARCH_TEST_CASE("QUIC RFC 9001 header protection mask vectors") {
  auto keys = quic_initial_keys(unhex("8394c8f03e515708"));
  APPARCH_CHECK(keys.ok());
  auto client_mask = quic_header_protection_mask(keys.value().client.hp,
                                                 unhex(kA2Sample));
  APPARCH_CHECK(client_mask.ok());
  APPARCH_CHECK_EQ(hex(client_mask.value()).substr(0, 10), std::string(kA2Mask));
  auto server_mask = quic_header_protection_mask(keys.value().server.hp,
                                                 unhex(kA3Sample));
  APPARCH_CHECK(server_mask.ok());
  APPARCH_CHECK_EQ(hex(server_mask.value()).substr(0, 10), std::string(kA3Mask));
  auto ecb = quic_aes128_ecb_encrypt(keys.value().client.hp, unhex(kA2Sample));
  APPARCH_CHECK(ecb.ok());
  APPARCH_CHECK_EQ(hex(ecb.value()).substr(0, 10), std::string(kA2Mask));
}

APPARCH_TEST_CASE("QUIC RFC 9001 Client Initial protect and unprotect") {
  auto keys = quic_initial_keys(unhex("8394c8f03e515708"));
  APPARCH_CHECK(keys.ok());
  std::string payload = unhex(kA2Unprot);
  // RFC 9001 A.2 pads the CRYPTO frame with PADDING to a 1162-byte payload.
  payload.append(1162U - payload.size(), char{0});
  auto protected_packet = quic_protect_packet(
      keys.value().client, true, unhex(kA2Hdr), 18U, 4U, 2U, payload);
  APPARCH_CHECK(protected_packet.ok());
  APPARCH_CHECK_EQ(hex(protected_packet.value()), std::string(kA2Prot));

  auto restored = quic_unprotect_packet(keys.value().client, true,
                                        unhex(kA2Prot), 18U, 0U);
  APPARCH_CHECK(restored.ok());
  APPARCH_CHECK_EQ(restored.value().packet_number, 2U);
  APPARCH_CHECK_EQ(restored.value().pn_length, 4U);
  APPARCH_CHECK_EQ(hex(restored.value().header), std::string(kA2Hdr));
  APPARCH_CHECK_EQ(restored.value().payload, payload);
}

APPARCH_TEST_CASE("QUIC RFC 9001 Server Initial protect and unprotect") {
  auto keys = quic_initial_keys(unhex("8394c8f03e515708"));
  APPARCH_CHECK(keys.ok());
  auto protected_packet = quic_protect_packet(
      keys.value().server, true, unhex(kA3Hdr), 18U, 2U, 1U, unhex(kA3Unprot));
  APPARCH_CHECK(protected_packet.ok());
  APPARCH_CHECK_EQ(hex(protected_packet.value()), std::string(kA3Prot));

  auto restored = quic_unprotect_packet(keys.value().server, true,
                                        unhex(kA3Prot), 18U, 0U);
  APPARCH_CHECK(restored.ok());
  APPARCH_CHECK_EQ(restored.value().packet_number, 1U);
  APPARCH_CHECK_EQ(restored.value().pn_length, 2U);
  APPARCH_CHECK_EQ(hex(restored.value().header), std::string(kA3Hdr));
  APPARCH_CHECK_EQ(restored.value().payload, unhex(kA3Unprot));
}

APPARCH_TEST_CASE("QUIC AEAD rejects tampering and packet numbers roundtrip") {
  auto keys = quic_initial_keys(unhex("8394c8f03e515708"));
  APPARCH_CHECK(keys.ok());
  const std::string nonce = unhex("fa044b2f42a3fd3b46fb255c");
  const std::string aad = "quic-aad";
  auto ct = quic_aes128_gcm_encrypt(keys.value().client.key, nonce, aad,
                                    "secret payload");
  APPARCH_CHECK(ct.ok());
  auto pt = quic_aes128_gcm_decrypt(keys.value().client.key, nonce, aad,
                                    ct.value());
  APPARCH_CHECK(pt.ok());
  APPARCH_CHECK_EQ(pt.value(), std::string("secret payload"));
  std::string tampered = ct.value();
  tampered[0] ^= 0x01;
  APPARCH_CHECK(!quic_aes128_gcm_decrypt(keys.value().client.key, nonce, aad,
                                          tampered)
                     .ok());
  APPARCH_CHECK(!quic_aes128_gcm_decrypt(keys.value().client.key, nonce,
                                          "other-aad", ct.value())
                     .ok());
  APPARCH_CHECK(!quic_aes128_gcm_decrypt(keys.value().client.key, nonce, aad,
                                          std::string(8, char{0}))
                     .ok());

  APPARCH_CHECK_EQ(quic_packet_number_length(100U, 0U), 1U);
  APPARCH_CHECK_EQ(quic_packet_number_length(1000U, 0U), 2U);
  APPARCH_CHECK_EQ(quic_packet_number_length(100000U, 0U), 3U);
  for (std::uint64_t pn : {0ULL, 1ULL, 127ULL, 128ULL, 65535ULL, 1000000ULL}) {
    for (std::size_t len = 1U; len <= 4U; ++len) {
      const std::string encoded = quic_encode_packet_number(pn, len);
      APPARCH_CHECK_EQ(encoded.size(), len);
      std::uint64_t truncated = 0U;
      for (char c : encoded) truncated = (truncated << 8) | (unsigned char)c;
      APPARCH_CHECK_EQ(quic_decode_packet_number(truncated, len, pn), pn);
    }
  }
}

APPARCH_TEST_CASE("QUIC short header packet protect and unprotect roundtrip") {
  auto keys = quic_initial_keys(unhex("8394c8f03e515708"));
  APPARCH_CHECK(keys.ok());
  // Short header: 0x42 (fixed bit | pn_length-1 = 2) + 8-byte DCID + 3-byte pn.
  const std::string header =
      std::string(1, char{0x42}) + unhex("8394c8f03e515708") +
      quic_encode_packet_number(0x123456U, 3U);
  const std::size_t pn_offset = 9U;
  auto packet = quic_protect_packet(keys.value().client, false, header,
                                    pn_offset, 3U, 0x123456U,
                                    "short-header-payload");
  APPARCH_CHECK(packet.ok());
  auto restored = quic_unprotect_packet(keys.value().client, false,
                                        packet.value(), pn_offset, 0U);
  APPARCH_CHECK(restored.ok());
  APPARCH_CHECK_EQ(restored.value().packet_number, 0x123456U);
  APPARCH_CHECK_EQ(restored.value().header, header);
  APPARCH_CHECK_EQ(restored.value().payload,
                   std::string("short-header-payload"));
  APPARCH_CHECK(!quic_unprotect_packet(keys.value().server, false,
                                       packet.value(), pn_offset, 0U)
                     .ok());
}

APPARCH_TEST_CASE("QUIC RFC 9000 varint encode and decode boundaries") {
  const std::vector<std::uint64_t> values = {
      0ULL, 63ULL, 64ULL, 16383ULL, 16384ULL, 1073741823ULL, 1073741824ULL,
      (1ULL << 62) - 1U};
  for (std::size_t i = 0U; i < values.size(); ++i) {
    auto encoded = quic_encode_varint(values[i]);
    APPARCH_CHECK(encoded.ok());
    const std::size_t expected_len = i < 2U ? 1U : i < 4U ? 2U : i < 6U ? 4U : 8U;
    APPARCH_CHECK_EQ(encoded.value().size(), expected_len);
    auto decoded = quic_decode_varint(encoded.value());
    APPARCH_CHECK(decoded.ok());
    APPARCH_CHECK_EQ(decoded.value().first, values[i]);
    APPARCH_CHECK_EQ(decoded.value().second, expected_len);
  }
  APPARCH_CHECK(!quic_encode_varint(1ULL << 62).ok());
  APPARCH_CHECK(!quic_decode_varint("").ok());
  APPARCH_CHECK(!quic_decode_varint(std::string(1, char{0x40})).ok());
}

APPARCH_TEST_CASE("QUIC RFC 9000 frame encode and decode roundtrips") {
  std::vector<QuicFrame> frames;

  QuicFrame padding;
  padding.type = static_cast<std::uint64_t>(QuicFrameType::kPadding);
  frames.push_back(padding);
  QuicFrame ping;
  ping.type = static_cast<std::uint64_t>(QuicFrameType::kPing);
  frames.push_back(ping);
  QuicFrame done;
  done.type = static_cast<std::uint64_t>(QuicFrameType::kHandshakeDone);
  frames.push_back(done);

  QuicFrame stream;
  stream.type = static_cast<std::uint64_t>(QuicFrameType::kStream) |
                kQuicStreamBitOff | kQuicStreamBitLen | kQuicStreamBitFin;
  stream.stream_id = 4U;
  stream.offset = 1024U;
  stream.fin = true;
  stream.data = "quic-stream-payload";
  frames.push_back(stream);

  QuicFrame crypto;
  crypto.type = static_cast<std::uint64_t>(QuicFrameType::kCrypto);
  crypto.offset = 7U;
  crypto.data = "crypto-bytes";
  frames.push_back(crypto);

  QuicFrame max_data;
  max_data.type = static_cast<std::uint64_t>(QuicFrameType::kMaxData);
  max_data.value = 131072U;
  frames.push_back(max_data);

  QuicFrame max_stream_data;
  max_stream_data.type =
      static_cast<std::uint64_t>(QuicFrameType::kMaxStreamData);
  max_stream_data.stream_id = 8U;
  max_stream_data.value = 65536U;
  frames.push_back(max_stream_data);

  QuicFrame reset;
  reset.type = static_cast<std::uint64_t>(QuicFrameType::kResetStream);
  reset.stream_id = 12U;
  reset.value = 0x0AU;  // application error code
  reset.offset = 4096U;  // final size
  frames.push_back(reset);

  QuicFrame max_streams;
  max_streams.type = static_cast<std::uint64_t>(QuicFrameType::kMaxStreams) + 1U;
  max_streams.value = 100U;
  frames.push_back(max_streams);

  QuicFrame close;
  close.type = static_cast<std::uint64_t>(QuicFrameType::kConnectionClose);
  close.error_code = 0x0CU;
  close.frame_type_violated = 0x02U;
  close.data = "bye";
  frames.push_back(close);

  QuicFrame path;
  path.type = static_cast<std::uint64_t>(QuicFrameType::kPathChallenge);
  path.data = "12345678";
  frames.push_back(path);

  QuicFrame ack;
  ack.type = static_cast<std::uint64_t>(QuicFrameType::kAck);
  ack.largest_ack = 100U;
  ack.ack_delay = 12U;
  ack.ack_ranges = {{100U, 0U, 2U}, {95U, 1U, 3U}, {90U, 0U, 1U}};
  frames.push_back(ack);

  std::string payload;
  for (const auto& frame : frames) {
    auto encoded = quic_encode_frame(frame);
    APPARCH_CHECK(encoded.ok());
    payload.append(encoded.value());
  }
  auto decoded = quic_decode_frames(payload);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().size(), frames.size());
  for (std::size_t i = 0U; i < frames.size(); ++i) {
    APPARCH_CHECK_EQ(decoded.value()[i].type, frames[i].type);
  }
  // Verify key semantic fields on representative frames.
  APPARCH_CHECK_EQ(decoded.value()[3].stream_id, 4U);
  APPARCH_CHECK_EQ(decoded.value()[3].offset, 1024U);
  APPARCH_CHECK(decoded.value()[3].fin);
  APPARCH_CHECK_EQ(decoded.value()[3].data, std::string("quic-stream-payload"));
  APPARCH_CHECK_EQ(decoded.value()[4].data, std::string("crypto-bytes"));
  APPARCH_CHECK_EQ(decoded.value()[5].value, 131072U);
  APPARCH_CHECK_EQ(decoded.value()[6].stream_id, 8U);
  APPARCH_CHECK_EQ(decoded.value()[7].offset, 4096U);
  APPARCH_CHECK_EQ(decoded.value()[9].data, std::string("bye"));
  APPARCH_CHECK_EQ(decoded.value()[10].data, std::string("12345678"));
  const auto& ack_decoded = decoded.value()[11];
  APPARCH_CHECK_EQ(ack_decoded.largest_ack, 100U);
  APPARCH_CHECK_EQ(ack_decoded.ack_delay, 12U);
  APPARCH_CHECK_EQ(ack_decoded.ack_ranges.size(), 3U);
  APPARCH_CHECK_EQ(ack_decoded.ack_ranges[0].largest, 100U);
  APPARCH_CHECK_EQ(ack_decoded.ack_ranges[0].ack_range_length, 2U);
  APPARCH_CHECK_EQ(ack_decoded.ack_ranges[1].largest, 95U);
  APPARCH_CHECK_EQ(ack_decoded.ack_ranges[1].gap, 1U);
  APPARCH_CHECK_EQ(ack_decoded.ack_ranges[2].largest, 90U);
  APPARCH_CHECK_EQ(ack_decoded.ack_ranges[2].ack_range_length, 1U);

  APPARCH_CHECK(!quic_decode_frames(std::string(1, char{0x1C})).ok());
  APPARCH_CHECK(!quic_decode_frames(std::string(1, char{0x1F})).ok());
  QuicFrame bad_path;
  bad_path.type = static_cast<std::uint64_t>(QuicFrameType::kPathChallenge);
  bad_path.data = "short";
  APPARCH_CHECK(!quic_encode_frame(bad_path).ok());
}

APPARCH_TEST_CASE("QUIC RFC 9000 header and packet protect wrappers") {
  auto keys = quic_initial_keys(unhex("8394c8f03e515708"));
  APPARCH_CHECK(keys.ok());
  QuicHeader header;
  header.long_header = true;
  header.long_type = QuicLongPacketType::kInitial;
  header.dcid = unhex("8394c8f03e515708");
  header.scid = unhex("0a0b0c0d0e0f1011");
  header.token = "tok";
  header.packet_number = 0x1234U;
  const std::string payload = "packet-payload";
  auto protected_packet = quic_protect(keys.value().client, header, 2U, payload);
  APPARCH_CHECK(protected_packet.ok());
  auto pn_offset = quic_packet_pn_offset(protected_packet.value(), 0U);
  APPARCH_CHECK(pn_offset.ok());
  auto restored =
      quic_unprotect(keys.value().client, protected_packet.value(), 0U, 0U);
  APPARCH_CHECK(restored.ok());
  APPARCH_CHECK_EQ(restored.value().packet_number, 0x1234U);
  APPARCH_CHECK_EQ(restored.value().payload, payload);
  APPARCH_CHECK_EQ(restored.value().header.dcid, header.dcid);
  APPARCH_CHECK_EQ(restored.value().header.scid, header.scid);
  APPARCH_CHECK_EQ(restored.value().header.token, header.token);
  APPARCH_CHECK_EQ(restored.value().header.version, kQuicVersion1);
  APPARCH_CHECK(!quic_unprotect(keys.value().server, protected_packet.value(),
                                0U, 0U)
                     .ok());

  QuicHeader short_hdr;
  short_hdr.long_header = false;
  short_hdr.dcid = unhex("8394c8f03e515708");
  short_hdr.packet_number = 42U;
  auto short_packet =
      quic_protect(keys.value().server, short_hdr, 1U, "short-payload");
  APPARCH_CHECK(short_packet.ok());
  auto short_restored = quic_unprotect(keys.value().server, short_packet.value(),
                                       8U, 0U);
  APPARCH_CHECK(short_restored.ok());
  APPARCH_CHECK_EQ(short_restored.value().packet_number, 42U);
  APPARCH_CHECK_EQ(short_restored.value().payload, std::string("short-payload"));
  APPARCH_CHECK_EQ(short_restored.value().header.dcid, short_hdr.dcid);
}

APPARCH_TEST_CASE("QUIC connection stream transfer, ACK and retransmit") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client = QuicConnection::create(make_peer_options(true, c2s, s2c));
  APPARCH_CHECK(client.ok());
  auto server = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(server.ok());

  auto datagrams = client.value().send_stream(0U, "hello quic", true);
  APPARCH_CHECK(datagrams.ok());
  APPARCH_CHECK_EQ(datagrams.value().size(), 1U);

  auto processed = server.value().receive_packet(datagrams.value().front());
  APPARCH_CHECK(processed.ok());
  APPARCH_CHECK_EQ(processed.value(), 1U);
  auto data = server.value().read_stream(0U);
  APPARCH_CHECK(data.ok());
  APPARCH_CHECK_EQ(data.value().data, std::string("hello quic"));
  APPARCH_CHECK(data.value().fin);

  // Retransmission without ACK fires after RTO.
  const std::int64_t now = steady_ms();
  auto retransmit_early = client.value().retransmit(now);
  APPARCH_CHECK(retransmit_early.ok());
  APPARCH_CHECK_EQ(retransmit_early.value().size(), 0U);
  auto retransmit_due = client.value().retransmit(now + 10000);
  APPARCH_CHECK(retransmit_due.ok());
  APPARCH_CHECK_EQ(retransmit_due.value().size(), 1U);
  APPARCH_CHECK(server.value().receive_packet(retransmit_due.value().front()).ok());

  // Server emits an ACK; client consumes it and stops retransmitting.
  auto ack = server.value().take_ack();
  APPARCH_CHECK(ack.ok());
  APPARCH_CHECK(ack.value().has_value());
  auto ack_frames = client.value().receive_packet(ack.value().value());
  APPARCH_CHECK(ack_frames.ok());
  APPARCH_CHECK(ack_frames.value() >= 1U);
  auto retransmit_after_ack = client.value().retransmit(now + 20000);
  APPARCH_CHECK(retransmit_after_ack.ok());
  APPARCH_CHECK_EQ(retransmit_after_ack.value().size(), 0U);

  // Reverse direction.
  auto reply = server.value().send_stream(4U, "server reply", false);
  APPARCH_CHECK(reply.ok());
  auto reply_frames = client.value().receive_packet(reply.value().front());
  APPARCH_CHECK(reply_frames.ok());
  auto reply_data = client.value().read_stream(4U);
  APPARCH_CHECK(reply_data.ok());
  APPARCH_CHECK_EQ(reply_data.value().data, std::string("server reply"));
  APPARCH_CHECK(!reply_data.value().fin);
}

APPARCH_TEST_CASE("QUIC connection reassembles out-of-order stream frames") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client = QuicConnection::create(make_peer_options(true, c2s, s2c));
  APPARCH_CHECK(client.ok());
  auto server = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(server.ok());

  // Build two protected short-header packets carrying STREAM frames out of order.
  auto make_packet = [&](std::uint64_t pn, std::uint64_t offset,
                         std::string_view text, bool fin) {
    QuicFrame frame;
    frame.type = static_cast<std::uint64_t>(QuicFrameType::kStream) |
                 kQuicStreamBitOff | kQuicStreamBitLen |
                 (fin ? kQuicStreamBitFin : 0U);
    frame.stream_id = 8U;
    frame.offset = offset;
    frame.fin = fin;
    frame.data.assign(text);
    std::string payload = quic_encode_frame(frame).value();
    QuicHeader hdr;
    hdr.long_header = false;
    hdr.dcid = "client-scid";
    hdr.packet_number = pn;
    auto enc = quic_encode_header(hdr, quic_packet_number_length(pn, 0U),
                                  payload.size());
    auto protected_packet = quic_protect_packet(
        c2s, false, enc.value().bytes, enc.value().pn_offset,
        enc.value().pn_length, pn, payload);
    return protected_packet.value();
  };

  auto second = make_packet(2U, 6U, "world", true);
  auto first = make_packet(1U, 0U, "hello ", false);
  APPARCH_CHECK(server.value().receive_packet(second).ok());
  auto partial = server.value().read_stream(8U);
  APPARCH_CHECK(partial.ok());
  APPARCH_CHECK_EQ(partial.value().data, std::string());
  APPARCH_CHECK(partial.value().fin);
  APPARCH_CHECK(server.value().receive_packet(first).ok());
  auto whole = server.value().read_stream(8U);
  APPARCH_CHECK(whole.ok());
  APPARCH_CHECK_EQ(whole.value().data, std::string("hello world"));
}

APPARCH_TEST_CASE("QUIC connection flow control and control frames") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto options = make_peer_options(true, c2s, s2c);
  options.peer_max_data = 16U;
  options.peer_max_stream_data = 16U;
  options.max_data = 20U;
  options.max_stream_data = 20U;
  auto client = QuicConnection::create(options);
  APPARCH_CHECK(client.ok());
  auto server_opts = make_peer_options(false, c2s, s2c);
  server_opts.max_data = 20U;
  server_opts.max_stream_data = 20U;
  auto server = QuicConnection::create(server_opts);
  APPARCH_CHECK(server.ok());

  // Exceeding peer_max_data queues the excess instead of failing; nothing is
  // emitted for the overflow until MAX_DATA arrives.
  auto blocked = client.value().send_stream(0U, std::string(17, 'x'));
  APPARCH_CHECK(blocked.ok());
  APPARCH_CHECK(!blocked.value().empty());
  APPARCH_CHECK_EQ(client.value().flow_stats().bytes_sent, std::uint64_t(16U));
  APPARCH_CHECK(client.value().flow_stats().pending_stream_bytes >= 1U);
  // STREAM_DATA_BLOCKED is emitted once for the saturated limit.
  auto blocked_ctrl = client.value().take_control();
  APPARCH_CHECK(blocked_ctrl.ok() && blocked_ctrl.value().has_value());
  auto ok = client.value().send_stream(4U, "0123456789");
  APPARCH_CHECK(ok.ok());
  // Connection window (16) is already consumed by stream 0, so stream 4 is
  // queued rather than sent.
  APPARCH_CHECK_EQ(client.value().flow_stats().bytes_sent, std::uint64_t(16U));

  // MAX_DATA from peer lifts the connection-level limit and flushes queued data.
  QuicFrame max_data;
  max_data.type = static_cast<std::uint64_t>(QuicFrameType::kMaxData);
  max_data.value = 4096U;
  auto packet = [&](const QuicKeys& keys, const QuicFrame& frame,
                    std::uint64_t pn) {
    std::string payload = quic_encode_frame(frame).value();
    QuicHeader hdr;
    hdr.long_header = false;
    hdr.dcid = "client-scid";
    hdr.packet_number = pn;
    auto enc = quic_encode_header(hdr, quic_packet_number_length(pn, 0U),
                                  payload.size());
    return quic_protect_packet(keys, false, enc.value().bytes,
                               enc.value().pn_offset, enc.value().pn_length, pn,
                               payload)
        .value();
  };
  APPARCH_CHECK(
      client.value().receive_packet(packet(s2c, max_data, 0U)).ok());
  APPARCH_CHECK_EQ(client.value().peer_max_data(), 4096U);
  auto flushed_partial = client.value().retransmit(1000);
  APPARCH_CHECK(flushed_partial.ok());
  APPARCH_CHECK_EQ(client.value().flow_stats().pending_stream_bytes,
                   std::uint64_t(1U));
  QuicFrame max_stream_data;
  max_stream_data.type =
      static_cast<std::uint64_t>(QuicFrameType::kMaxStreamData);
  max_stream_data.stream_id = 0U;
  max_stream_data.value = 4096U;
  APPARCH_CHECK(
      client.value().receive_packet(packet(s2c, max_stream_data, 1U)).ok());
  auto flushed_all = client.value().retransmit(1010);
  APPARCH_CHECK(flushed_all.ok());
  APPARCH_CHECK_EQ(client.value().flow_stats().pending_stream_bytes,
                   std::uint64_t(0U));

  // Merely receiving data without application reads does NOT inflate the
  // receive window; consuming via read_stream() replenishes credit.
  std::string big(12, 'z');
  APPARCH_CHECK(server.value().receive_packet(packet(c2s, [&] {
                  QuicFrame f;
                  f.type = static_cast<std::uint64_t>(QuicFrameType::kStream) |
                           kQuicStreamBitOff | kQuicStreamBitLen;
                  f.stream_id = 0U;
                  f.data = big;
                  return f;
                }(), 0U))
                    .ok());
  auto no_credit = server.value().take_control();
  APPARCH_CHECK(no_credit.ok());
  APPARCH_CHECK(!no_credit.value().has_value());

  auto read = server.value().read_stream(0U);
  APPARCH_CHECK(read.ok() && read.value().data.size() == 12U);
  auto control = server.value().take_control();
  APPARCH_CHECK(control.ok());
  APPARCH_CHECK(control.value().has_value());
  auto control_frames =
      quic_unprotect(s2c, control.value().value(), 11U, 0U);
  APPARCH_CHECK(control_frames.ok());
  auto decoded_control = quic_decode_frames(control_frames.value().payload);
  APPARCH_CHECK(decoded_control.ok());
  APPARCH_CHECK(!decoded_control.value().empty());
  bool saw_max_data = false;
  bool saw_max_stream_data = false;
  for (const auto& f : decoded_control.value()) {
    if (f.type == static_cast<std::uint64_t>(QuicFrameType::kMaxData)) {
      saw_max_data = true;
      APPARCH_CHECK_EQ(f.value, std::uint64_t(12U + 20U));
    } else if (f.type ==
               static_cast<std::uint64_t>(QuicFrameType::kMaxStreamData)) {
      saw_max_stream_data = true;
      APPARCH_CHECK_EQ(f.value, std::uint64_t(12U + 20U));
    }
  }
  APPARCH_CHECK(saw_max_data && saw_max_stream_data);
}

APPARCH_TEST_CASE("QUIC connection close rejects further sends") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client = QuicConnection::create(make_peer_options(true, c2s, s2c));
  APPARCH_CHECK(client.ok());

  QuicFrame close;
  close.type = static_cast<std::uint64_t>(QuicFrameType::kConnectionClose);
  close.error_code = 0x0CU;
  close.data = "done";
  std::string payload = quic_encode_frame(close).value();
  QuicHeader hdr;
  hdr.long_header = false;
  hdr.dcid = "client-scid";
  hdr.packet_number = 0U;
  auto enc = quic_encode_header(hdr, 1U, payload.size());
  auto packet = quic_protect_packet(s2c, false, enc.value().bytes,
                                    enc.value().pn_offset, 1U, 0U, payload);
  APPARCH_CHECK(packet.ok());
  APPARCH_CHECK(client.value().receive_packet(packet.value()).ok());
  APPARCH_CHECK(client.value().closed());
  APPARCH_CHECK(!client.value().send_stream(0U, "no").ok());
}

namespace {

std::string make_protected_frame_packet(const QuicKeys& keys,
                                        std::string_view dcid,
                                        std::uint64_t pn,
                                        const QuicFrame& frame) {
  std::string payload = quic_encode_frame(frame).value();
  QuicHeader hdr;
  hdr.long_header = false;
  hdr.dcid.assign(dcid);
  hdr.packet_number = pn;
  const std::size_t pn_len = quic_packet_number_length(pn, 0U);
  auto enc = quic_encode_header(hdr, pn_len, payload.size());
  return quic_protect_packet(keys, false, enc.value().bytes,
                             enc.value().pn_offset, pn_len, pn, payload)
      .value();
}

QuicConnectionOptions make_cubic_test_options(const QuicKeys& c2s,
                                              const QuicKeys& s2c,
                                              std::uint64_t initial_packets,
                                              double beta = 0.7) {
  auto options = make_peer_options(true, c2s, s2c);
  options.peer_max_data = 64ULL * 1024ULL * 1024ULL;
  options.peer_max_stream_data = 64ULL * 1024ULL * 1024ULL;
  options.max_data = 64ULL * 1024ULL * 1024ULL;
  options.max_stream_data = 64ULL * 1024ULL * 1024ULL;
  options.congestion.algorithm = QuicCongestionAlgorithm::kCubic;
  options.congestion.cubic_beta = beta;
  options.congestion.initial_cwnd_packets = initial_packets;
  return options;
}

// Builds an ACK datagram (from the server to the client SCID) that either
// acknowledges everything through `largest_ack` or omits `drop_pn`.
std::string make_cubic_ack_packet(const QuicKeys& s2c, std::uint64_t packet_pn,
                                  std::uint64_t largest_ack,
                                  std::optional<std::uint64_t> drop_pn) {
  QuicFrame ack;
  ack.type = static_cast<std::uint64_t>(QuicFrameType::kAck);
  ack.largest_ack = largest_ack;
  ack.ack_delay = 0U;
  if (!drop_pn.has_value()) {
    ack.ack_ranges = {{largest_ack, 0U, largest_ack}};
  } else if (drop_pn.value() == 0U) {
    ack.ack_ranges = {{largest_ack, 0U,
                      largest_ack >= 1U ? largest_ack - 1U : 0U}};
  } else if (drop_pn.value() >= largest_ack) {
    ack.ack_ranges = {{drop_pn.value() - 1U, 0U, drop_pn.value() - 1U}};
  } else {
    // Two ranges: [0, drop-1] and [drop+1, largest].
    const std::uint64_t high_span = largest_ack - drop_pn.value() - 1U;
    ack.ack_ranges = {{largest_ack, 0U, high_span},
                      {drop_pn.value() - 1U, 0U, drop_pn.value() - 1U}};
  }
  return make_protected_frame_packet(s2c, "client-scid", packet_pn, ack);
}

QuicConnectionOptions make_bbr2_test_options(const QuicKeys& c2s,
                                             const QuicKeys& s2c,
                                             std::uint64_t initial_packets) {
  auto options = make_cubic_test_options(c2s, s2c, initial_packets);
  options.congestion.algorithm = QuicCongestionAlgorithm::kBbrV2;
  return options;
}

// ACK_ECN datagram reporting `ce` congestion-marked packets to the BBRv2 sender.
std::string make_bbr2_ecn_ack_packet(const QuicKeys& s2c,
                                     std::uint64_t packet_pn,
                                     std::uint64_t largest_ack,
                                     std::uint64_t marked_packets,
                                     std::uint64_t ce_packets) {
  QuicFrame ack;
  ack.type = static_cast<std::uint64_t>(QuicFrameType::kAckEcn);
  ack.largest_ack = largest_ack;
  ack.ack_delay = 0U;
  ack.ack_ranges = {{largest_ack, 0U, largest_ack}};
  ack.ecn_ect0 = marked_packets - ce_packets;
  ack.ecn_ect1 = 0U;
  ack.ecn_ce = ce_packets;
  return make_protected_frame_packet(s2c, "client-scid", packet_pn, ack);
}

}  // namespace

APPARCH_TEST_CASE("QUIC RFC 9002 RTT estimation and PTO bound") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client = QuicConnection::create(make_peer_options(true, c2s, s2c));
  auto server = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(client.ok());
  APPARCH_CHECK(server.ok());

  const auto initial = client.value().congestion_stats();
  APPARCH_CHECK_EQ(initial.cwnd_bytes, 12000U);
  APPARCH_CHECK(initial.in_slow_start);
  APPARCH_CHECK_EQ(initial.pto_ms, 625);

  // First ACK sample: 100ms RTT (sent at 1000, ACK received at 1100).
  auto d1 = client.value().send_stream(0U, "a", false, 1000);
  APPARCH_CHECK(d1.ok());
  APPARCH_CHECK(server.value().receive_packet(d1.value().front(), 1050).ok());
  auto ack1 = server.value().take_ack();
  APPARCH_CHECK(ack1.ok());
  APPARCH_CHECK(ack1.value().has_value());
  APPARCH_CHECK(client.value().receive_packet(ack1.value().value(), 1100).ok());
  const auto s1 = client.value().congestion_stats();
  APPARCH_CHECK_EQ(s1.latest_rtt_ms, 100);
  APPARCH_CHECK_EQ(s1.min_rtt_ms, 100);
  APPARCH_CHECK_EQ(s1.smoothed_rtt_ms, 100);
  APPARCH_CHECK_EQ(s1.rttvar_ms, 50);
  APPARCH_CHECK_EQ(s1.pto_ms, 325);
  APPARCH_CHECK_EQ(s1.bytes_in_flight, 0U);
  APPARCH_CHECK_EQ(s1.cwnd_bytes, 12000U + d1.value().front().size());

  // Second sample: 80ms RTT updates smoothed RTT and rttvar per RFC 9002 5.3.
  auto d2 = client.value().send_stream(0U, "b", false, 2000);
  APPARCH_CHECK(d2.ok());
  APPARCH_CHECK(server.value().receive_packet(d2.value().front(), 2040).ok());
  auto ack2 = server.value().take_ack();
  APPARCH_CHECK(ack2.ok());
  APPARCH_CHECK(client.value().receive_packet(ack2.value().value(), 2080).ok());
  const auto s2 = client.value().congestion_stats();
  APPARCH_CHECK_EQ(s2.latest_rtt_ms, 80);
  APPARCH_CHECK_EQ(s2.min_rtt_ms, 80);
  APPARCH_CHECK_EQ(s2.smoothed_rtt_ms, 98);
  APPARCH_CHECK_EQ(s2.rttvar_ms, 43);
  APPARCH_CHECK_EQ(s2.pto_ms, 293);
}

APPARCH_TEST_CASE(
    "QUIC RFC 9002 congestion window gates sends and slow-start grows") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto opts = make_peer_options(true, c2s, s2c);
  opts.congestion.initial_cwnd_packets = 2U;
  auto client = QuicConnection::create(opts);
  auto server = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(client.ok());
  APPARCH_CHECK(server.ok());
  APPARCH_CHECK_EQ(client.value().congestion_stats().cwnd_bytes, 2400U);

  const std::string payload(5000U, 'x');
  auto first = client.value().send_stream(0U, payload, true, 1000);
  APPARCH_CHECK(first.ok());
  APPARCH_CHECK_EQ(first.value().size(), 2U);
  for (const auto& pkt : first.value()) {
    APPARCH_CHECK(server.value().receive_packet(pkt, 1010).ok());
  }
  auto ack = server.value().take_ack();
  APPARCH_CHECK(ack.ok());
  APPARCH_CHECK(ack.value().has_value());
  APPARCH_CHECK(client.value().receive_packet(ack.value().value(), 1020).ok());
  const auto stats = client.value().congestion_stats();
  APPARCH_CHECK_EQ(stats.bytes_in_flight, 0U);
  APPARCH_CHECK(stats.cwnd_bytes >= 2400U + 2U * first.value().front().size());
  APPARCH_CHECK(stats.in_slow_start);

  auto rest = client.value().retransmit(1030);
  APPARCH_CHECK(rest.ok());
  APPARCH_CHECK(!rest.value().empty());
  for (const auto& pkt : rest.value()) {
    APPARCH_CHECK(server.value().receive_packet(pkt, 1040).ok());
  }
  auto data = server.value().read_stream(0U);
  APPARCH_CHECK(data.ok());
  APPARCH_CHECK_EQ(data.value().data, payload);
  APPARCH_CHECK(data.value().fin);
}

APPARCH_TEST_CASE(
    "QUIC RFC 9002 packet threshold loss detection and fast retransmit") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client = QuicConnection::create(make_peer_options(true, c2s, s2c));
  auto server = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(client.ok());
  APPARCH_CHECK(server.ok());

  std::vector<std::string> packets;
  for (int i = 0; i < 7; ++i) {
    auto emitted = client.value().send_stream(
        0U, std::string(1U, static_cast<char>('a' + i)), i == 6, 1000 + i);
    APPARCH_CHECK(emitted.ok());
    APPARCH_CHECK_EQ(emitted.value().size(), 1U);
    packets.push_back(emitted.value().front());
  }
  for (std::size_t idx :
       {std::size_t{0}, std::size_t{1}, std::size_t{2}, std::size_t{4},
        std::size_t{5}, std::size_t{6}}) {
    APPARCH_CHECK(server.value().receive_packet(packets[idx], 1100).ok());
  }
  // Acknowledge pn 0,1,2 and 4,5,6 but not pn 3 (packet threshold = 3).
  QuicFrame ack;
  ack.type = static_cast<std::uint64_t>(QuicFrameType::kAck);
  ack.largest_ack = 6U;
  ack.ack_delay = 0U;
  ack.ack_ranges = {{6U, 0U, 2U}, {2U, 0U, 2U}};
  auto ack_packet = make_protected_frame_packet(s2c, "client-scid", 0U, ack);
  APPARCH_CHECK(client.value().receive_packet(ack_packet, 1200).ok());
  const auto stats = client.value().congestion_stats();
  APPARCH_CHECK_EQ(stats.packets_lost, 1U);
  APPARCH_CHECK_EQ(stats.congestion_events, 1U);
  APPARCH_CHECK(!stats.in_slow_start);
  APPARCH_CHECK(stats.cwnd_bytes >= 6000U && stats.cwnd_bytes < 7000U);
  APPARCH_CHECK_EQ(stats.bytes_in_flight, 0U);

  auto fast = client.value().retransmit(1200);
  APPARCH_CHECK(fast.ok());
  APPARCH_CHECK_EQ(fast.value().size(), 1U);
  APPARCH_CHECK(server.value().receive_packet(fast.value().front(), 1210).ok());
  auto data = server.value().read_stream(0U);
  APPARCH_CHECK(data.ok());
  APPARCH_CHECK_EQ(data.value().data, std::string("abcdefg"));
  APPARCH_CHECK(data.value().fin);
}

APPARCH_TEST_CASE("QUIC RFC 9002 PTO retransmission backoff") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client = QuicConnection::create(make_peer_options(true, c2s, s2c));
  APPARCH_CHECK(client.ok());
  APPARCH_CHECK(client.value().send_stream(0U, "pto", false, 1000).ok());
  const std::int64_t pto = client.value().congestion_stats().pto_ms;
  APPARCH_CHECK(pto > 0);

  auto early = client.value().retransmit(1000 + pto - 1);
  APPARCH_CHECK(early.ok());
  APPARCH_CHECK_EQ(early.value().size(), 0U);
  auto due = client.value().retransmit(1000 + pto);
  APPARCH_CHECK(due.ok());
  APPARCH_CHECK_EQ(due.value().size(), 1U);
  auto doubled = client.value().retransmit(1000 + pto + 2 * pto - 1);
  APPARCH_CHECK(doubled.ok());
  APPARCH_CHECK_EQ(doubled.value().size(), 0U);
  auto due2 = client.value().retransmit(1000 + pto + 2 * pto);
  APPARCH_CHECK(due2.ok());
  APPARCH_CHECK_EQ(due2.value().size(), 1U);
}

APPARCH_TEST_CASE("QUIC RFC 9000 connection migration and path validation") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client = QuicConnection::create(make_peer_options(true, c2s, s2c));
  auto server = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(client.ok());
  APPARCH_CHECK(server.ok());
  APPARCH_CHECK(!client.value().congestion_stats().path_validated);

  auto migrated = client.value().migrate_to("srv-scid-02");
  APPARCH_CHECK(migrated.ok());
  APPARCH_CHECK_EQ(client.value().current_dcid(), std::string("srv-scid-02"));
  auto unwrapped = quic_unprotect(c2s, migrated.value(), 11U, 0U);
  APPARCH_CHECK(unwrapped.ok());
  auto challenge_frames = quic_decode_frames(unwrapped.value().payload);
  APPARCH_CHECK(challenge_frames.ok());
  APPARCH_CHECK_EQ(challenge_frames.value().size(), 1U);
  APPARCH_CHECK_EQ(challenge_frames.value().front().type,
                   static_cast<std::uint64_t>(QuicFrameType::kPathChallenge));
  APPARCH_CHECK_EQ(challenge_frames.value().front().data.size(), 8U);

  APPARCH_CHECK(server.value().receive_packet(migrated.value()).ok());
  auto response = server.value().take_control();
  APPARCH_CHECK(response.ok());
  APPARCH_CHECK(response.value().has_value());
  auto response_frames =
      quic_unprotect(s2c, response.value().value(), 11U, 0U);
  APPARCH_CHECK(response_frames.ok());
  auto decoded_response = quic_decode_frames(response_frames.value().payload);
  APPARCH_CHECK(decoded_response.ok());
  APPARCH_CHECK(!decoded_response.value().empty());
  APPARCH_CHECK_EQ(decoded_response.value().front().type,
                   static_cast<std::uint64_t>(QuicFrameType::kPathResponse));
  APPARCH_CHECK_EQ(decoded_response.value().front().data,
                   challenge_frames.value().front().data);

  APPARCH_CHECK(client.value().receive_packet(response.value().value()).ok());
  APPARCH_CHECK(client.value().congestion_stats().path_validated);
  APPARCH_CHECK(!client.value().migrate_to("").ok());
  APPARCH_CHECK(!client.value().migrate_to(std::string(21, 'x')).ok());
}

APPARCH_TEST_CASE("QUIC RFC 9438 CUBIC multiplicative decrease by beta and recovery hold") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  QuicCongestionOptions defaults;
  APPARCH_CHECK(defaults.algorithm == QuicCongestionAlgorithm::kNewReno);
  APPARCH_CHECK(defaults.cubic_beta > 0.69 && defaults.cubic_beta < 0.71);

  auto make_client = [&](QuicConnectionOptions opts) {
    return QuicConnection::create(std::move(opts));
  };
  auto cubic = make_client(make_cubic_test_options(c2s, s2c, 20U, 0.7));
  auto half_beta = make_client(make_cubic_test_options(c2s, s2c, 20U, 0.5));
  auto noreno_opts = make_peer_options(true, c2s, s2c);
  noreno_opts.congestion.initial_cwnd_packets = 20U;
  auto noreno = make_client(noreno_opts);
  APPARCH_CHECK(cubic.ok());
  APPARCH_CHECK(half_beta.ok());
  APPARCH_CHECK(noreno.ok());

  for (auto* conn : {&cubic.value(), &half_beta.value(), &noreno.value()}) {
    for (int i = 0; i < 7; ++i) {
      auto sent = conn->send_stream(0U, "x", false, 1000);
      APPARCH_CHECK(sent.ok());
      APPARCH_CHECK_EQ(sent.value().size(), 1U);
    }
    APPARCH_CHECK_EQ(conn->next_packet_number(), 7U);
  }

  // Drop pn 2 (2 + packet_threshold(3) <= largest_ack 6).
  auto ack = make_cubic_ack_packet(s2c, 1U, 6U, 2U);
  APPARCH_CHECK(cubic.value().receive_packet(ack, 1050).ok());
  APPARCH_CHECK(half_beta.value().receive_packet(ack, 1050).ok());
  APPARCH_CHECK(noreno.value().receive_packet(ack, 1050).ok());

  const auto cs = cubic.value().congestion_stats();
  const auto hs = half_beta.value().congestion_stats();
  const auto ns = noreno.value().congestion_stats();
  APPARCH_CHECK_EQ(cs.congestion_events, 1U);
  APPARCH_CHECK_EQ(ns.congestion_events, 1U);
  APPARCH_CHECK(!cs.in_slow_start);
  APPARCH_CHECK(cs.cubic_w_max_bytes > 24000U &&
                cs.cubic_w_max_bytes < 24400U);
  // CUBIC window = beta * W_max; NewReno = W_max / 2.
  APPARCH_CHECK_EQ(cs.cwnd_bytes,
                   static_cast<std::uint64_t>(std::llround(
                       0.7 * static_cast<double>(cs.cubic_w_max_bytes))));
  APPARCH_CHECK_EQ(hs.cwnd_bytes,
                   static_cast<std::uint64_t>(std::llround(
                       0.5 * static_cast<double>(hs.cubic_w_max_bytes))));
  APPARCH_CHECK(ns.cwnd_bytes < cs.cwnd_bytes);
  APPARCH_CHECK(cs.cwnd_bytes > ns.cwnd_bytes + 3000U);

  // During congestion recovery cwnd must stay constant on subsequent ACKs.
  auto held = cubic.value().send_stream(0U, "three-byte", false, 1100);
  APPARCH_CHECK(held.ok());
  const std::uint64_t largest =
      cubic.value().next_packet_number() - 1U;
  auto ack2 = make_cubic_ack_packet(s2c, 2U, largest, std::nullopt);
  APPARCH_CHECK(cubic.value().receive_packet(ack2, 1120).ok());
  const auto after_hold = cubic.value().congestion_stats();
  APPARCH_CHECK_EQ(after_hold.cwnd_bytes, cs.cwnd_bytes);
  APPARCH_CHECK_EQ(after_hold.congestion_events, 1U);
}

APPARCH_TEST_CASE("QUIC RFC 9438 CUBIC concave recovery and convex post-peak growth") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client = QuicConnection::create(make_cubic_test_options(c2s, s2c, 100U));
  APPARCH_CHECK(client.ok());
  for (int i = 0; i < 7; ++i) {
    APPARCH_CHECK(client.value().send_stream(0U, "x", false, 1000).ok());
  }
  APPARCH_CHECK(client.value().receive_packet(
                    make_cubic_ack_packet(s2c, 1U, 6U, 2U), 1050)
                    .ok());
  const auto reduced = client.value().congestion_stats();
  APPARCH_CHECK_EQ(reduced.congestion_events, 1U);
  APPARCH_CHECK(reduced.cubic_w_max_bytes > 120000U);
  const double mss = 1200.0;
  const double w_max_bytes = static_cast<double>(reduced.cubic_w_max_bytes);
  const double w_max_mss = w_max_bytes / mss;
  const double k_seconds = std::cbrt(w_max_mss * 0.3 / 0.4);
  const double k_ms = k_seconds * 1000.0;

  std::uint64_t ack_pn = 2U;
  auto send_and_ack_all = [&](std::int64_t send_at, std::int64_t ack_at,
                              std::size_t bytes) {
    auto sent = client.value().send_stream(0U, std::string(bytes, 'q'), false,
                                           send_at);
    APPARCH_CHECK(sent.ok());
    const std::uint64_t largest = client.value().next_packet_number() - 1U;
    auto pkt = make_cubic_ack_packet(s2c, ack_pn++, largest, std::nullopt);
    APPARCH_CHECK(client.value().receive_packet(pkt, ack_at).ok());
    return client.value().congestion_stats().cwnd_bytes;
  };

  // Exit the RFC 9002 recovery window; cwnd still held during recovery.
  const std::int64_t t_out_send = 1050 + reduced.pto_ms + 50;
  const std::uint64_t held_out =
      send_and_ack_all(t_out_send, t_out_send + 100, 20000U);
  APPARCH_CHECK_EQ(held_out, reduced.cwnd_bytes);

  // First post-recovery ACK opens the CUBIC epoch at its timestamp.
  const std::int64_t epoch_send = t_out_send + 200;
  const std::int64_t epoch_start = epoch_send + 100;
  send_and_ack_all(epoch_send, epoch_start, 20000U);

  std::uint64_t cwnd_quarter = 0U;
  std::uint64_t cwnd_half = 0U;
  std::uint64_t cwnd_at_k = 0U;
  std::int64_t next_send = epoch_start + 50;
  while (true) {
    const std::int64_t ack_at = next_send + 100;
    const std::uint64_t cwnd =
        send_and_ack_all(next_send, ack_at, 30000U);
    const double elapsed = static_cast<double>(ack_at - epoch_start);
    if (cwnd_quarter == 0U && elapsed >= 0.25 * k_ms) cwnd_quarter = cwnd;
    if (cwnd_half == 0U && elapsed >= 0.5 * k_ms) cwnd_half = cwnd;
    next_send = ack_at + 50;
    if (elapsed >= k_ms) {
      cwnd_at_k = cwnd;
      break;
    }
  }
  APPARCH_CHECK(cwnd_quarter > reduced.cwnd_bytes);
  APPARCH_CHECK(static_cast<double>(cwnd_quarter) > 0.75 * w_max_bytes);
  // Concave branch: most of W_max - beta*W_max is recovered in the first half.
  APPARCH_CHECK(cwnd_at_k > cwnd_half);
  APPARCH_CHECK((cwnd_half - reduced.cwnd_bytes) >
                2U * (cwnd_at_k - cwnd_half));
  // At t = K the target window is W_max (allow slight smoothing lag).
  APPARCH_CHECK(static_cast<double>(cwnd_at_k) >= 0.90 * w_max_bytes);
  APPARCH_CHECK(static_cast<double>(cwnd_at_k) <= 1.05 * w_max_bytes);

  // Beyond K the curve becomes convex and probes above W_max.
  std::uint64_t cwnd_at_2k = cwnd_at_k;
  while (static_cast<double>(next_send + 100 - epoch_start) <= 2.0 * k_ms) {
    const std::int64_t ack_at = next_send + 100;
    cwnd_at_2k = send_and_ack_all(next_send, ack_at, 30000U);
    next_send = ack_at + 50;
  }
  APPARCH_CHECK(cwnd_at_2k > cwnd_at_k);
  APPARCH_CHECK(static_cast<double>(cwnd_at_2k) > 1.08 * w_max_bytes);
  APPARCH_CHECK(static_cast<double>(cwnd_at_2k) < 1.40 * w_max_bytes);
}

APPARCH_TEST_CASE("QUIC NEW_CONNECTION_ID and RETIRE_CONNECTION_ID frame codecs") {
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kNewConnectionId);
  frame.sequence_number = 5U;
  frame.retire_prior_to = 2U;
  frame.data = "peer-cid-alpha";  // 14-byte CID
  frame.reset_token = std::string(16U, '\x2a');
  auto encoded = quic_encode_frame(frame);
  APPARCH_CHECK(encoded.ok());
  // Append PING after NEW_CONNECTION_ID to verify exact length slicing.
  const std::string payload = encoded.value() + std::string("\x01", 1);
  auto decoded = quic_decode_frames(payload);
  APPARCH_CHECK(decoded.ok());
  APPARCH_CHECK_EQ(decoded.value().size(), 2U);
  APPARCH_CHECK_EQ(decoded.value()[0].type, frame.type);
  APPARCH_CHECK_EQ(decoded.value()[0].sequence_number, 5U);
  APPARCH_CHECK_EQ(decoded.value()[0].retire_prior_to, 2U);
  APPARCH_CHECK_EQ(decoded.value()[0].data, std::string("peer-cid-alpha"));
  APPARCH_CHECK_EQ(decoded.value()[0].reset_token, frame.reset_token);
  APPARCH_CHECK_EQ(decoded.value()[1].type,
                   static_cast<std::uint64_t>(QuicFrameType::kPing));

  QuicFrame retire;
  retire.type = static_cast<std::uint64_t>(QuicFrameType::kRetireConnectionId);
  retire.sequence_number = 7U;
  auto r_enc = quic_encode_frame(retire);
  APPARCH_CHECK(r_enc.ok());
  auto r_dec = quic_decode_frames(r_enc.value());
  APPARCH_CHECK(r_dec.ok());
  APPARCH_CHECK_EQ(r_dec.value().size(), 1U);
  APPARCH_CHECK_EQ(r_dec.value()[0].sequence_number, 7U);

  // Encoder rejects invalid length/token/Retire Prior To combinations.
  auto bad = frame;
  bad.data.clear();
  APPARCH_CHECK(!quic_encode_frame(bad).ok());
  bad = frame;
  bad.data = std::string(21U, 'c');
  APPARCH_CHECK(!quic_encode_frame(bad).ok());
  bad = frame;
  bad.reset_token = std::string(15U, 't');
  APPARCH_CHECK(!quic_encode_frame(bad).ok());
  bad = frame;
  bad.retire_prior_to = 9U;
  APPARCH_CHECK(!quic_encode_frame(bad).ok());

  // Decoder rejects Length=0, Length>20, RPT>Seq and truncation.
  std::string zero_len{"\x18\x01\x00\x00", 4};
  APPARCH_CHECK(!quic_decode_frames(zero_len).ok());
  std::string long_len{"\x18\x01\x00\x15", 4};
  long_len.append(40U, 'c');
  APPARCH_CHECK(!quic_decode_frames(long_len).ok());
  const std::string rpt_gt_seq = unhex("180205");
  APPARCH_CHECK(!quic_decode_frames(rpt_gt_seq).ok());
  APPARCH_CHECK(!quic_decode_frames(encoded.value().substr(0, 20)).ok());
}

APPARCH_TEST_CASE("QUIC peer CID rotation, RETIRE handling and replacement CIDs") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client = QuicConnection::create(make_peer_options(true, c2s, s2c));
  auto server = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(client.ok());
  APPARCH_CHECK(server.ok());

  // Server issues an alternative 14-byte CID (seq 1) to the client.
  auto issued = server.value().issue_connection_id(
      "peer-cid-alpha", std::string(16U, 't'));
  APPARCH_CHECK(issued.ok());
  APPARCH_CHECK(client.value().receive_packet(issued.value(), 1000).ok());
  APPARCH_CHECK_EQ(client.value().current_peer_dcid_sequence(), 0U);

  // Client rotates to the new 14-byte DCID and queues RETIRE for seq 0.
  auto rotated = client.value().rotate_peer_dcid();
  APPARCH_CHECK(rotated.ok());
  APPARCH_CHECK_EQ(rotated.value(), std::string("peer-cid-alpha"));
  APPARCH_CHECK_EQ(client.value().current_peer_dcid_sequence(), 1U);
  auto retire_pkt = client.value().take_control();
  APPARCH_CHECK(retire_pkt.ok());
  APPARCH_CHECK(retire_pkt.value().has_value());

  // This control packet carries a 14-byte short-header DCID (the newly issued
  // CID); server resolves it via its local CID length candidates and retires
  // seq 0, queuing a replacement CID (seq 2) via take_control().
  APPARCH_CHECK(server.value().receive_packet(retire_pkt.value().value(), 1010)
                    .ok());
  auto replacement_pkt = server.value().take_control();
  APPARCH_CHECK(replacement_pkt.ok());
  APPARCH_CHECK(replacement_pkt.value().has_value());
  APPARCH_CHECK(server.value().take_control().value() == std::nullopt);

  // Duplicate RETIRE for seq 0 is idempotent and does not queue another CID.
  APPARCH_CHECK(server.value().receive_packet(retire_pkt.value().value(), 1011)
                    .ok());
  APPARCH_CHECK(server.value().take_control().value() == std::nullopt);

  // Client consumes the replacement NEW_CONNECTION_ID.
  APPARCH_CHECK(client.value()
                    .receive_packet(replacement_pkt.value().value(), 1020)
                    .ok());
  APPARCH_CHECK_EQ(client.value().current_dcid(), std::string("peer-cid-alpha"));
  APPARCH_CHECK_EQ(client.value().current_peer_dcid_sequence(), 1U);

  // Peer traffic over the rotated variable-length DCID reaches the client.
  auto stream_pkts =
      client.value().send_stream(0U, "after-rotate", true, 1030);
  APPARCH_CHECK(stream_pkts.ok());
  APPARCH_CHECK(server.value().receive_packet(stream_pkts.value().front(), 1035)
                    .ok());
  auto data = server.value().read_stream(0U);
  APPARCH_CHECK(data.ok());
  APPARCH_CHECK_EQ(data.value().data, std::string("after-rotate"));

  // RETIRE for a sequence number never issued by us -> connection error.
  QuicFrame bad_retire;
  bad_retire.type =
      static_cast<std::uint64_t>(QuicFrameType::kRetireConnectionId);
  bad_retire.sequence_number = 99U;
  auto bad_pkt = make_protected_frame_packet(s2c, "client-scid",
                                             server.value().next_packet_number() + 50U,
                                             bad_retire);
  APPARCH_CHECK(!server.value().receive_packet(bad_pkt, 1040).ok());

  // Retire seq 2 while client still uses seq 1 as DCID: retire_connection_id
  // removes seq 2 from client pool and queues RETIRE to server.
  auto retired_local = client.value().retire_connection_id(2U);
  APPARCH_CHECK(retired_local.ok());
  APPARCH_CHECK_EQ(retired_local.value(), std::string("peer-cid-alpha"));
  APPARCH_CHECK(!client.value().retire_connection_id(2U).ok());
}

APPARCH_TEST_CASE("QUIC variable-length DCID migration and Retire Prior To") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client = QuicConnection::create(make_peer_options(true, c2s, s2c));
  auto server = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(client.ok());
  APPARCH_CHECK(server.ok());

  // Server supplies a CID whose length differs from the initial SCID.
  auto iss1 = server.value().issue_connection_id(
      "srv-rotated-cid-1", std::string(16U, '1'));  // 16-byte CID
  APPARCH_CHECK(iss1.ok());
  APPARCH_CHECK(client.value().receive_packet(iss1.value(), 1000).ok());

  // Client migrates outgoing DCID to this 16-byte CID (previously rejected
  // due to length mismatch) and validates the path.
  auto mig = client.value().migrate_to("srv-rotated-cid-1");
  APPARCH_CHECK(mig.ok());
  APPARCH_CHECK_EQ(client.value().current_dcid(),
                   std::string("srv-rotated-cid-1"));
  APPARCH_CHECK(server.value().receive_packet(mig.value(), 1010).ok());
  auto response = server.value().take_control();
  APPARCH_CHECK(response.ok());
  APPARCH_CHECK(response.value().has_value());
  APPARCH_CHECK(client.value().receive_packet(response.value().value(), 1020)
                    .ok());
  APPARCH_CHECK(client.value().congestion_stats().path_validated);

  // Sending application STREAM data over the 16-byte DCID works.
  auto packets = client.value().send_stream(0U, "variable-dcid", true, 1030);
  APPARCH_CHECK(packets.ok());
  APPARCH_CHECK(server.value().receive_packet(packets.value().front(), 1035)
                    .ok());
  auto body = server.value().read_stream(0U);
  APPARCH_CHECK(body.ok());
  APPARCH_CHECK_EQ(body.value().data, std::string("variable-dcid"));

  // Default active_connection_id_limit is 2: client currently holds seq 0 and
  // seq 1. Adding seq 2 without Retire Prior To exceeds the limit -> error and
  // pool remains unchanged.
  auto iss2 = server.value().issue_connection_id(
      "srv-cid-two-2", std::string(16U, '2'));
  APPARCH_CHECK(iss2.ok());
  APPARCH_CHECK(!client.value().receive_packet(iss2.value(), 1040).ok());

  // Supply seq 3 with Retire Prior To = 1: retires only seq (< 1) = seq 0 (not
  // the active DCID seq 1), adds seq 3 -> pool holds {1, 3} within limit.
  auto iss3_rpt = server.value().issue_connection_id(
      "srv-cid-three-3", std::string(16U, '3'), 1U);
  APPARCH_CHECK(iss3_rpt.ok());
  APPARCH_CHECK(client.value().receive_packet(iss3_rpt.value(), 1050).ok());
  APPARCH_CHECK_EQ(client.value().current_peer_dcid_sequence(), 1U);
  APPARCH_CHECK(!client.value().retire_connection_id(0U).ok());  // already gone
  APPARCH_CHECK(client.value().retire_connection_id(3U).ok());  // seq 3 present

  // Retire Prior To = 4 retires the currently used DCID (seq 1); once seq 4 is
  // admitted the client automatically switches its DCID to seq 4.
  auto iss4_rpt = server.value().issue_connection_id(
      "srv-cid-four-44", std::string(16U, '4'), 4U);
  APPARCH_CHECK(iss4_rpt.ok());
  APPARCH_CHECK(client.value().receive_packet(iss4_rpt.value(), 1060).ok());
  APPARCH_CHECK_EQ(client.value().current_peer_dcid_sequence(), 4U);
  APPARCH_CHECK_EQ(client.value().current_dcid(),
                   std::string("srv-cid-four-44"));

  // Idempotent duplicate delivery of the same NEW_CONNECTION_ID succeeds.
  APPARCH_CHECK(client.value().receive_packet(iss4_rpt.value(), 1070).ok());

  // Conflicting reuse of sequence 3 with different CID is a connection error.
  auto conflict = make_protected_frame_packet(
      s2c, "client-scid", 9000U,
      []() {
        QuicFrame f;
        f.type = static_cast<std::uint64_t>(QuicFrameType::kNewConnectionId);
        f.sequence_number = 4U;
        f.retire_prior_to = 4U;
        f.data = "different-cid-4";
        f.reset_token = std::string(16U, '9');
        return f;
      }());
  APPARCH_CHECK(!client.value().receive_packet(conflict, 1080).ok());
}

namespace {

QuicConnectionOptions make_bbr_test_options(const QuicKeys& c2s,
                                            const QuicKeys& s2c,
                                            std::uint64_t initial_packets) {
  auto options = make_cubic_test_options(c2s, s2c, initial_packets);
  options.congestion.algorithm = QuicCongestionAlgorithm::kBbr;
  return options;
}

}  // namespace

APPARCH_TEST_CASE("QUIC BBR bandwidth estimation, token-bucket pacing and Drain/ProbeBW") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto opts = make_bbr_test_options(c2s, s2c, 10U);
  auto client = QuicConnection::create(opts);
  auto noreno = QuicConnection::create(make_peer_options(true, c2s, s2c));
  APPARCH_CHECK(client.ok());
  APPARCH_CHECK(noreno.ok());

  // Pacing is BBR-only; NewReno never delays on pacing tokens.
  APPARCH_CHECK_EQ(noreno.value().next_pacing_time_ms(1000), 1000);
  const auto initial = client.value().congestion_stats();
  APPARCH_CHECK_EQ(initial.bbr_mode, 0U);  // Startup
  APPARCH_CHECK(initial.in_slow_start);
  // Initial BtlBw seed = 10*1200 / 0.2s = 60000 B/s; Startup gain 2.77.
  APPARCH_CHECK(initial.bbr_pacing_rate_bytes_per_sec > 160000U);
  APPARCH_CHECK(initial.bbr_pacing_rate_bytes_per_sec < 172000U);

  // Initial token bucket + cwnd allow a bounded burst, then throttle.
  auto burst = client.value().send_stream(0U, std::string(40000U, 'a'), false, 1000);
  APPARCH_CHECK(burst.ok());
  APPARCH_CHECK(burst.value().size() >= 8U && burst.value().size() <= 10U);
  APPARCH_CHECK(client.value().congestion_stats().bytes_in_flight <=
                client.value().congestion_stats().cwnd_bytes);
  const std::int64_t np = client.value().next_pacing_time_ms(1000);
  APPARCH_CHECK(np > 1000 && np < 1020);
  APPARCH_CHECK(client.value().next_pacing_time_ms(np) <= np + 1);

  // Round 1: ACK the burst after a 40 ms RTT -> BtlBw and BDP estimated.
  const std::uint64_t first_largest = client.value().next_packet_number() - 1U;
  APPARCH_CHECK(client.value()
                    .receive_packet(
                        make_cubic_ack_packet(s2c, 1U, first_largest, std::nullopt),
                        1040)
                    .ok());
  const auto r1 = client.value().congestion_stats();
  APPARCH_CHECK_EQ(r1.min_rtt_ms, 40);
  APPARCH_CHECK(r1.bbr_max_bw_bytes_per_sec > 240000U &&
                r1.bbr_max_bw_bytes_per_sec < 340000U);
  APPARCH_CHECK(r1.bbr_bdp_bytes > 9000U && r1.bbr_bdp_bytes < 14000U);
  APPARCH_CHECK(r1.cwnd_bytes > 18000U);  // ~2 * BDP
  APPARCH_CHECK_EQ(r1.bytes_in_flight, 0U);
  APPARCH_CHECK_EQ(r1.bbr_mode, 0U);

  // Loss in Startup exits to Drain without NewReno-style cwnd halving.
  APPARCH_CHECK(client.value().send_stream(0U, std::string(12000U, 'b'), false, 1050).ok());
  const std::uint64_t after_loss_largest = client.value().next_packet_number() - 1U;
  // Drop pn first_largest+1 (>= 3 newer packets above it for packet threshold).
  const std::uint64_t drop_pn = first_largest + 1U;
  APPARCH_CHECK(after_loss_largest >= drop_pn + 3U);
  APPARCH_CHECK(client.value()
                    .receive_packet(
                        make_cubic_ack_packet(s2c, 2U, after_loss_largest, drop_pn),
                        1090)
                    .ok());
  auto st = client.value().congestion_stats();
  APPARCH_CHECK_EQ(st.congestion_events, 1U);
  APPARCH_CHECK_EQ(st.bbr_mode, 1U);  // Drain
  APPARCH_CHECK(!st.in_slow_start);
  APPARCH_CHECK(st.cwnd_bytes >= r1.cwnd_bytes);  // BBR does not halve on loss
  APPARCH_CHECK(st.bbr_pacing_rate_bytes_per_sec < st.bbr_max_bw_bytes_per_sec);

  // Drain -> ProbeBW once in-flight drops to or below the estimated BDP.
  APPARCH_CHECK(client.value()
                    .receive_packet(
                        make_cubic_ack_packet(
                            s2c, 3U, client.value().next_packet_number() - 1U,
                            std::nullopt),
                        1130)
                    .ok());
  st = client.value().congestion_stats();
  APPARCH_CHECK_EQ(st.bbr_mode, 2U);  // ProbeBW
  APPARCH_CHECK_EQ(st.bbr_cycle_phase, 0U);
  APPARCH_CHECK(st.bbr_pacing_rate_bytes_per_sec >
                st.bbr_max_bw_bytes_per_sec);  // phase 0 gain = 1.25

  // ProbeBW cycles through 8 phases across completed rounds; phase 1 has gain 0.75.
  std::int64_t t = 1140;
  std::uint64_t ack_pn = 4U;
  for (int round = 1; round <= 8; ++round) {
    APPARCH_CHECK(client.value().send_stream(0U, std::string(6000U, 'c'), false, t).ok());
    APPARCH_CHECK(client.value().receive_packet(
                      make_cubic_ack_packet(
                          s2c, ack_pn++, client.value().next_packet_number() - 1U,
                          std::nullopt),
                      t + 40)
                      .ok());
    t += 40;
    st = client.value().congestion_stats();
    APPARCH_CHECK_EQ(st.bbr_mode, 2U);
    APPARCH_CHECK_EQ(st.bbr_cycle_phase,
                     static_cast<std::uint8_t>(round % 8));
  }

  // Drive to phase 1 (gain 0.75) and check pacing rate below BtlBw.
  APPARCH_CHECK(client.value().send_stream(0U, std::string(6000U, 'd'), false, t).ok());
  APPARCH_CHECK(client.value()
                    .receive_packet(
                        make_cubic_ack_packet(
                            s2c, ack_pn, client.value().next_packet_number() - 1U,
                            std::nullopt),
                        t + 40)
                    .ok());
  st = client.value().congestion_stats();
  APPARCH_CHECK_EQ(st.bbr_cycle_phase, 1U);
  APPARCH_CHECK(st.bbr_pacing_rate_bytes_per_sec <
                st.bbr_max_bw_bytes_per_sec);
}

APPARCH_TEST_CASE("QUIC BBR periodic ProbeRTT shrinks cwnd and restores bandwidth") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto opts = make_bbr_test_options(c2s, s2c, 10U);
  opts.congestion.bbr_probe_rtt_interval_ms = 150;  // shorten 10s ProbeRTT period
  auto client = QuicConnection::create(opts);
  APPARCH_CHECK(client.ok());

  // Initial Startup burst + ACK at 40 ms RTT (min_rtt stamp at t=1040).
  APPARCH_CHECK(client.value().send_stream(0U, std::string(12000U, 'x'), false, 1000).ok());
  APPARCH_CHECK(client.value()
                    .receive_packet(
                        make_cubic_ack_packet(
                            s2c, 1U, client.value().next_packet_number() - 1U,
                            std::nullopt),
                        1040)
                    .ok());

  // Drive constant-RTT rounds until bandwidth plateau -> Drain or ProbeBW.
  std::int64_t t = 1040;
  std::uint64_t ack_pn = 2U;
  for (int i = 0; i < 12 && client.value().congestion_stats().bbr_mode == 0U; ++i) {
    APPARCH_CHECK(client.value().send_stream(0U, std::string(16000U, 'y'), false, t).ok());
    APPARCH_CHECK(client.value().receive_packet(
                      make_cubic_ack_packet(
                          s2c, ack_pn++, client.value().next_packet_number() - 1U,
                          std::nullopt),
                      t + 40)
                      .ok());
    t += 40;
  }
  // Whatever non-Startup steady mode we are in (Drain or ProbeBW), ProbeRTT
  // must eventually trigger once min_rtt stamp ages past 150 ms.
  for (int i = 0; i < 20 && client.value().congestion_stats().bbr_mode != 3U; ++i) {
    APPARCH_CHECK(client.value().send_stream(0U, std::string(8000U, 'z'), false, t).ok());
    APPARCH_CHECK(client.value().receive_packet(
                      make_cubic_ack_packet(
                          s2c, ack_pn++, client.value().next_packet_number() - 1U,
                          std::nullopt),
                      t + 40)
                      .ok());
    t += 40;
  }
  auto st = client.value().congestion_stats();
  APPARCH_CHECK_EQ(st.bbr_mode, 3U);  // ProbeRTT
  APPARCH_CHECK_EQ(st.cwnd_bytes, 4U * 1200U);

  // Drain in-flight below 4*MSS and hold >= max(50 ms, min_rtt) to exit.
  APPARCH_CHECK(client.value().send_stream(0U, "tiny", false, t).ok());
  APPARCH_CHECK(client.value()
                    .receive_packet(
                        make_cubic_ack_packet(
                            s2c, ack_pn, client.value().next_packet_number() - 1U,
                            std::nullopt),
                        t + 70)
                    .ok());
  st = client.value().congestion_stats();
  APPARCH_CHECK_EQ(st.bbr_mode, 2U);  // back to ProbeBW
  APPARCH_CHECK(st.cwnd_bytes > 10000U);
}

APPARCH_TEST_CASE("QUIC RFC 9221 DATAGRAM frame encode/decode and unreliable transport") {
  // Frame codec: 0x30 carries an explicit Length, 0x31 runs to end of packet.
  {
    QuicFrame with_len;
    with_len.type = static_cast<std::uint64_t>(QuicFrameType::kDatagram);
    with_len.data = "unreliable";
    with_len.data.push_back('\0');
    with_len.data.append("payload", 7U);
    auto encoded = quic_encode_frame(with_len);
    APPARCH_CHECK(encoded.ok());
    auto decoded = quic_decode_frames(encoded.value());
    APPARCH_CHECK(decoded.ok());
    APPARCH_CHECK_EQ(decoded.value().size(), 1U);
    APPARCH_CHECK_EQ(decoded.value().front().type,
                     static_cast<std::uint64_t>(QuicFrameType::kDatagram));
    APPARCH_CHECK_EQ(decoded.value().front().data, with_len.data);

    QuicFrame no_len;
    no_len.type = static_cast<std::uint64_t>(QuicFrameType::kDatagramNoLength);
    no_len.data = "tail-datagram";
    auto enc2 = quic_encode_frame(no_len);
    APPARCH_CHECK(enc2.ok());
    auto dec2 = quic_decode_frames(enc2.value());
    APPARCH_CHECK(dec2.ok());
    APPARCH_CHECK_EQ(dec2.value().size(), 1U);
    APPARCH_CHECK_EQ(dec2.value().front().type,
                     static_cast<std::uint64_t>(QuicFrameType::kDatagramNoLength));
    APPARCH_CHECK_EQ(dec2.value().front().data, no_len.data);
  }

  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto opts = make_peer_options(true, c2s, s2c);
  opts.max_datagram_frame_size = 1200U;
  opts.peer_max_datagram_frame_size = 1200U;
  auto client = QuicConnection::create(opts);
  auto server_opts = make_peer_options(false, c2s, s2c);
  server_opts.max_datagram_frame_size = 1200U;
  server_opts.peer_max_datagram_frame_size = 1200U;
  auto server = QuicConnection::create(server_opts);
  APPARCH_CHECK(client.ok());
  APPARCH_CHECK(server.ok());
  if (!client.ok() || !server.ok()) return;

  auto sent = client.value().send_datagram("hello-datagram");
  APPARCH_CHECK(sent.ok());
  APPARCH_CHECK_EQ(sent.value().size(), 1U);
  auto unwrapped = quic_unprotect(c2s, sent.value().front(), 11U, 0U);
  APPARCH_CHECK(unwrapped.ok());
  if (!unwrapped.ok()) return;
  auto qframes = quic_decode_frames(unwrapped.value().payload);
  APPARCH_CHECK(qframes.ok());
  APPARCH_CHECK_EQ(qframes.value().size(), 1U);
  APPARCH_CHECK_EQ(qframes.value().front().type,
                   static_cast<std::uint64_t>(QuicFrameType::kDatagram));
  APPARCH_CHECK_EQ(qframes.value().front().data, std::string("hello-datagram"));

  auto server_processed = server.value().receive_packet(sent.value().front());
  APPARCH_CHECK(server_processed.ok());
  APPARCH_CHECK_EQ(server_processed.value(), 1U);
  auto received = server.value().take_datagrams();
  APPARCH_CHECK(received.ok());
  APPARCH_CHECK_EQ(received.value().size(), 1U);
  APPARCH_CHECK_EQ(received.value().front(), std::string("hello-datagram"));
  received = server.value().take_datagrams();
  APPARCH_CHECK(received.ok());
  APPARCH_CHECK_EQ(received.value().size(), 0U);

  // 0x31 (no Length) is accepted on receive as well.
  QuicFrame no_len;
  no_len.type = static_cast<std::uint64_t>(QuicFrameType::kDatagramNoLength);
  no_len.data = "from-server";
  auto server_pkt = make_protected_frame_packet(s2c, "client-scid", 0U, no_len);
  APPARCH_CHECK(client.value().receive_packet(server_pkt).ok());
  auto cli_rx = client.value().take_datagrams();
  APPARCH_CHECK(cli_rx.ok());
  APPARCH_CHECK_EQ(cli_rx.value().size(), 1U);
  APPARCH_CHECK_EQ(cli_rx.value().front(), std::string("from-server"));

  APPARCH_CHECK(!client.value().send_datagram(std::string(1201U, 'x')).ok());
  APPARCH_CHECK(!client.value().send_datagram(std::string(1200U, 'x')).ok());  // packet header overhead

  // Unnegotiated endpoints reject DATAGRAM frames in both directions.
  auto plain_opts = make_peer_options(true, c2s, s2c);
  auto plain = QuicConnection::create(plain_opts);
  APPARCH_CHECK(plain.ok());
  APPARCH_CHECK(!plain.value().send_datagram("nope").ok());
  auto plain_server = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(plain_server.ok());
  APPARCH_CHECK(!plain_server.value().receive_packet(sent.value().front()).ok());
}

APPARCH_TEST_CASE("QUIC RFC 9000 NAT rebinding triggers PATH_CHALLENGE and validates path") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client = QuicConnection::create(make_peer_options(true, c2s, s2c));
  auto server = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(client.ok());
  APPARCH_CHECK(server.ok());
  APPARCH_CHECK(!client.value().rebinding_detected());
  APPARCH_CHECK(!client.value().path_validated());

  auto challenge = client.value().on_peer_address_change();
  APPARCH_CHECK(challenge.ok());
  APPARCH_CHECK(challenge.value().has_value());
  APPARCH_CHECK(client.value().rebinding_detected());
  APPARCH_CHECK(!client.value().path_validated());

  auto unwrapped = quic_unprotect(c2s, challenge.value().value(), 11U, 0U);
  APPARCH_CHECK(unwrapped.ok());
  if (!unwrapped.ok()) return;
  auto cframes = quic_decode_frames(unwrapped.value().payload);
  APPARCH_CHECK(cframes.ok());
  APPARCH_CHECK_EQ(cframes.value().size(), 1U);
  APPARCH_CHECK_EQ(cframes.value().front().type,
                   static_cast<std::uint64_t>(QuicFrameType::kPathChallenge));
  APPARCH_CHECK_EQ(cframes.value().front().data.size(), 8U);

  // A second address-change while validation is in flight must not emit a
  // second challenge (RFC 9000 section 9.3).
  auto extra = client.value().on_peer_address_change();
  APPARCH_CHECK(extra.ok());
  APPARCH_CHECK(!extra.value().has_value());

  APPARCH_CHECK(server.value().receive_packet(challenge.value().value()).ok());
  auto response = server.value().take_control();
  APPARCH_CHECK(response.ok());
  APPARCH_CHECK(response.value().has_value());
  auto resp_unwrapped =
      quic_unprotect(s2c, response.value().value(), 11U, 0U);
  APPARCH_CHECK(resp_unwrapped.ok());
  if (!resp_unwrapped.ok()) return;
  auto rframes = quic_decode_frames(resp_unwrapped.value().payload);
  APPARCH_CHECK(rframes.ok());
  APPARCH_CHECK_EQ(rframes.value().size(), 1U);
  APPARCH_CHECK_EQ(rframes.value().front().type,
                   static_cast<std::uint64_t>(QuicFrameType::kPathResponse));
  APPARCH_CHECK_EQ(rframes.value().front().data,
                   cframes.value().front().data);

  APPARCH_CHECK(client.value().receive_packet(response.value().value()).ok());
  APPARCH_CHECK(client.value().path_validated());

  // A further rebinding invalidates the path and sends a fresh challenge.
  auto again = client.value().on_peer_address_change();
  APPARCH_CHECK(again.ok());
  APPARCH_CHECK(again.value().has_value());
  APPARCH_CHECK(!client.value().path_validated());
}

APPARCH_TEST_CASE(
    "QUIC flow control backpressure, per-stream isolation and credit loss recovery") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client_opts = make_peer_options(true, c2s, s2c);
  client_opts.peer_max_data = 200U;
  client_opts.peer_max_stream_data = 100U;
  auto server_opts = make_peer_options(false, c2s, s2c);
  server_opts.max_data = 200U;
  server_opts.max_stream_data = 100U;
  auto client = QuicConnection::create(client_opts);
  auto server = QuicConnection::create(server_opts);
  APPARCH_CHECK(client.ok() && server.ok());

  std::vector<std::string> wire;
  auto s0 = client.value().send_stream(0U, std::string(150, 'a'), true, 1000);
  APPARCH_CHECK(s0.ok());
  wire.insert(wire.end(), s0.value().begin(), s0.value().end());
  // Second stream can still send its own 100B window on a fresh stream_id,
  // bounded only by the remaining 100B of connection MAX_DATA.
  auto s4 = client.value().send_stream(4U, std::string(100, 'b'), false, 1010);
  APPARCH_CHECK(s4.ok());
  wire.insert(wire.end(), s4.value().begin(), s4.value().end());
  // Further stream 4 data is queued rather than failing or exceeding limits.
  auto s4_more = client.value().send_stream(4U, std::string(30, 'c'), false, 1020);
  APPARCH_CHECK(s4_more.ok());

  APPARCH_CHECK_EQ(client.value().flow_stats().bytes_sent, std::uint64_t(200U));
  APPARCH_CHECK_EQ(client.value().flow_stats().pending_stream_bytes,
                   std::uint64_t(80U));
  APPARCH_CHECK(client.value().flow_stats().flow_control_blocked_events > 0U);
  APPARCH_CHECK_EQ(client.value().stream_peer_max_data(0U), std::uint64_t(100U));
  APPARCH_CHECK_EQ(client.value().stream_peer_max_data(4U), std::uint64_t(100U));

  // Deliver everything sent so far to server; receiver holds all 200 bytes
  // without advertising a single byte of new credit until application reads.
  for (const auto& pkt : wire) {
    APPARCH_CHECK(server.value().receive_packet(pkt, 1030).ok());
  }
  // Flush DATA_BLOCKED / STREAM_DATA_BLOCKED from client and feed to server.
  auto blk = client.value().take_control();
  APPARCH_CHECK(blk.ok());
  if (blk.value().has_value()) {
    APPARCH_CHECK(server.value().receive_packet(*blk.value(), 1031).ok());
  }
  auto unsolicited = server.value().take_control();
  APPARCH_CHECK(unsolicited.ok());
  // Server may re-advertise current MAX_STREAM_DATA in response to blocked
  // frames, but limits must never exceed initial 200/100 before reads.
  for (int i = 0; i < 4; ++i) {
    auto extra = server.value().take_control();
    APPARCH_CHECK(extra.ok());
    if (!extra.value().has_value()) break;
  }
  APPARCH_CHECK_EQ(server.value().flow_stats().local_max_data,
                   std::uint64_t(200U));
  APPARCH_CHECK_EQ(server.value().flow_stats().bytes_consumed,
                   std::uint64_t(0U));
  (void)unsolicited;

  // Application consumes only stream 0: MAX_STREAM_DATA(0) is queued, but
  // connection MAX_DATA is still saturated (200/200), so stream 0's 50-byte
  // tail cannot be emitted until MAX_DATA is replenished too.
  auto r0 = server.value().read_stream(0U);
  APPARCH_CHECK(r0.ok() && r0.value().data.size() == 100U);
  auto ctrl1 = server.value().take_control();
  APPARCH_CHECK(ctrl1.ok() && ctrl1.value().has_value());
  // Drop ctrl1 intentionally: unacknowledged MAX_STREAM_DATA is retransmitted
  // by server.retransmit() once its PTO timer expires.
  auto retrans_ctrl = server.value().retransmit(5000);
  APPARCH_CHECK(retrans_ctrl.ok());
  APPARCH_CHECK(!retrans_ctrl.value().empty());
  for (const auto& p : retrans_ctrl.value()) {
    APPARCH_CHECK(client.value().receive_packet(p, 5010).ok());
  }
  APPARCH_CHECK_EQ(client.value().stream_peer_max_data(0U), std::uint64_t(200U));
  APPARCH_CHECK_EQ(client.value().stream_peer_max_data(4U), std::uint64_t(100U));
  APPARCH_CHECK_EQ(client.value().peer_max_data(), std::uint64_t(200U));
  auto still_blocked = client.value().retransmit(5020);
  APPARCH_CHECK(still_blocked.ok());
  APPARCH_CHECK_EQ(client.value().flow_stats().pending_stream_bytes,
                   std::uint64_t(80U));

  // Now consume stream 4 on server: total consumed = 200 lifts connection
  // MAX_DATA to 400 and stream 4 window to 200, releasing both queued tails.
  auto r4 = server.value().read_stream(4U);
  APPARCH_CHECK(r4.ok() && r4.value().data.size() == 100U);
  for (int k = 0; k < 4; ++k) {
    auto ctrl = server.value().take_control();
    APPARCH_CHECK(ctrl.ok());
    if (!ctrl.value().has_value()) break;
    APPARCH_CHECK(client.value().receive_packet(*ctrl.value(), 5040 + k).ok());
  }
  APPARCH_CHECK(client.value().peer_max_data() >= 300U);
  auto tails = client.value().retransmit(5050);
  APPARCH_CHECK(tails.ok());
  APPARCH_CHECK_EQ(client.value().flow_stats().pending_stream_bytes,
                   std::uint64_t(0U));
  for (const auto& p : tails.value()) {
    APPARCH_CHECK(server.value().receive_packet(p, 5060).ok());
  }
  std::string s0_tail;
  std::string s4_tail;
  for (int i = 0; i < 4; ++i) {
    auto a = server.value().read_stream(0U);
    if (a.ok()) s0_tail.append(a.value().data);
    auto b = server.value().read_stream(4U);
    if (b.ok()) s4_tail.append(b.value().data);
  }
  APPARCH_CHECK_EQ(s0_tail, std::string(50, 'a'));
  APPARCH_CHECK_EQ(s4_tail, std::string(30, 'c'));

  // Inbound STREAM frame exceeding the advertised per-stream window is rejected.
  QuicFrame over;
  over.type = static_cast<std::uint64_t>(QuicFrameType::kStream) |
              kQuicStreamBitOff | kQuicStreamBitLen;
  over.stream_id = 8U;
  over.offset = 99U;
  over.data = std::string(5, 'z');  // end offset 104 > initial 100
  auto payload = quic_encode_frame(over);
  APPARCH_CHECK(payload.ok());
  QuicHeader hdr;
  hdr.long_header = false;
  hdr.dcid = "server-scid";
  hdr.packet_number = 77U;
  auto enc = quic_encode_header(hdr, 1U, payload.value().size());
  auto bad_pkt = quic_protect_packet(c2s, false, enc.value().bytes,
                                     enc.value().pn_offset, 1U, 77U, payload.value());
  APPARCH_CHECK(bad_pkt.ok());
  APPARCH_CHECK(!server.value().receive_packet(bad_pkt.value(), 3000).ok());
}

APPARCH_TEST_CASE("QUIC Key Update rotates keys, syncs peer and gates rapid updates") {
  const QuicKeys c2s = make_keys(0x11U);
  const QuicKeys s2c = make_keys(0x91U);
  auto client_r = QuicConnection::create(make_peer_options(true, c2s, s2c));
  auto server_r = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();

  // Cannot initiate before enable_key_updates().
  auto before = client.initiate_key_update(100);
  APPARCH_CHECK(!before.ok());
  APPARCH_CHECK(before.error().code ==
                static_cast<std::uint32_t>(
                    apparch::foundation::ErrorCode::kNotConfigured));

  std::string wsec(32, '\0');
  std::string rsec(32, '\0');
  for (std::size_t i = 0; i < 32; ++i) {
    wsec[i] = static_cast<char>(0x30U + i);
    rsec[i] = static_cast<char>(0xa0U + (i % 64U));
  }
  APPARCH_CHECK(client.enable_key_updates(wsec, rsec).ok());
  APPARCH_CHECK(server.enable_key_updates(rsec, wsec).ok());
  APPARCH_CHECK(client.key_updates_enabled() && server.key_updates_enabled());
  APPARCH_CHECK(!client.key_phase() && !server.key_phase());
  APPARCH_CHECK_EQ(client.key_update_count(), std::uint64_t(0U));

  // Helper: exchange ACK/control/retransmit packets until quiescent.
  auto pump = [&](std::vector<std::string> c2s_q, std::vector<std::string> s2c_q,
                  std::int64_t& now) {
    for (int round = 0; round < 40; ++round) {
      now += 2;
      std::vector<std::string> next_c2s;
      std::vector<std::string> next_s2c;
      for (const auto& p : s2c_q) {
        auto r = client.receive_packet(p, now);
        APPARCH_CHECK(r.ok());
      }
      for (const auto& p : c2s_q) {
        auto r = server.receive_packet(p, now);
        APPARCH_CHECK(r.ok());
      }
      auto ca = client.take_ack();
      if (ca.ok() && ca.value().has_value()) next_c2s.push_back(*ca.value());
      auto sa = server.take_ack();
      if (sa.ok() && sa.value().has_value()) next_s2c.push_back(*sa.value());
      auto cr = client.retransmit(now);
      if (cr.ok()) {
        for (auto& p : cr.value()) next_c2s.push_back(std::move(p));
      }
      auto sr = server.retransmit(now);
      if (sr.ok()) {
        for (auto& p : sr.value()) next_s2c.push_back(std::move(p));
      }
      c2s_q = std::move(next_c2s);
      s2c_q = std::move(next_s2c);
      if (c2s_q.empty() && s2c_q.empty() && !client.key_update_pending() &&
          !server.key_update_pending()) {
        return;
      }
    }
  };

  // Hold back a phase-0 packet (in-flight straggler) across the first flip.
  auto straggler = client.send_stream(4U, "inflight-old-phase", false, 190);
  APPARCH_CHECK(straggler.ok());
  if (!straggler.ok()) return;

  std::int64_t now = 200;
  auto ku1 = client.initiate_key_update(now);
  APPARCH_CHECK(ku1.ok());
  if (!ku1.ok()) return;
  APPARCH_CHECK(client.key_phase());
  APPARCH_CHECK(client.key_update_pending());

  // Consecutive update without ACK confirmation is rejected.
  auto too_soon = client.initiate_key_update(now + 1);
  APPARCH_CHECK(!too_soon.ok());
  APPARCH_CHECK(too_soon.error().code ==
                static_cast<std::uint32_t>(
                    apparch::foundation::ErrorCode::kInvalidState));

  // Deliver the update PING alone first so the peer flips before seeing the
  // delayed phase-0 straggler.
  APPARCH_CHECK(server.receive_packet(ku1.value().front(), now + 2).ok());
  APPARCH_CHECK(server.key_phase());
  APPARCH_CHECK_EQ(server.key_update_count(), std::uint64_t(1U));

  // Delayed phase-0 packet protected with the previous generation still
  // decrypts on the server without rolling its phase back.
  for (const auto& p : straggler.value()) {
    APPARCH_CHECK(server.receive_packet(p, now + 3).ok());
  }
  auto sr_early = server.read_stream(4U);
  APPARCH_CHECK(sr_early.ok());
  if (sr_early.ok()) APPARCH_CHECK_EQ(sr_early.value().data, std::string("inflight-old-phase"));
  APPARCH_CHECK(server.key_phase());

  auto ack1 = server.take_ack();
  APPARCH_CHECK(ack1.ok() && ack1.value().has_value());
  std::vector<std::string> s2c_q;
  if (ack1.ok() && ack1.value().has_value()) s2c_q.push_back(std::move(*ack1.value()));
  pump({}, std::move(s2c_q), now);
  APPARCH_CHECK(!client.key_update_pending());
  APPARCH_CHECK_EQ(client.key_phase(), server.key_phase());

  // Second client-initiated update now that the first is confirmed.
  auto ku2 = client.initiate_key_update(now + 5);
  APPARCH_CHECK(ku2.ok());
  if (ku2.ok()) pump(std::move(ku2).take(), {}, now);
  APPARCH_CHECK(!client.key_phase());  // second flip returns to phase 0
  APPARCH_CHECK_EQ(client.key_phase(), server.key_phase());
  APPARCH_CHECK(!client.key_update_pending());
  APPARCH_CHECK(client.key_update_count() >= 2U);
  APPARCH_CHECK(server.key_update_count() >= 2U);

  // Post-update stream data both ways works on the converged generation.
  const std::string msg_c = std::string(5000U, 'q');
  auto sc = client.send_stream(0U, msg_c, false, now + 10);
  APPARCH_CHECK(sc.ok());
  if (sc.ok()) {
    std::vector<std::string> c2s_q = std::move(sc).take();
    for (const auto& p : c2s_q) APPARCH_CHECK(server.receive_packet(p, now + 12).ok());
    pump(std::move(c2s_q), {}, now);
  }
  std::string got_c;
  for (int i = 0; i < 4; ++i) {
    auto r = server.read_stream(0U);
    if (r.ok()) got_c.append(r.value().data);
  }
  APPARCH_CHECK_EQ(got_c, msg_c);

  // Server-initiated key update is the 3rd flip overall -> odd phase 1 on both.
  auto s_ku = server.initiate_key_update(now + 20);
  APPARCH_CHECK(s_ku.ok());
  if (s_ku.ok()) pump({}, std::move(s_ku).take(), now);
  APPARCH_CHECK(server.key_phase());
  APPARCH_CHECK_EQ(server.key_phase(), client.key_phase());
  APPARCH_CHECK_EQ(server.key_update_count(), std::uint64_t(3U));
  APPARCH_CHECK_EQ(client.key_update_count(), std::uint64_t(3U));
  APPARCH_CHECK(!server.key_update_pending());
}

APPARCH_TEST_CASE("QUIC Retry packet codec and RFC 9001 A.4 integrity vector") {
  const std::string odcid = unhex("8394c8f03e515708");
  const std::string retry_packet = unhex(
      "ff000000010008f067a5502a4262b574"
      "6f6b656e04a265ba2eff4d829058fb3f"
      "0f2496ba");
  auto decoded = quic_decode_retry_packet(retry_packet);
  APPARCH_CHECK(decoded.ok());
  if (!decoded.ok()) return;
  APPARCH_CHECK_EQ(decoded.value().version, std::uint32_t(kQuicVersion1));
  APPARCH_CHECK(decoded.value().dcid.empty());
  APPARCH_CHECK_EQ(hex(decoded.value().scid), std::string("f067a5502a4262b5"));
  APPARCH_CHECK_EQ(decoded.value().token, std::string("token"));
  APPARCH_CHECK_EQ(hex(decoded.value().integrity_tag),
                   std::string("04a265ba2eff4d829058fb3f0f2496ba"));

  const std::string without_tag =
      retry_packet.substr(0U, retry_packet.size() - 16U);
  auto tag = quic_retry_integrity_tag(odcid, without_tag);
  APPARCH_CHECK(tag.ok());
  if (tag.ok()) {
    APPARCH_CHECK_EQ(hex(tag.value()),
                     std::string("04a265ba2eff4d829058fb3f0f2496ba"));
  }
  auto verified = quic_verify_retry_integrity_tag(odcid, retry_packet);
  APPARCH_CHECK(verified.ok() && verified.value());
  std::string tampered = retry_packet;
  tampered[tampered.size() - 1U] =
      static_cast<char>(tampered.back() ^ 0x01);
  auto bad_tag = quic_verify_retry_integrity_tag(odcid, tampered);
  APPARCH_CHECK(bad_tag.ok() && !bad_tag.value());
  auto wrong_odcid =
      quic_verify_retry_integrity_tag(unhex("0000000000000000"), retry_packet);
  APPARCH_CHECK(wrong_odcid.ok() && !wrong_odcid.value());

  auto enc = quic_encode_retry_packet(odcid, "client-scid", "server-retry",
                                      "tok-12345678");
  APPARCH_CHECK(enc.ok());
  if (!enc.ok()) return;
  auto dec2 = quic_decode_retry_packet(enc.value());
  APPARCH_CHECK(dec2.ok());
  if (!dec2.ok()) return;
  APPARCH_CHECK_EQ(dec2.value().dcid, std::string("client-scid"));
  APPARCH_CHECK_EQ(dec2.value().scid, std::string("server-retry"));
  APPARCH_CHECK_EQ(dec2.value().token, std::string("tok-12345678"));
  auto enc_verified = quic_verify_retry_integrity_tag(odcid, enc.value());
  APPARCH_CHECK(enc_verified.ok() && enc_verified.value());

  // Server Retry SCID must differ from ODCID; CIDs capped at 20 bytes.
  APPARCH_CHECK(!quic_encode_retry_packet(odcid, "c", odcid, "tok").ok());
  APPARCH_CHECK(
      !quic_encode_retry_packet(odcid, "c", std::string(21, 's'), "tok").ok());
  APPARCH_CHECK(!quic_decode_retry_packet("short").ok());
  // Retry has no packet number, so pn_offset resolution must reject it.
  APPARCH_CHECK(!quic_packet_pn_offset(enc.value(), 0U).ok());
}

APPARCH_TEST_CASE("QUIC Version Negotiation packet codec roundtrip and validation") {
  auto enc = quic_encode_version_negotiation("client-scid", "server-scid",
                                             {0x6b3343cfU, kQuicVersion1});
  APPARCH_CHECK(enc.ok());
  if (!enc.ok()) return;
  const std::string& bytes = enc.value();
  APPARCH_CHECK_EQ(static_cast<unsigned char>(bytes[0]), 0xC0U);
  APPARCH_CHECK_EQ(static_cast<unsigned char>(bytes[1]), 0U);
  APPARCH_CHECK_EQ(static_cast<unsigned char>(bytes[4]), 0U);
  auto dec = quic_decode_version_negotiation(bytes);
  APPARCH_CHECK(dec.ok());
  if (!dec.ok()) return;
  APPARCH_CHECK_EQ(dec.value().dcid, std::string("client-scid"));
  APPARCH_CHECK_EQ(dec.value().scid, std::string("server-scid"));
  APPARCH_CHECK_EQ(dec.value().versions.size(), std::size_t(2U));
  if (dec.value().versions.size() == 2U) {
    APPARCH_CHECK_EQ(dec.value().versions[0], 0x6b3343cfU);
    APPARCH_CHECK_EQ(dec.value().versions[1], kQuicVersion1);
  }

  APPARCH_CHECK(
      !quic_encode_version_negotiation(std::string(21, 'd'), "s", {kQuicVersion1}).ok());
  APPARCH_CHECK(!quic_decode_version_negotiation("").ok());
  std::string not_vn = bytes;
  not_vn[4] = 1;
  APPARCH_CHECK(!quic_decode_version_negotiation(not_vn).ok());
  std::string short_hdr(8, '\0');
  short_hdr[0] = 0x40;
  APPARCH_CHECK(!quic_decode_version_negotiation(short_hdr).ok());
  std::string truncated = bytes;
  truncated.push_back('x');
  APPARCH_CHECK(!quic_decode_version_negotiation(truncated).ok());
}

APPARCH_TEST_CASE("QUIC 1-RTT CRYPTO stream and 0-RTT stream/packet-number seeding") {
  const QuicKeys c2s = make_keys(0x11U);
  const QuicKeys s2c = make_keys(0x91U);
  auto client_r = QuicConnection::create(make_peer_options(true, c2s, s2c));
  auto server_r = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(client_r.ok() && server_r.ok());
  if (!client_r.ok() || !server_r.ok()) return;
  auto client = std::move(client_r).take();
  auto server = std::move(server_r).take();

  // take_crypto() is empty until CRYPTO bytes arrive.
  auto none = server.take_crypto();
  APPARCH_CHECK(none.ok() && none.value().empty());

  // Out-of-order 1-RTT CRYPTO reassembly: second chunk arrives first.
  auto c1 = client.send_crypto("abc");
  auto c2 = client.send_crypto("def");
  APPARCH_CHECK(c1.ok() && c2.ok());
  if (!c1.ok() || !c2.ok()) return;
  APPARCH_CHECK_EQ(c1.value().size(), std::size_t(1U));
  APPARCH_CHECK_EQ(c2.value().size(), std::size_t(1U));
  APPARCH_CHECK(server.receive_packet(c2.value().front(), 100).ok());
  auto early = server.take_crypto();
  APPARCH_CHECK(early.ok() && early.value().empty());
  APPARCH_CHECK(server.receive_packet(c1.value().front(), 105).ok());
  auto assembled = server.take_crypto();
  APPARCH_CHECK(assembled.ok());
  if (assembled.ok()) APPARCH_CHECK_EQ(assembled.value(), std::string("abcdef"));
  auto drained = server.take_crypto();
  APPARCH_CHECK(drained.ok() && drained.value().empty());

  // Unacknowledged CRYPTO frames are retransmitted on PTO.
  auto retrans_src = client.send_crypto("retry-crypto", 1500);
  APPARCH_CHECK(retrans_src.ok());
  if (!retrans_src.ok()) return;
  const std::int64_t pto_wait = client.congestion_stats().pto_ms;
  APPARCH_CHECK(pto_wait > 0);
  auto too_soon = client.retransmit(1500 + pto_wait - 1);
  APPARCH_CHECK(too_soon.ok() && too_soon.value().empty());
  auto pto = client.retransmit(1500 + pto_wait);
  APPARCH_CHECK(pto.ok());
  if (pto.ok()) {
    APPARCH_CHECK(!pto.value().empty());
    for (const auto& pkt : pto.value()) {
      auto r = server.receive_packet(pkt, 1500 + pto_wait + 5);
      APPARCH_CHECK(r.ok());
    }
  }
  auto got_retry = server.take_crypto();
  APPARCH_CHECK(got_retry.ok());
  if (got_retry.ok()) APPARCH_CHECK_EQ(got_retry.value(), std::string("retry-crypto"));

  // Received 0-RTT packet numbers are acknowledged in 1-RTT ACKs (shared PN space).
  server.note_early_packet_number(0U);
  server.note_early_packet_number(1U);
  auto ack = server.take_ack();
  APPARCH_CHECK(ack.ok() && ack.value().has_value());
  if (ack.ok() && ack.value().has_value()) {
    auto dec = quic_unprotect(s2c, *ack.value(), std::string("client-scid").size(), 0U);
    APPARCH_CHECK(dec.ok());
    if (dec.ok()) {
      auto frames = quic_decode_frames(dec.value().payload);
      APPARCH_CHECK(frames.ok());
      bool saw_early0 = false;
      bool saw_early1 = false;
      if (frames.ok()) {
        for (const auto& f : frames.value()) {
          if (f.type == static_cast<std::uint64_t>(QuicFrameType::kAck)) {
            for (const auto& range : f.ack_ranges) {
              const std::uint64_t low =
                  range.largest >= range.ack_range_length
                      ? range.largest - range.ack_range_length
                      : 0U;
              if (low == 0U) saw_early0 = true;
              if (low <= 1U && range.largest >= 1U) saw_early1 = true;
            }
          }
        }
      }
      APPARCH_CHECK(saw_early0);
      APPARCH_CHECK(saw_early1);
    }
  }

  // Client 1-RTT connection can start its packet number space after 0-RTT.
  QuicConnectionOptions co = make_peer_options(true, c2s, s2c);
  co.initial_packet_number = 3U;
  auto c3_r = QuicConnection::create(co);
  APPARCH_CHECK(c3_r.ok());
  if (!c3_r.ok()) return;
  auto c3 = std::move(c3_r).take();
  APPARCH_CHECK_EQ(c3.next_packet_number(), std::uint64_t(3U));
  // Early stream data seeding: server receives early bytes on stream 0 and the
  // client continues TX after the early offset.
  auto seeded = server.seed_stream_rx(0U, 0U, "early-", false);
  APPARCH_CHECK(seeded.ok());
  c3.seed_stream_tx_offset(0U, 6U);
  auto more = c3.send_stream(0U, "tail", true, 2100);
  APPARCH_CHECK(more.ok());
  if (more.ok()) {
    for (const auto& pkt : more.value()) {
      auto r = server.receive_packet(pkt, 2110);
      APPARCH_CHECK(r.ok());
    }
  }
  std::string got_stream;
  for (int i = 0; i < 4; ++i) {
    auto rd = server.read_stream(0U);
    if (rd.ok()) got_stream.append(rd.value().data);
  }
  APPARCH_CHECK_EQ(got_stream, std::string("early-tail"));

  // seed_stream_rx enforces the advertised per-stream receive limit.
  QuicConnectionOptions small = make_peer_options(false, c2s, s2c);
  small.max_stream_data = 4U;
  small.max_stream_data_bidi_local = 0U;
  small.max_stream_data_bidi_remote = 0U;
  small.max_stream_data_uni = 0U;
  auto ssmall_r = QuicConnection::create(small);
  APPARCH_CHECK(ssmall_r.ok());
  if (ssmall_r.ok()) {
    auto ssmall = std::move(ssmall_r).take();
    APPARCH_CHECK(!ssmall.seed_stream_rx(0U, 0U, "12345", false).ok());
  }
}

APPARCH_TEST_CASE("QUIC ACK_ECN frame codec roundtrip") {
  QuicFrame ack;
  ack.type = static_cast<std::uint64_t>(QuicFrameType::kAckEcn);
  ack.largest_ack = 42U;
  ack.ack_delay = 7U;
  ack.ack_ranges = {{42U, 0U, 2U}, {38U, 1U, 1U}};
  ack.ecn_ect0 = 11U;
  ack.ecn_ect1 = 3U;
  ack.ecn_ce = 5U;
  auto encoded = quic_encode_frame(ack);
  APPARCH_CHECK(encoded.ok());
  if (!encoded.ok()) return;
  auto decoded = quic_decode_frames(encoded.value());
  APPARCH_CHECK(decoded.ok());
  if (!decoded.ok()) return;
  APPARCH_CHECK_EQ(decoded.value().size(), std::size_t(1U));
  const auto& got = decoded.value().front();
  APPARCH_CHECK_EQ(got.type, ack.type);
  APPARCH_CHECK_EQ(got.largest_ack, 42U);
  APPARCH_CHECK_EQ(got.ack_delay, 7U);
  APPARCH_CHECK_EQ(got.ack_ranges.size(), std::size_t(2U));
  APPARCH_CHECK_EQ(got.ecn_ect0, 11U);
  APPARCH_CHECK_EQ(got.ecn_ect1, 3U);
  APPARCH_CHECK_EQ(got.ecn_ce, 5U);

  // Truncated ECN counts are rejected.
  APPARCH_CHECK(!quic_decode_frames(std::string_view(encoded.value()).substr(
                                        0U, encoded.value().size() - 1U))
                     .ok());
}

APPARCH_TEST_CASE("QUIC ECN reporting, validation and CE congestion response") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  QuicConnectionOptions co = make_peer_options(true, c2s, s2c);
  QuicConnectionOptions so = make_peer_options(false, c2s, s2c);
  co.ecn_enabled = true;
  so.ecn_enabled = true;
  auto cr = QuicConnection::create(co);
  auto sr = QuicConnection::create(so);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();
  APPARCH_CHECK(client.ecn_active());
  APPARCH_CHECK_EQ(client.outgoing_ecn_codepoint(), QuicEcnCodepoint::kEct0);

  auto p0 = client.send_stream(0U, "ecn-first", false, 1000);
  auto p1 = client.send_stream(0U, "ecn-second", true, 1010);
  APPARCH_CHECK(p0.ok() && p1.ok());
  if (!p0.ok() || !p1.ok()) return;
  APPARCH_CHECK_EQ(p0.value().size(), 1U);
  APPARCH_CHECK_EQ(p1.value().size(), 1U);
  APPARCH_CHECK(server.receive_packet(p0.value().front(), 1005,
                                      QuicEcnCodepoint::kEct0)
                    .ok());
  APPARCH_CHECK(server.receive_packet(p1.value().front(), 1015,
                                      QuicEcnCodepoint::kCe)
                    .ok());
  QuicEcnStats rx = server.ecn_stats();
  APPARCH_CHECK_EQ(rx.ect0_received, std::uint64_t(1U));
  APPARCH_CHECK_EQ(rx.ce_received, std::uint64_t(1U));

  auto ack = server.take_ack();
  APPARCH_CHECK(ack.ok() && ack.value().has_value());
  if (!ack.ok() || !ack.value().has_value()) return;
  const std::string ack_pkt = *ack.value();
  auto unprotected = quic_unprotect(s2c, ack_pkt, client.current_dcid().size(),
                                    0U);
  APPARCH_CHECK(unprotected.ok());
  if (!unprotected.ok()) return;
  auto frames = quic_decode_frames(unprotected.value().payload);
  APPARCH_CHECK(frames.ok());
  if (!frames.ok()) return;
  bool saw_ecn_ack = false;
  for (const auto& f : frames.value()) {
    if (f.type == static_cast<std::uint64_t>(QuicFrameType::kAckEcn)) {
      saw_ecn_ack = true;
      APPARCH_CHECK_EQ(f.ecn_ect0, std::uint64_t(1U));
      APPARCH_CHECK_EQ(f.ecn_ect1, std::uint64_t(0U));
      APPARCH_CHECK_EQ(f.ecn_ce, std::uint64_t(1U));
    }
  }
  APPARCH_CHECK(saw_ecn_ack);
  APPARCH_CHECK(client.receive_packet(ack_pkt, 1020).ok());
  QuicEcnStats tx = client.ecn_stats();
  APPARCH_CHECK_EQ(tx.ce_acked, std::uint64_t(1U));
  APPARCH_CHECK_EQ(tx.ecn_congestion_events, std::uint64_t(1U));
  APPARCH_CHECK_EQ(client.congestion_stats().congestion_events,
                   std::uint64_t(1U));

  // A second CE report within one RTT does not cause another reduction.
  QuicFrame second;
  second.type = static_cast<std::uint64_t>(QuicFrameType::kAckEcn);
  second.largest_ack = 1U;
  second.ack_ranges = {{1U, 0U, 1U}};
  second.ecn_ect0 = 1U;
  second.ecn_ce = 2U;
  auto second_pkt = quic_protect(s2c, [&] {
    QuicHeader h;
    h.long_header = false;
    h.dcid = std::string("client-scid");
    h.packet_number = 9U;
    return h;
  }(), 2U, quic_encode_frame(second).value());
  APPARCH_CHECK(second_pkt.ok());
  if (second_pkt.ok()) {
    APPARCH_CHECK(client.receive_packet(second_pkt.value(), 1030).ok());
    APPARCH_CHECK_EQ(client.ecn_stats().ecn_congestion_events,
                     std::uint64_t(1U));
    // After one PTO the next CE report triggers a new congestion event.
    QuicFrame third = second;
    third.largest_ack = 2U;
    third.ack_ranges = {{2U, 0U, 2U}};
    third.ecn_ce = 3U;
    auto third_pkt = quic_protect(s2c, [&] {
      QuicHeader h;
      h.long_header = false;
      h.dcid = std::string("client-scid");
      h.packet_number = 10U;
      return h;
    }(), 2U, quic_encode_frame(third).value());
    APPARCH_CHECK(third_pkt.ok());
    if (third_pkt.ok()) {
      APPARCH_CHECK(client.receive_packet(third_pkt.value(), 1700).ok());
      APPARCH_CHECK_EQ(client.ecn_stats().ecn_congestion_events,
                       std::uint64_t(2U));
    }
  }
}

APPARCH_TEST_CASE("QUIC ECN validation disables ECN on missing ACK_ECN counts") {
  const QuicKeys c2s = make_keys(2);
  const QuicKeys s2c = make_keys(41);
  QuicConnectionOptions co = make_peer_options(true, c2s, s2c);
  QuicConnectionOptions so = make_peer_options(false, c2s, s2c);
  co.ecn_enabled = true;
  so.ecn_enabled = false;  // peer does not report ECN counts
  auto cr = QuicConnection::create(co);
  auto sr = QuicConnection::create(so);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();
  auto sent = client.send_stream(0U, "probe", true, 2000);
  APPARCH_CHECK(sent.ok());
  if (!sent.ok()) return;
  APPARCH_CHECK(server.receive_packet(sent.value().front(), 2005,
                                      QuicEcnCodepoint::kEct0)
                    .ok());
  auto plain_ack = server.take_ack();
  APPARCH_CHECK(plain_ack.ok() && plain_ack.value().has_value());
  if (!plain_ack.ok() || !plain_ack.value().has_value()) return;
  auto frames = quic_decode_frames(
      quic_unprotect(s2c, *plain_ack.value(), client.current_dcid().size(), 0U)
          .value()
          .payload);
  APPARCH_CHECK(frames.ok());
  if (frames.ok()) {
    APPARCH_CHECK_EQ(frames.value().front().type,
                     static_cast<std::uint64_t>(QuicFrameType::kAck));
  }
  APPARCH_CHECK(client.receive_packet(*plain_ack.value(), 2010).ok());
  APPARCH_CHECK(!client.ecn_active());
  APPARCH_CHECK_EQ(client.outgoing_ecn_codepoint(), QuicEcnCodepoint::kNotEct);

  // Insufficient ECN count deltas also disable ECN.
  QuicConnectionOptions co2 = co;
  auto cr2 = QuicConnection::create(co2);
  APPARCH_CHECK(cr2.ok());
  if (!cr2.ok()) return;
  auto client2 = std::move(cr2).take();
  auto sent2 = client2.send_stream(0U, "probe2", true, 3000);
  APPARCH_CHECK(sent2.ok());
  QuicFrame bad;
  bad.type = static_cast<std::uint64_t>(QuicFrameType::kAckEcn);
  bad.largest_ack = 0U;
  bad.ack_ranges = {{0U, 0U, 0U}};
  bad.ecn_ect0 = 0U;
  bad.ecn_ect1 = 0U;
  bad.ecn_ce = 0U;
  auto encoded = quic_encode_frame(bad);
  APPARCH_CHECK(encoded.ok());
  auto bad_pkt = quic_protect(s2c, [&] {
    QuicHeader h;
    h.long_header = false;
    h.dcid = client2.current_dcid();
    h.packet_number = 1U;
    return h;
  }(), 1U, encoded.value());
  APPARCH_CHECK(bad_pkt.ok());
  if (bad_pkt.ok()) {
    APPARCH_CHECK(client2.receive_packet(bad_pkt.value(), 3010).ok());
    APPARCH_CHECK(!client2.ecn_active());
  }
}

APPARCH_TEST_CASE("QUIC RFC 9000 send-side packet coalescing and splitting") {
  const QuicKeys keys = make_keys(7);
  const std::string dcid(8, 'D');
  auto make_long = [&](QuicLongPacketType type, std::uint64_t pn,
                       std::string_view payload) {
    QuicHeader h;
    h.long_header = true;
    h.long_type = type;
    h.dcid = dcid;
    h.scid = dcid;
    h.packet_number = pn;
    return quic_protect(keys, h, 1U, payload);
  };
  auto initial = make_long(QuicLongPacketType::kInitial, 0U, "initial-frame");
  auto zero_rtt = make_long(QuicLongPacketType::kZeroRtt, 1U, "zero-rtt-frame");
  auto handshake = make_long(QuicLongPacketType::kHandshake, 2U, "hs-frame");
  QuicHeader short_hdr;
  short_hdr.long_header = false;
  short_hdr.dcid = dcid;
  short_hdr.packet_number = 3U;
  auto one_rtt = quic_protect(keys, short_hdr, 1U, "one-rtt-frame");
  APPARCH_CHECK(initial.ok() && zero_rtt.ok() && handshake.ok() &&
                one_rtt.ok());
  if (!initial.ok() || !zero_rtt.ok() || !handshake.ok() || !one_rtt.ok()) {
    return;
  }

  std::vector<std::string> packets{initial.value(), zero_rtt.value(),
                                   handshake.value(), one_rtt.value()};
  auto merged = quic_coalesce_datagrams(packets, 1200U);
  APPARCH_CHECK(merged.ok());
  if (!merged.ok()) return;
  // Three long-header packets coalesce into one datagram; the short-header
  // packet must terminate its own datagram (RFC 9000 section 12.2).
  APPARCH_CHECK_EQ(merged.value().size(), std::size_t(2U));
  auto split0 = quic_split_coalesced_datagram(merged.value()[0], 0U);
  APPARCH_CHECK(split0.ok());
  if (split0.ok()) {
    APPARCH_CHECK_EQ(split0.value().size(), std::size_t(3U));
    APPARCH_CHECK_EQ(split0.value()[0], initial.value());
    APPARCH_CHECK_EQ(split0.value()[1], zero_rtt.value());
    APPARCH_CHECK_EQ(split0.value()[2], handshake.value());
  }
  auto split1 = quic_split_coalesced_datagram(merged.value()[1], 0U);
  APPARCH_CHECK(split1.ok());
  if (split1.ok()) {
    APPARCH_CHECK_EQ(split1.value().size(), std::size_t(1U));
    APPARCH_CHECK_EQ(split1.value()[0], one_rtt.value());
  }

  // Oversized datagrams split on a packet boundary.
  auto tight = quic_coalesce_datagrams(
      packets, initial.value().size() + zero_rtt.value().size());
  APPARCH_CHECK(tight.ok());
  if (tight.ok()) {
    APPARCH_CHECK(tight.value().size() >= 3U);
    for (const auto& d : tight.value()) {
      APPARCH_CHECK(d.size() <=
                    initial.value().size() + zero_rtt.value().size());
    }
  }

  // Retry and Version Negotiation packets cannot be followed by another
  // packet; different DCIDs are never coalesced into one datagram.
  auto retry = quic_encode_retry_packet(dcid, dcid, std::string(8, 'R'),
                                        "retry-token");
  auto vn = quic_encode_version_negotiation(dcid, dcid, {kQuicVersion1});
  APPARCH_CHECK(retry.ok() && vn.ok());
  if (retry.ok() && vn.ok()) {
    auto with_terminators =
        quic_coalesce_datagrams({initial.value(), retry.value(), vn.value(),
                                 handshake.value()},
                                2400U);
    APPARCH_CHECK(with_terminators.ok());
    if (with_terminators.ok()) {
      APPARCH_CHECK_EQ(with_terminators.value().size(), std::size_t(4U));
      APPARCH_CHECK_EQ(with_terminators.value()[0], initial.value());
      APPARCH_CHECK_EQ(with_terminators.value()[1], retry.value());
      APPARCH_CHECK_EQ(with_terminators.value()[2], vn.value());
      APPARCH_CHECK_EQ(with_terminators.value()[3], handshake.value());
    }
  }
  QuicHeader other_hdr;
  other_hdr.long_header = true;
  other_hdr.long_type = QuicLongPacketType::kInitial;
  other_hdr.dcid = std::string(8, 'X');
  other_hdr.scid = std::string(8, 'X');
  other_hdr.packet_number = 4U;
  auto other = quic_protect(keys, other_hdr, 1U, "other-frame");
  APPARCH_CHECK(other.ok());
  if (other.ok()) {
    auto mixed =
        quic_coalesce_datagrams({initial.value(), other.value()}, 2400U);
    APPARCH_CHECK(mixed.ok());
    if (mixed.ok()) APPARCH_CHECK_EQ(mixed.value().size(), std::size_t(2U));
  }

  // Trailing garbage after a coalesced long-header packet is rejected.
  APPARCH_CHECK(!quic_split_coalesced_datagram(initial.value() + "junk", 0U)
                     .ok());
}

APPARCH_TEST_CASE(
    "QUIC NEW_/RETIRE_CONNECTION_ID loss recovery and PATH_CHALLENGE retransmission") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client = QuicConnection::create(make_peer_options(true, c2s, s2c));
  auto server = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(client.ok() && server.ok());
  if (!client.ok() || !server.ok()) return;
  const std::int64_t pto = client.value().congestion_stats().pto_ms;
  APPARCH_CHECK(pto > 0);
  const std::size_t spare_dcid_len = std::string("srv-cid-reliable-1").size();

  // Server issues seq 1; the packet carrying NEW_CONNECTION_ID is lost.
  auto issued = server.value().issue_connection_id(
      "srv-cid-reliable-1", std::string(16U, 'r'), 0U, 1000);
  APPARCH_CHECK(issued.ok());
  APPARCH_CHECK_EQ(server.value().pending_cid_frames(), std::size_t(1U));
  auto early = server.value().retransmit(1000 + pto - 1);
  APPARCH_CHECK(early.ok());
  APPARCH_CHECK(early.value().empty());
  auto resend = server.value().retransmit(1000 + pto);
  APPARCH_CHECK(resend.ok());
  APPARCH_CHECK_EQ(resend.value().size(), 1U);
  if (!resend.ok() || resend.value().empty()) return;
  auto dec = quic_unprotect(s2c, resend.value().front(), 11U, 0U);
  APPARCH_CHECK(dec.ok());
  if (!dec.ok()) return;
  auto frames = quic_decode_frames(dec.value().payload);
  APPARCH_CHECK(frames.ok());
  APPARCH_CHECK_EQ(frames.value().size(), 1U);
  APPARCH_CHECK_EQ(frames.value().front().type,
                   static_cast<std::uint64_t>(QuicFrameType::kNewConnectionId));
  APPARCH_CHECK_EQ(frames.value().front().sequence_number, 1U);
  APPARCH_CHECK_EQ(frames.value().front().data,
                   std::string("srv-cid-reliable-1"));
  APPARCH_CHECK_EQ(frames.value().front().reset_token, std::string(16U, 'r'));

  // The recovered frame is idempotent at the client and provides a new DCID.
  APPARCH_CHECK(client.value().receive_packet(resend.value().front(), 1010).ok());
  bool has_spare = false;
  for (const auto& id : client.value().peer_connection_ids()) {
    if (id == "srv-cid-reliable-1") has_spare = true;
  }
  APPARCH_CHECK(has_spare);

  // ACK of the retransmitted packet stops NEW_CONNECTION_ID retransmission.
  auto ack_to_server = client.value().take_ack();
  APPARCH_CHECK(ack_to_server.ok());
  APPARCH_CHECK(ack_to_server.value().has_value());
  APPARCH_CHECK(server.value()
                    .receive_packet(ack_to_server.value().value(), 1020)
                    .ok());
  APPARCH_CHECK_EQ(server.value().pending_cid_frames(), std::size_t(0U));
  auto no_resend = server.value().retransmit(1000 + 2 * pto);
  APPARCH_CHECK(no_resend.ok());
  APPARCH_CHECK(no_resend.value().empty());

  // Client rotates to the spare CID; RETIRE_CONNECTION_ID is lost and
  // recovered on PTO, then stopped once the server ACKs it.
  auto rot = client.value().rotate_peer_dcid();
  APPARCH_CHECK(rot.ok());
  APPARCH_CHECK_EQ(rot.value(), std::string("srv-cid-reliable-1"));
  auto retire = client.value().take_control(1100);
  APPARCH_CHECK(retire.ok());
  APPARCH_CHECK(retire.value().has_value());
  APPARCH_CHECK_EQ(client.value().pending_cid_frames(), std::size_t(1U));
  auto early_retire = client.value().retransmit(1100 + pto - 1);
  APPARCH_CHECK(early_retire.ok());
  APPARCH_CHECK(early_retire.value().empty());
  auto retire_resend = client.value().retransmit(1100 + pto);
  APPARCH_CHECK(retire_resend.ok());
  APPARCH_CHECK_EQ(retire_resend.value().size(), 1U);
  if (!retire_resend.ok() || retire_resend.value().empty()) return;
  auto rdec = quic_unprotect(c2s, retire_resend.value().front(),
                             spare_dcid_len, 0U);
  APPARCH_CHECK(rdec.ok());
  if (!rdec.ok()) return;
  auto rframes = quic_decode_frames(rdec.value().payload);
  APPARCH_CHECK(rframes.ok());
  if (!rframes.ok()) return;
  std::vector<QuicFrame> non_padding;
  for (const auto& f : rframes.value()) {
    if (f.type != static_cast<std::uint64_t>(QuicFrameType::kPadding)) {
      non_padding.push_back(f);
    }
  }
  APPARCH_CHECK_EQ(non_padding.size(), 1U);
  APPARCH_CHECK_EQ(
      non_padding.front().type,
      static_cast<std::uint64_t>(QuicFrameType::kRetireConnectionId));
  APPARCH_CHECK_EQ(non_padding.front().sequence_number, 0U);
  APPARCH_CHECK(server.value()
                    .receive_packet(retire_resend.value().front(), 1110)
                    .ok());
  auto ack_to_client = server.value().take_ack();
  APPARCH_CHECK(ack_to_client.ok());
  APPARCH_CHECK(ack_to_client.value().has_value());
  APPARCH_CHECK(client.value()
                    .receive_packet(ack_to_client.value().value(), 1120)
                    .ok());
  APPARCH_CHECK_EQ(client.value().pending_cid_frames(), std::size_t(0U));

  // Active migration: initial PATH_CHALLENGE and the first PATH_RESPONSE are
  // lost, so the same challenge is re-sent on PTO backoff (RFC 9000 9.4) until
  // a matching PATH_RESPONSE arrives.
  auto mig = client.value().migrate_to("srv-cid-reliable-1", 2000);
  APPARCH_CHECK(mig.ok());
  APPARCH_CHECK_EQ(client.value().path_challenge_retries(), 0);
  auto early_chal = client.value().retransmit(2000 + pto - 1);
  APPARCH_CHECK(early_chal.ok());
  APPARCH_CHECK(early_chal.value().empty());
  auto chal1 = client.value().retransmit(2000 + pto);
  APPARCH_CHECK(chal1.ok());
  APPARCH_CHECK_EQ(chal1.value().size(), 1U);
  APPARCH_CHECK_EQ(client.value().path_challenge_retries(), 1);
  if (!chal1.ok() || chal1.value().empty()) return;
  auto cdec = quic_unprotect(c2s, chal1.value().front(), spare_dcid_len, 0U);
  APPARCH_CHECK(cdec.ok());
  if (!cdec.ok()) return;
  auto cframes = quic_decode_frames(cdec.value().payload);
  APPARCH_CHECK(cframes.ok());
  APPARCH_CHECK_EQ(cframes.value().size(), 1U);
  APPARCH_CHECK_EQ(cframes.value().front().type,
                   static_cast<std::uint64_t>(QuicFrameType::kPathChallenge));
  const std::string challenge = cframes.value().front().data;
  APPARCH_CHECK_EQ(challenge.size(), 8U);
  APPARCH_CHECK(!client.value().path_validated());

  APPARCH_CHECK(server.value().receive_packet(chal1.value().front(), 2010).ok());
  auto resp1 = server.value().take_control(2015);
  APPARCH_CHECK(resp1.ok());
  APPARCH_CHECK(resp1.value().has_value());
  // Drop resp1; the next PTO backoff is 2 * pto.
  auto chal2 = client.value().retransmit(2000 + pto + 2 * pto);
  APPARCH_CHECK(chal2.ok());
  APPARCH_CHECK_EQ(chal2.value().size(), 1U);
  APPARCH_CHECK_EQ(client.value().path_challenge_retries(), 2);
  if (!chal2.ok() || chal2.value().empty()) return;
  auto cdec2 = quic_unprotect(c2s, chal2.value().front(), spare_dcid_len, 0U);
  APPARCH_CHECK(cdec2.ok());
  if (cdec2.ok()) {
    auto cframes2 = quic_decode_frames(cdec2.value().payload);
    APPARCH_CHECK(cframes2.ok());
    APPARCH_CHECK_EQ(cframes2.value().front().data, challenge);
  }
  APPARCH_CHECK(server.value().receive_packet(chal2.value().front(), 2020).ok());
  auto resp2 = server.value().take_control(2025);
  APPARCH_CHECK(resp2.ok());
  APPARCH_CHECK(resp2.value().has_value());
  APPARCH_CHECK(client.value()
                    .receive_packet(resp2.value().value(), 2030)
                    .ok());
  APPARCH_CHECK(client.value().path_validated());
  APPARCH_CHECK_EQ(client.value().path_challenge_retries(), 0);
  auto no_chal = client.value().retransmit(2000 + 8 * pto);
  APPARCH_CHECK(no_chal.ok());
  APPARCH_CHECK(no_chal.value().empty());
}

APPARCH_TEST_CASE("QUIC Stateless Reset codec, detection and response") {
  // Token derivation: HMAC-SHA-256(static_key, connection_id)[0..16).
  const std::string token =
      quic_derive_stateless_reset_token("static-key", "conn-id-1");
  APPARCH_CHECK_EQ(token.size(), std::size_t(16U));
  APPARCH_CHECK_EQ(
      token, unhex(apparch::foundation::hmac_sha256_hex("static-key",
                                                        "conn-id-1")
                       .substr(0, 32)));
  APPARCH_CHECK(token !=
                quic_derive_stateless_reset_token("static-key", "conn-id-2"));
  APPARCH_CHECK(token !=
                quic_derive_stateless_reset_token("other-key", "conn-id-1"));

  // Codec: minimum 21 bytes, short-header form with fixed bit, trailing token.
  auto encoded = quic_encode_stateless_reset(token);
  APPARCH_CHECK(encoded.ok());
  if (!encoded.ok()) return;
  APPARCH_CHECK_EQ(encoded.value().size(), std::size_t(21U));
  APPARCH_CHECK_EQ(static_cast<unsigned char>(encoded.value()[0]) & 0xC0U,
                   std::size_t(0x40U));
  APPARCH_CHECK(quic_is_stateless_reset(encoded.value(), token));
  APPARCH_CHECK(
      !quic_is_stateless_reset(encoded.value(), std::string(16U, 'x')));
  auto longer = quic_encode_stateless_reset(token, 48U);
  APPARCH_CHECK(longer.ok());
  APPARCH_CHECK_EQ(longer.value().size(), std::size_t(48U));
  APPARCH_CHECK(quic_is_stateless_reset(longer.value(), token));
  APPARCH_CHECK(!quic_encode_stateless_reset(token, 20U).ok());
  APPARCH_CHECK(!quic_encode_stateless_reset(std::string(15U, 't')).ok());
  std::string tampered = encoded.value();
  tampered.back() = static_cast<char>(tampered.back() ^ 0x01);
  APPARCH_CHECK(!quic_is_stateless_reset(tampered, token));
  std::string no_fixed = encoded.value();
  no_fixed[0] = 0x00;
  APPARCH_CHECK(!quic_is_stateless_reset(no_fixed, token));
  std::string long_form = encoded.value();
  long_form[0] = static_cast<char>(0xC0U);
  APPARCH_CHECK(!quic_is_stateless_reset(long_form, token));
  APPARCH_CHECK(!quic_is_stateless_reset(std::string(20U, 's'), token));

  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto client_opts = make_peer_options(true, c2s, s2c);
  client_opts.peer_stateless_reset_token = std::string(16U, 'S');
  auto client = QuicConnection::create(client_opts);
  APPARCH_CHECK(client.ok());
  if (!client.ok()) return;
  auto server_opts = make_peer_options(false, c2s, s2c);
  server_opts.stateless_reset_token = std::string(16U, 'R');
  auto server = QuicConnection::create(server_opts);
  APPARCH_CHECK(server.ok());
  if (!server.ok()) return;
  APPARCH_CHECK_EQ(server.value().local_stateless_reset_token(),
                   std::string(16U, 'R'));
  auto bad_opts = make_peer_options(true, c2s, s2c);
  bad_opts.peer_stateless_reset_token = std::string(15U, 'b');
  APPARCH_CHECK(!QuicConnection::create(bad_opts).ok());

  // A mismatching token is just an undecryptable packet (error, still open).
  auto mismatched = quic_encode_stateless_reset(std::string(16U, 'X'), 32U);
  APPARCH_CHECK(mismatched.ok());
  if (mismatched.ok()) {
    APPARCH_CHECK(!client.value().receive_packet(mismatched.value(), 1000).ok());
    APPARCH_CHECK(!client.value().stateless_reset_received());
    APPARCH_CHECK(!client.value().closed());
  }
  // A long-header packet ending in the token is not a Stateless Reset.
  std::string long_with_token(32U, 'L');
  long_with_token[0] = static_cast<char>(0xC0U);
  long_with_token.replace(16U, 16U, std::string(16U, 'S'));
  APPARCH_CHECK(!client.value().receive_packet(long_with_token, 1010).ok());
  APPARCH_CHECK(!client.value().stateless_reset_received());

  // Matching token on an undecryptable short-header packet terminates the
  // connection silently and suppresses any further output.
  auto reset = quic_encode_stateless_reset(std::string(16U, 'S'), 32U);
  APPARCH_CHECK(reset.ok());
  if (!reset.ok()) return;
  auto processed = client.value().receive_packet(reset.value(), 1020);
  APPARCH_CHECK(processed.ok());
  APPARCH_CHECK_EQ(processed.value(), std::size_t(0U));
  APPARCH_CHECK(client.value().stateless_reset_received());
  APPARCH_CHECK(client.value().closed());
  APPARCH_CHECK(!client.value().peer_closed());
  APPARCH_CHECK(!client.value().send_stream(0U, "x", true, 1030).ok());
  auto no_ack = client.value().take_ack();
  APPARCH_CHECK(no_ack.ok());
  APPARCH_CHECK(!no_ack.value().has_value());
  auto no_ctrl = client.value().take_control();
  APPARCH_CHECK(no_ctrl.ok());
  APPARCH_CHECK(!no_ctrl.value().has_value());
  auto no_retx = client.value().retransmit(1030);
  APPARCH_CHECK(no_retx.ok());
  APPARCH_CHECK(no_retx.value().empty());

  // A token learned from NEW_CONNECTION_ID also triggers detection.
  auto client2 = QuicConnection::create(make_peer_options(true, c2s, s2c));
  APPARCH_CHECK(client2.ok());
  if (!client2.ok()) return;
  auto iss = server.value().issue_connection_id(
      "srv-reset-cid", std::string(16U, 'N'), 0U, 1100);
  APPARCH_CHECK(iss.ok());
  if (!iss.ok()) return;
  APPARCH_CHECK(client2.value().receive_packet(iss.value(), 1110).ok());
  auto learned = quic_encode_stateless_reset(std::string(16U, 'N'), 40U);
  APPARCH_CHECK(learned.ok());
  if (learned.ok()) {
    auto r2 = client2.value().receive_packet(learned.value(), 1120);
    APPARCH_CHECK(r2.ok());
    APPARCH_CHECK(client2.value().stateless_reset_received());
  }

  // Sending side: answer a long enough short-header trigger with a smaller
  // reset packet carrying our local token; too-short or long-header triggers
  // produce nothing.
  std::string trigger(40U, 'q');
  trigger[0] = 0x40;
  auto reply = server.value().stateless_reset_for(trigger);
  APPARCH_CHECK(reply.ok());
  APPARCH_CHECK(reply.value().has_value());
  if (reply.ok() && reply.value().has_value()) {
    APPARCH_CHECK_EQ(reply.value()->size(), std::size_t(39U));
    APPARCH_CHECK(
        quic_is_stateless_reset(*reply.value(), std::string(16U, 'R')));
  }
  std::string tiny(21U, 'q');
  tiny[0] = 0x40;
  auto none = server.value().stateless_reset_for(tiny);
  APPARCH_CHECK(none.ok());
  APPARCH_CHECK(!none.value().has_value());
  std::string long_trigger = trigger;
  long_trigger[0] = static_cast<char>(0xC0U);
  auto none2 = server.value().stateless_reset_for(long_trigger);
  APPARCH_CHECK(none2.ok());
  APPARCH_CHECK(!none2.value().has_value());
}

APPARCH_TEST_CASE("QUIC RESET_STREAM / STOP_SENDING abort semantics and final size") {
  const QuicKeys c2s = make_keys(20);
  const QuicKeys s2c = make_keys(40);
  auto cr = QuicConnection::create(make_peer_options(true, c2s, s2c));
  auto sr = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();

  const auto kReset =
      static_cast<std::uint64_t>(QuicFrameType::kResetStream);
  const auto kStop =
      static_cast<std::uint64_t>(QuicFrameType::kStopSending);
  const auto decode_frames = [](const QuicKeys& keys, std::string_view pkt)
      -> apparch::foundation::Result<std::vector<QuicFrame>> {
    auto un = quic_unprotect(keys, pkt, 11U, 0U);
    if (!un.ok()) return un.error();
    auto frames = quic_decode_frames(un.value().payload);
    if (!frames.ok()) return frames.error();
    std::vector<QuicFrame> filtered;
    for (const auto& f : frames.value()) {
      if (f.type != static_cast<std::uint64_t>(QuicFrameType::kPadding)) {
        filtered.push_back(f);
      }
    }
    return apparch::foundation::Result<std::vector<QuicFrame>>(
        std::move(filtered));
  };

  // Client sends a partial STREAM, then aborts its send side with an explicit
  // final size larger than the bytes sent so far.
  auto sent = client.send_stream(0U, "abc", false, 1000);
  APPARCH_CHECK(sent.ok());
  APPARCH_CHECK_EQ(sent.value().size(), 1U);
  APPARCH_CHECK(server.receive_packet(sent.value().front(), 1005).ok());
  auto reset = client.reset_stream(0U, 77U, 8U, 1010);
  APPARCH_CHECK(reset.ok());
  APPARCH_CHECK_EQ(reset.value().size(), 1U);
  APPARCH_CHECK(client.stream_reset_sent(0U));
  APPARCH_CHECK_EQ(client.pending_stream_control_frames(), std::size_t(1U));
  auto rf = decode_frames(c2s, reset.value().front());
  APPARCH_CHECK(rf.ok());
  if (rf.ok()) {
    APPARCH_CHECK_EQ(rf.value().size(), 1U);
    APPARCH_CHECK_EQ(rf.value().front().type, kReset);
    APPARCH_CHECK_EQ(rf.value().front().stream_id, std::uint64_t(0U));
    APPARCH_CHECK_EQ(rf.value().front().value, std::uint64_t(77U));
    APPARCH_CHECK_EQ(rf.value().front().offset, std::uint64_t(8U));
  }
  // Idempotent same reset; conflicting resets and sending after reset rejected.
  auto dup = client.reset_stream(0U, 77U, 8U, 1011);
  APPARCH_CHECK(dup.ok());
  APPARCH_CHECK(dup.value().empty());
  APPARCH_CHECK(!client.reset_stream(0U, 78U, 8U, 1012).ok());
  APPARCH_CHECK(!client.reset_stream(0U, 77U, 9U, 1012).ok());
  APPARCH_CHECK(!client.send_stream(0U, "later", true, 1013).ok());

  // Receiver keeps bytes sent before the reset and exposes the abort reason.
  APPARCH_CHECK(server.receive_packet(reset.value().front(), 1020).ok());
  APPARCH_CHECK(server.stream_reset_received(0U));
  APPARCH_CHECK_EQ(server.stream_reset_error_code(0U), std::uint64_t(77U));
  auto read = server.read_stream(0U);
  APPARCH_CHECK(read.ok());
  APPARCH_CHECK_EQ(read.value().data, std::string("abc"));
  APPARCH_CHECK(read.value().reset);
  APPARCH_CHECK(read.value().fin);
  APPARCH_CHECK_EQ(read.value().reset_error_code, std::uint64_t(77U));
  // Duplicate reset is idempotent at the receiver.
  APPARCH_CHECK(server.receive_packet(reset.value().front(), 1021).ok());

  // Final size conflicts: FIN or RESET_STREAM disagreeing with the known
  // final size, or STREAM data beyond the reset final size, are errors.
  auto bad_reset = client.reset_stream(4U, 1U, 5U, 1030);
  APPARCH_CHECK(bad_reset.ok());
  APPARCH_CHECK(server.receive_packet(bad_reset.value().front(), 1031).ok());
  auto peer_cr = QuicConnection::create(make_peer_options(true, c2s, s2c));
  APPARCH_CHECK(peer_cr.ok());
  if (!peer_cr.ok()) return;
  auto peer = std::move(peer_cr).take();
  auto conflicting = peer.reset_stream(4U, 1U, 6U, 1032);
  APPARCH_CHECK(conflicting.ok());
  APPARCH_CHECK(!server.receive_packet(conflicting.value().front(), 1033).ok());
  auto fin_stream = client.send_stream(8U, "12345", true, 1034);
  APPARCH_CHECK(fin_stream.ok());
  APPARCH_CHECK(server.receive_packet(fin_stream.value().front(), 1035).ok());

  // `peer` (same wire keys, independent state) also exercises conflicting
  // RESET_STREAM against a FIN and conflicting FIN/STREAM data against a reset.
  auto bad_fin_reset = peer.reset_stream(8U, 2U, 4U, 1036);
  APPARCH_CHECK(bad_fin_reset.ok());
  APPARCH_CHECK(
      !server.receive_packet(bad_fin_reset.value().front(), 1037).ok());
  auto fin_reset = client.reset_stream(12U, 3U, 4U, 1038);
  APPARCH_CHECK(fin_reset.ok());
  APPARCH_CHECK(server.receive_packet(fin_reset.value().front(), 1039).ok());
  auto bad_fin_data = peer.send_stream(12U, "12345", true, 1040);
  APPARCH_CHECK(bad_fin_data.ok());
  APPARCH_CHECK(
      !server.receive_packet(bad_fin_data.value().front(), 1041).ok());

  // STOP_SENDING from client triggers a RESET_STREAM reply from server's send
  // side (queued via take_control) and exposes error codes on both peers.
  auto stop = client.stop_sending(3U, 42U, 1100);
  APPARCH_CHECK(stop.ok());
  APPARCH_CHECK_EQ(stop.value().size(), 1U);
  APPARCH_CHECK(client.stop_sending_sent(3U));
  APPARCH_CHECK(client.pending_stream_control_frames() >= 1U);
  auto sf = decode_frames(c2s, stop.value().front());
  APPARCH_CHECK(sf.ok());
  if (sf.ok()) {
    APPARCH_CHECK_EQ(sf.value().size(), 1U);
    APPARCH_CHECK_EQ(sf.value().front().type, kStop);
    APPARCH_CHECK_EQ(sf.value().front().stream_id, std::uint64_t(3U));
    APPARCH_CHECK_EQ(sf.value().front().value, std::uint64_t(42U));
  }
  APPARCH_CHECK(server.receive_packet(stop.value().front(), 1105).ok());
  APPARCH_CHECK(server.stop_sending_received(3U));
  APPARCH_CHECK_EQ(server.stop_sending_error_code(3U), std::uint64_t(42U));
  APPARCH_CHECK(server.stream_reset_sent(3U));
  auto reply = server.take_control(1110);
  APPARCH_CHECK(reply.ok());
  APPARCH_CHECK(reply.value().has_value());
  auto reply_frames = decode_frames(s2c, reply.value().value());
  APPARCH_CHECK(reply_frames.ok());
  if (reply_frames.ok()) {
    APPARCH_CHECK_EQ(reply_frames.value().size(), 1U);
    APPARCH_CHECK_EQ(reply_frames.value().front().type, kReset);
    APPARCH_CHECK_EQ(reply_frames.value().front().stream_id, std::uint64_t(3U));
    APPARCH_CHECK_EQ(reply_frames.value().front().value, std::uint64_t(42U));
    APPARCH_CHECK_EQ(reply_frames.value().front().offset, std::uint64_t(0U));
  }
  APPARCH_CHECK(client.receive_packet(reply.value().value(), 1115).ok());
  APPARCH_CHECK(client.stream_reset_received(3U));
  APPARCH_CHECK_EQ(client.stream_reset_error_code(3U), std::uint64_t(42U));

  // Lost RESET_STREAM / STOP_SENDING frames are retransmitted on PTO and cease
  // once acknowledged (fresh pair so no earlier unacked control frames remain).
  auto pto_cr = QuicConnection::create(make_peer_options(true, c2s, s2c));
  auto pto_sr = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(pto_cr.ok() && pto_sr.ok());
  if (!pto_cr.ok() || !pto_sr.ok()) return;
  auto pto_client = std::move(pto_cr).take();
  auto pto_server = std::move(pto_sr).take();
  auto lost = pto_client.reset_stream(16U, 9U, 0U, 1200);
  APPARCH_CHECK(lost.ok());
  APPARCH_CHECK_EQ(pto_client.pending_stream_control_frames(),
                   std::size_t(1U));
  auto no_early = pto_client.retransmit(1200 + 10);
  APPARCH_CHECK(no_early.ok());
  APPARCH_CHECK(no_early.value().empty());
  auto pto = pto_client.congestion_stats().pto_ms;
  auto retr = pto_client.retransmit(1200 + pto + 5);
  APPARCH_CHECK(retr.ok());
  APPARCH_CHECK(!retr.value().empty());
  auto retr_frames = decode_frames(c2s, retr.value().front());
  APPARCH_CHECK(retr_frames.ok());
  if (retr_frames.ok()) {
    APPARCH_CHECK_EQ(retr_frames.value().size(), 1U);
    APPARCH_CHECK_EQ(retr_frames.value().front().type, kReset);
    APPARCH_CHECK_EQ(retr_frames.value().front().stream_id, std::uint64_t(16U));
    APPARCH_CHECK_EQ(retr_frames.value().front().value, std::uint64_t(9U));
  }
  for (const auto& p : retr.value()) {
    APPARCH_CHECK(pto_server.receive_packet(p, 1220).ok());
  }
  auto ack = pto_server.take_ack();
  APPARCH_CHECK(ack.ok());
  APPARCH_CHECK(ack.value().has_value());
  APPARCH_CHECK(pto_client.receive_packet(ack.value().value(), 1230).ok());
  APPARCH_CHECK_EQ(pto_client.pending_stream_control_frames(), std::size_t(0U));
  auto no_more = pto_client.retransmit(1200 + 8 * pto);
  APPARCH_CHECK(no_more.ok());
  APPARCH_CHECK(no_more.value().empty());

  // Direction checks for unidirectional streams (client view: 2 send-only,
  // 3/7 recv-only); duplicate/error-code conflict checks.
  APPARCH_CHECK(pto_client.reset_stream(2U, 0U, 0U, 1300).ok());
  APPARCH_CHECK(!pto_client.stop_sending(2U, 0U, 1300).ok());
  APPARCH_CHECK(pto_client.stop_sending(3U, 0U, 1300).ok());
  APPARCH_CHECK(!pto_client.reset_stream(3U, 0U, 0U, 1300).ok());
  APPARCH_CHECK(!pto_client.stop_sending(3U, 1U, 1300).ok());
  APPARCH_CHECK(pto_client.stop_sending(7U, 5U, 1300).ok());
}

APPARCH_TEST_CASE("QUIC MAX_STREAMS / STREAMS_BLOCKED and NEW_TOKEN frames") {
  const QuicKeys c2s = make_keys(20);
  const QuicKeys s2c = make_keys(40);
  const auto decode_frames = [](const QuicKeys& keys, std::string_view pkt)
      -> apparch::foundation::Result<std::vector<QuicFrame>> {
    auto un = quic_unprotect(keys, pkt, 11U, 0U);
    if (!un.ok()) return un.error();
    auto frames = quic_decode_frames(un.value().payload);
    if (!frames.ok()) return frames.error();
    std::vector<QuicFrame> filtered;
    for (const auto& f : frames.value()) {
      if (f.type != static_cast<std::uint64_t>(QuicFrameType::kPadding)) {
        filtered.push_back(f);
      }
    }
    return apparch::foundation::Result<std::vector<QuicFrame>>(
        std::move(filtered));
  };

  const auto kMaxStreams =
      static_cast<std::uint64_t>(QuicFrameType::kMaxStreams);
  const auto kStreamsBlocked =
      static_cast<std::uint64_t>(QuicFrameType::kStreamsBlocked);
  const auto kNewToken =
      static_cast<std::uint64_t>(QuicFrameType::kNewToken);

  auto copts = make_peer_options(true, c2s, s2c);
  copts.peer_max_streams_bidi = 2U;
  copts.peer_max_streams_uni = 1U;
  copts.max_streams_bidi = 2U;
  copts.max_streams_uni = 1U;
  auto sopts = make_peer_options(false, c2s, s2c);
  sopts.peer_max_streams_bidi = 16U;
  sopts.peer_max_streams_uni = 16U;
  sopts.max_streams_bidi = 2U;
  sopts.max_streams_uni = 1U;
  auto cr = QuicConnection::create(copts);
  auto sr = QuicConnection::create(sopts);
  APPARCH_CHECK(cr.ok() && sr.ok());
  if (!cr.ok() || !sr.ok()) return;
  auto client = std::move(cr).take();
  auto server = std::move(sr).take();

  // Two client-initiated bidi streams (IDs 0 and 4) fit the peer limit of 2;
  // opening stream 8 emits STREAMS_BLOCKED(0x16, 2) and fails cleanly.
  APPARCH_CHECK(client.send_stream(0U, "a", true, 1000).ok());
  APPARCH_CHECK(client.send_stream(4U, "b", true, 1005).ok());
  APPARCH_CHECK(!client.send_stream(8U, "c", true, 1010).ok());
  APPARCH_CHECK_EQ(client.flow_stats().streams_blocked_sent, std::uint64_t(1U));
  auto blocked = client.take_control(1012);
  APPARCH_CHECK(blocked.ok());
  APPARCH_CHECK(blocked.value().has_value());
  if (blocked.ok() && blocked.value().has_value()) {
    auto bf = decode_frames(c2s, blocked.value().value());
    APPARCH_CHECK(bf.ok());
    if (bf.ok()) {
      APPARCH_CHECK_EQ(bf.value().size(), 1U);
      APPARCH_CHECK_EQ(bf.value().front().type, kStreamsBlocked);
      APPARCH_CHECK_EQ(bf.value().front().value, std::uint64_t(2U));
    }
    APPARCH_CHECK(server.receive_packet(blocked.value().value(), 1015).ok());
    APPARCH_CHECK_EQ(server.flow_stats().streams_blocked_received,
                     std::uint64_t(1U));
  }
  // Duplicate blocked attempt does not queue a second STREAMS_BLOCKED frame.
  APPARCH_CHECK(!client.send_stream(8U, "c", true, 1020).ok());
  APPARCH_CHECK_EQ(client.flow_stats().streams_blocked_sent, std::uint64_t(1U));

  // Server raises its advertised limits via MAX_STREAMS (0x12 bidi, 0x13 uni).
  APPARCH_CHECK(!server.increase_max_streams(1U, 1U, 1025).ok());
  auto raised = server.increase_max_streams(4U, 3U, 1030);
  APPARCH_CHECK(raised.ok());
  int bidi_updates = 0;
  int uni_updates = 0;
  for (const auto& pkt : raised.value()) {
    auto mf = decode_frames(s2c, pkt);
    APPARCH_CHECK(mf.ok());
    if (mf.ok()) {
      for (const auto& f : mf.value()) {
        if (f.type == kMaxStreams) {
          APPARCH_CHECK_EQ(f.value, std::uint64_t(4U));
          ++bidi_updates;
        } else if (f.type == kMaxStreams + 1U) {
          APPARCH_CHECK_EQ(f.value, std::uint64_t(3U));
          ++uni_updates;
        }
      }
    }
    APPARCH_CHECK(client.receive_packet(pkt, 1035).ok());
  }
  APPARCH_CHECK_EQ(bidi_updates, 1);
  APPARCH_CHECK_EQ(uni_updates, 1);
  APPARCH_CHECK_EQ(client.peer_max_streams(true), std::uint64_t(4U));
  APPARCH_CHECK_EQ(client.peer_max_streams(false), std::uint64_t(3U));
  APPARCH_CHECK_EQ(server.local_max_streams(true), std::uint64_t(4U));
  APPARCH_CHECK(client.send_stream(8U, "c", true, 1040).ok());
  APPARCH_CHECK(!client.send_stream(16U, "d", true, 1045).ok());
  // Uni streams opened locally respect the peer uni limit (3 -> IDs 2,6,10).
  APPARCH_CHECK(client.send_stream(2U, "u0", false, 1046).ok());
  APPARCH_CHECK(client.send_stream(6U, "u1", false, 1047).ok());
  APPARCH_CHECK(client.send_stream(10U, "u2", false, 1048).ok());
  APPARCH_CHECK(!client.send_stream(14U, "u3", false, 1049).ok());

  // Peer-initiated streams beyond our local limit are STREAM_STATE_ERROR.
  // A fresh sender (same keys) avoids the local final-size/FIN state above.
  auto peer_opts = copts;
  peer_opts.peer_max_streams_bidi = 16U;
  peer_opts.peer_max_streams_uni = 16U;
  auto peer_cr = QuicConnection::create(peer_opts);
  APPARCH_CHECK(peer_cr.ok());
  if (!peer_cr.ok()) return;
  auto peer = std::move(peer_cr).take();
  auto sent_ok = peer.send_stream(4U, "ok", true, 1050);
  APPARCH_CHECK(sent_ok.ok());
  APPARCH_CHECK(server.receive_packet(sent_ok.value().front(), 1055).ok());
  auto sent_over = peer.send_stream(16U, "over-limit", true, 1060);
  APPARCH_CHECK(sent_over.ok());
  APPARCH_CHECK(!server.receive_packet(sent_over.value().front(), 1065).ok());

  // NEW_TOKEN codec: HMAC-authenticated, expiring and bound to a shared key.
  const std::string key = "shared-address-key-0123456789";
  const std::string token = quic_generate_address_token(key, 500000);
  APPARCH_CHECK_EQ(token.size(), std::size_t(40U));
  APPARCH_CHECK(quic_verify_address_token(key, token, 500000));
  APPARCH_CHECK(quic_verify_address_token(
      key, token, 500000 + kQuicAddressTokenLifetimeMs - 1));
  APPARCH_CHECK(!quic_verify_address_token(
      key, token, 500000 + kQuicAddressTokenLifetimeMs + 1));
  APPARCH_CHECK(!quic_verify_address_token("wrong-key", token, 500000));
  APPARCH_CHECK(!quic_verify_address_token(key, token.substr(0, 39), 500000));
  std::string tampered = token;
  tampered[30] ^= 0x01;
  APPARCH_CHECK(!quic_verify_address_token(key, tampered, 500000));
  APPARCH_CHECK(!quic_verify_address_token(key, token, 400000));

  // NEW_TOKEN frame emission / reception over a 1-RTT connection.
  APPARCH_CHECK(!server.issue_new_token("").ok());
  auto emitted = server.issue_new_token(token);
  APPARCH_CHECK(emitted.ok());
  if (emitted.ok()) {
    auto nf = decode_frames(s2c, emitted.value());
    APPARCH_CHECK(nf.ok());
    if (nf.ok()) {
      APPARCH_CHECK_EQ(nf.value().size(), 1U);
      APPARCH_CHECK_EQ(nf.value().front().type, kNewToken);
      APPARCH_CHECK_EQ(nf.value().front().data, token);
    }
    APPARCH_CHECK(client.receive_packet(emitted.value(), 1070).ok());
    auto got = client.take_new_tokens();
    APPARCH_CHECK_EQ(got.size(), std::size_t(1U));
    if (got.size() == 1U) APPARCH_CHECK_EQ(got.front(), token);
    APPARCH_CHECK(client.take_new_tokens().empty());
  }
}

APPARCH_TEST_CASE("QUIC HANDSHAKE_DONE and ACK delay transport parameters") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);

  // RFC 9002 section 5.3: ack_delay is scaled by the peer's
  // ack_delay_exponent and ignored when it exceeds max_ack_delay.
  auto client_opts = make_peer_options(true, c2s, s2c);
  client_opts.peer_ack_delay_exponent = 6U;
  client_opts.peer_max_ack_delay_ms = 100U;
  auto client = QuicConnection::create(client_opts);
  auto server = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(client.ok() && server.ok());
  if (!client.ok() || !server.ok()) return;
  const auto initial = client.value().congestion_stats();
  APPARCH_CHECK_EQ(initial.peer_ack_delay_exponent, std::uint8_t(6U));
  APPARCH_CHECK_EQ(initial.peer_max_ack_delay_ms, 100U);

  // Sample 1: 50ms RTT with ack_delay 0 establishes min_rtt = 50ms.
  auto d1 = client.value().send_stream(0U, "a", false, 1000);
  APPARCH_CHECK(d1.ok());
  APPARCH_CHECK(server.value().receive_packet(d1.value().front(), 1030).ok());
  auto a1 = server.value().take_ack();
  APPARCH_CHECK(a1.ok() && a1.value().has_value());
  APPARCH_CHECK(client.value().receive_packet(a1.value().value(), 1050).ok());
  const auto s1 = client.value().congestion_stats();
  APPARCH_CHECK_EQ(s1.latest_rtt_ms, 50);
  APPARCH_CHECK_EQ(s1.min_rtt_ms, 50);
  APPARCH_CHECK_EQ(s1.smoothed_rtt_ms, 50);
  APPARCH_CHECK_EQ(s1.rttvar_ms, 25);

  // Sample 2: 200ms RTT with ack_delay 1000 * 2^6us = 64ms -> adjusted 136ms.
  auto d2 = client.value().send_stream(0U, "b", false, 2000);
  APPARCH_CHECK(d2.ok());
  QuicFrame ack2;
  ack2.type = static_cast<std::uint64_t>(QuicFrameType::kAck);
  ack2.largest_ack = 1U;
  ack2.ack_delay = 1000U;
  ack2.ack_ranges = {{1U, 0U, 0U}};
  auto ack2_pkt = make_protected_frame_packet(s2c, "client-scid", 0U, ack2);
  APPARCH_CHECK(client.value().receive_packet(ack2_pkt, 2200).ok());
  const auto s2 = client.value().congestion_stats();
  APPARCH_CHECK_EQ(s2.latest_rtt_ms, 200);
  APPARCH_CHECK_EQ(s2.min_rtt_ms, 50);
  APPARCH_CHECK_EQ(s2.smoothed_rtt_ms, 61);
  APPARCH_CHECK_EQ(s2.rttvar_ms, 40);

  // Sample 3: ack_delay 2000 * 64us = 128ms > peer max_ack_delay (100ms) is
  // ignored, so the 100ms RTT sample is used unadjusted.
  auto d3 = client.value().send_stream(0U, "c", false, 3000);
  APPARCH_CHECK(d3.ok());
  QuicFrame ack3;
  ack3.type = static_cast<std::uint64_t>(QuicFrameType::kAck);
  ack3.largest_ack = 2U;
  ack3.ack_delay = 2000U;
  ack3.ack_ranges = {{2U, 0U, 0U}};
  auto ack3_pkt = make_protected_frame_packet(s2c, "client-scid", 1U, ack3);
  APPARCH_CHECK(client.value().receive_packet(ack3_pkt, 3100).ok());
  const auto s3 = client.value().congestion_stats();
  APPARCH_CHECK_EQ(s3.latest_rtt_ms, 100);
  APPARCH_CHECK_EQ(s3.smoothed_rtt_ms, 66);
  APPARCH_CHECK_EQ(s3.rttvar_ms, 40);

  // RFC 9000 section 19.20: HANDSHAKE_DONE is server-only and retransmitted
  // on PTO until acknowledged.
  auto cli_r = QuicConnection::create(make_peer_options(true, c2s, s2c));
  auto srv_r = QuicConnection::create(make_peer_options(false, c2s, s2c));
  APPARCH_CHECK(cli_r.ok() && srv_r.ok());
  if (!cli_r.ok() || !srv_r.ok()) return;
  auto cli = std::move(cli_r).take();
  auto srv = std::move(srv_r).take();
  APPARCH_CHECK(!cli.handshake_done_sent());
  APPARCH_CHECK(!cli.handshake_done_received());
  APPARCH_CHECK(!srv.handshake_done_received());
  APPARCH_CHECK(!cli.send_handshake_done(100).ok());

  auto hd = srv.send_handshake_done(100);
  APPARCH_CHECK(hd.ok());
  if (!hd.ok()) return;
  APPARCH_CHECK(!hd.value().empty());
  APPARCH_CHECK(srv.handshake_done_sent());
  auto hd_again = srv.send_handshake_done(110);
  APPARCH_CHECK(hd_again.ok());
  if (hd_again.ok()) APPARCH_CHECK(hd_again.value().empty());

  APPARCH_CHECK(cli.receive_packet(hd.value(), 200).ok());
  APPARCH_CHECK(cli.handshake_done_received());
  APPARCH_CHECK(!srv.receive_packet(hd.value(), 200).ok());

  const auto pto = srv.congestion_stats().pto_ms;
  auto rtx = srv.retransmit(100 + pto + 1);
  APPARCH_CHECK(rtx.ok());
  APPARCH_CHECK(!rtx.value().empty());
  if (!rtx.ok() || rtx.value().empty()) return;
  APPARCH_CHECK(cli.receive_packet(rtx.value().front(), 100 + pto + 5).ok());
  auto hd_ack = cli.take_ack();
  APPARCH_CHECK(hd_ack.ok() && hd_ack.value().has_value());
  if (hd_ack.ok() && hd_ack.value().has_value()) {
    APPARCH_CHECK(
        srv.receive_packet(hd_ack.value().value(), 100 + pto + 10).ok());
  }
  auto rtx2 = srv.retransmit(100 + 4 * pto + 100);
  APPARCH_CHECK(rtx2.ok());
  if (rtx2.ok()) APPARCH_CHECK(rtx2.value().empty());
}

APPARCH_TEST_CASE("QUIC ACK frames report measured ACK delay") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  const auto decode_frames = [](const QuicKeys& keys, std::string_view pkt)
      -> apparch::foundation::Result<std::vector<QuicFrame>> {
    auto un = quic_unprotect(keys, pkt, 11U, 0U);
    if (!un.ok()) return un.error();
    auto frames = quic_decode_frames(un.value().payload);
    if (!frames.ok()) return frames.error();
    std::vector<QuicFrame> filtered;
    for (const auto& f : frames.value()) {
      if (f.type != static_cast<std::uint64_t>(QuicFrameType::kPadding)) {
        filtered.push_back(f);
      }
    }
    return apparch::foundation::Result<std::vector<QuicFrame>>(
        std::move(filtered));
  };
  const auto kAck = static_cast<std::uint64_t>(QuicFrameType::kAck);

  // Server advertises ack_delay_exponent 4 (16us units); client advertises 6.
  auto client_opts = make_peer_options(true, c2s, s2c);
  client_opts.ack_delay_exponent = 6U;
  client_opts.peer_ack_delay_exponent = 4U;
  client_opts.peer_max_ack_delay_ms = 50U;
  auto server_opts = make_peer_options(false, c2s, s2c);
  server_opts.ack_delay_exponent = 4U;
  server_opts.peer_ack_delay_exponent = 6U;
  server_opts.peer_max_ack_delay_ms = 100U;
  auto client = QuicConnection::create(client_opts);
  auto server = QuicConnection::create(server_opts);
  APPARCH_CHECK(client.ok() && server.ok());
  if (!client.ok() || !server.ok()) return;

  // Sample A: received at 1025, ACK sent at 1025 -> ACK Delay 0.
  auto d1 = client.value().send_stream(0U, "a", false, 1000);
  APPARCH_CHECK(d1.ok());
  APPARCH_CHECK(server.value().receive_packet(d1.value().front(), 1025).ok());
  auto ack1 = server.value().take_ack(1025);
  APPARCH_CHECK(ack1.ok() && ack1.value().has_value());
  if (ack1.ok() && ack1.value().has_value()) {
    auto frames = decode_frames(s2c, ack1.value().value());
    APPARCH_CHECK(frames.ok());
    if (frames.ok() && !frames.value().empty()) {
      APPARCH_CHECK_EQ(frames.value().front().type, kAck);
      APPARCH_CHECK_EQ(frames.value().front().ack_delay, 0U);
    }
    APPARCH_CHECK(
        client.value().receive_packet(ack1.value().value(), 1030).ok());
  }
  const auto s1 = client.value().congestion_stats();
  APPARCH_CHECK_EQ(s1.latest_rtt_ms, 30);
  APPARCH_CHECK_EQ(s1.min_rtt_ms, 30);
  APPARCH_CHECK_EQ(s1.smoothed_rtt_ms, 30);
  APPARCH_CHECK_EQ(s1.rttvar_ms, 15);

  // Sample B: received at 2030, ACK sent at 2055 -> 25ms = 25000us / 16us
  // = 1562 units. The client scales it back with its peer exponent 4 and
  // subtracts the decoded delay (24ms after integer truncation) from the
  // 100ms RTT sample.
  auto d2 = client.value().send_stream(0U, "b", false, 2000);
  APPARCH_CHECK(d2.ok());
  APPARCH_CHECK(server.value().receive_packet(d2.value().front(), 2030).ok());
  auto ack2 = server.value().take_ack(2055);
  APPARCH_CHECK(ack2.ok() && ack2.value().has_value());
  if (ack2.ok() && ack2.value().has_value()) {
    auto frames = decode_frames(s2c, ack2.value().value());
    APPARCH_CHECK(frames.ok());
    if (frames.ok() && !frames.value().empty()) {
      APPARCH_CHECK_EQ(frames.value().front().ack_delay, 1562U);
    }
    APPARCH_CHECK(
        client.value().receive_packet(ack2.value().value(), 2100).ok());
  }
  const auto s2 = client.value().congestion_stats();
  APPARCH_CHECK_EQ(s2.latest_rtt_ms, 100);
  APPARCH_CHECK_EQ(s2.min_rtt_ms, 30);
  APPARCH_CHECK_EQ(s2.smoothed_rtt_ms, 36);
  APPARCH_CHECK_EQ(s2.rttvar_ms, 23);

  // Client-side ACK uses its own ack_delay_exponent 6 (64us units): received
  // at 3010, ACK sent at 3030 -> 20ms = 20000us / 64us = 312 units.
  auto sd = server.value().send_stream(0U, "s", false, 3000);
  APPARCH_CHECK(sd.ok());
  APPARCH_CHECK(client.value().receive_packet(sd.value().front(), 3010).ok());
  auto ack3 = client.value().take_ack(3030);
  APPARCH_CHECK(ack3.ok() && ack3.value().has_value());
  if (ack3.ok() && ack3.value().has_value()) {
    auto frames = decode_frames(c2s, ack3.value().value());
    APPARCH_CHECK(frames.ok());
    if (frames.ok() && !frames.value().empty()) {
      APPARCH_CHECK_EQ(frames.value().front().type, kAck);
      APPARCH_CHECK_EQ(frames.value().front().ack_delay, 312U);
    }
  }
}

APPARCH_TEST_CASE("QUIC BBRv2 startup, loss-bounded inflight_hi and ProbeBW") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto opts = make_bbr2_test_options(c2s, s2c, 10U);
  auto client = QuicConnection::create(opts);
  APPARCH_CHECK(client.ok());
  if (!client.ok()) return;

  // Startup mirrors BBRv1's bandwidth probing and token-bucket pacing.
  const auto initial = client.value().congestion_stats();
  APPARCH_CHECK_EQ(initial.bbr_mode, 0U);
  APPARCH_CHECK(initial.in_slow_start);
  APPARCH_CHECK_EQ(initial.bbr2_inflight_hi_bytes, 0U);
  APPARCH_CHECK(initial.bbr_pacing_rate_bytes_per_sec > 160000U);

  auto burst = client.value().send_stream(0U, std::string(40000U, 'a'), false, 1000);
  APPARCH_CHECK(burst.ok());
  APPARCH_CHECK(client.value().next_pacing_time_ms(1000) > 1000);
  const std::uint64_t first_largest = client.value().next_packet_number() - 1U;
  APPARCH_CHECK(client.value()
                    .receive_packet(
                        make_cubic_ack_packet(s2c, 1U, first_largest, std::nullopt),
                        1040)
                    .ok());
  const auto r1 = client.value().congestion_stats();
  APPARCH_CHECK_EQ(r1.min_rtt_ms, 40);
  APPARCH_CHECK(r1.bbr_max_bw_bytes_per_sec > 240000U);
  APPARCH_CHECK(r1.bbr_bdp_bytes > 9000U);
  APPARCH_CHECK(r1.cwnd_bytes > 18000U);
  APPARCH_CHECK(r1.bbr2_max_inflight_bytes > 0U);
  APPARCH_CHECK_EQ(r1.bbr2_inflight_hi_bytes, 0U);

  // Packet-threshold loss exits Startup and bounds inflight_hi via beta.
  APPARCH_CHECK(client.value().send_stream(0U, std::string(12000U, 'b'), false, 1050).ok());
  const std::uint64_t after_loss_largest = client.value().next_packet_number() - 1U;
  const std::uint64_t drop_pn = first_largest + 1U;
  APPARCH_CHECK(after_loss_largest >= drop_pn + 3U);
  APPARCH_CHECK(client.value()
                    .receive_packet(
                        make_cubic_ack_packet(s2c, 2U, after_loss_largest, drop_pn),
                        1090)
                    .ok());
  const auto st = client.value().congestion_stats();
  APPARCH_CHECK_EQ(st.bbr_mode, 1U);  // Drain
  APPARCH_CHECK_EQ(st.congestion_events, 1U);
  APPARCH_CHECK(st.bbr2_loss_rate > 0.0);
  APPARCH_CHECK(st.bbr2_inflight_hi_bytes > 0U);
  APPARCH_CHECK(st.cwnd_bytes <= st.bbr2_inflight_hi_bytes);
  APPARCH_CHECK(st.bbr2_pacing_gain > 0.0);
  APPARCH_CHECK(!st.in_slow_start);

  // Drain exits to ProbeBW once bytes_in_flight drops to the estimated BDP.
  APPARCH_CHECK(client.value()
                    .receive_packet(
                        make_cubic_ack_packet(
                            s2c, 3U, client.value().next_packet_number() - 1U,
                            std::nullopt),
                        1130)
                    .ok());
  const auto pbw = client.value().congestion_stats();
  APPARCH_CHECK_EQ(pbw.bbr_mode, 2U);
  APPARCH_CHECK_EQ(pbw.bbr2_inflight_hi_bytes, st.bbr2_inflight_hi_bytes);
  APPARCH_CHECK(pbw.cwnd_bytes <= pbw.bbr2_inflight_hi_bytes);

  // Up-probe (phase 0) grows inflight_hi when the path shows no further loss.
  std::int64_t t = 1140;
  std::uint64_t ack_pn = 4U;
  for (int round = 0; round < 3; ++round) {
    APPARCH_CHECK(client.value().send_stream(0U, std::string(6000U, 'c'), false, t).ok());
    APPARCH_CHECK(client.value().receive_packet(
                      make_cubic_ack_packet(
                          s2c, ack_pn++, client.value().next_packet_number() - 1U,
                          std::nullopt),
                      t + 40)
                      .ok());
    t += 40;
  }
  const auto grown = client.value().congestion_stats();
  APPARCH_CHECK_EQ(grown.bbr_mode, 2U);
  APPARCH_CHECK(grown.bbr2_inflight_hi_bytes >= st.bbr2_inflight_hi_bytes);
  APPARCH_CHECK(grown.cwnd_bytes >= 4U * opts.max_packet_payload);
}

APPARCH_TEST_CASE("QUIC BBRv2 ECN-CE bounds inflight_hi and pacing gain") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto opts = make_bbr2_test_options(c2s, s2c, 10U);
  opts.ecn_enabled = true;
  opts.congestion.bbr2_ecn_threshold = 0.01;
  auto client = QuicConnection::create(opts);
  APPARCH_CHECK(client.ok());
  if (!client.ok()) return;

  APPARCH_CHECK(client.value().send_stream(0U, std::string(40000U, 'e'), false, 1000).ok());
  const std::uint64_t largest = client.value().next_packet_number() - 1U;
  // 4 ECN-CE out of 32 ECT(0) packets = 12.5% > 1% threshold.
  APPARCH_CHECK(client.value()
                    .receive_packet(
                        make_bbr2_ecn_ack_packet(s2c, 1U, largest, 32U, 4U),
                        1040)
                    .ok());
  const auto st = client.value().congestion_stats();
  APPARCH_CHECK(st.bbr2_ecn_rate >= 0.01);
  APPARCH_CHECK(st.bbr2_inflight_hi_bytes > 0U);
  APPARCH_CHECK(st.bbr2_inflight_hi_bytes > 0U);
  APPARCH_CHECK(st.cwnd_bytes <= st.bbr2_inflight_hi_bytes);
  APPARCH_CHECK(st.bbr2_pacing_gain > 0.0);
  APPARCH_CHECK_EQ(client.value().ecn_stats().ecn_congestion_events, 1U);
  APPARCH_CHECK(client.value().ecn_active());
}

APPARCH_TEST_CASE("QUIC BBRv2 tolerates isolated loss below configured threshold") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto opts = make_bbr2_test_options(c2s, s2c, 10U);
  opts.congestion.bbr2_loss_threshold = 0.30;  // tolerate occasional loss
  auto client = QuicConnection::create(opts);
  APPARCH_CHECK(client.ok());
  if (!client.ok()) return;

  APPARCH_CHECK(client.value().send_stream(0U, std::string(40000U, 'a'), false, 1000).ok());
  const std::uint64_t first_largest = client.value().next_packet_number() - 1U;
  APPARCH_CHECK(client.value()
                    .receive_packet(
                        make_cubic_ack_packet(s2c, 1U, first_largest, std::nullopt),
                        1040)
                    .ok());
  const auto before = client.value().congestion_stats();
  APPARCH_CHECK(before.bbr2_inflight_hi_bytes == 0U);

  APPARCH_CHECK(client.value().send_stream(0U, std::string(12000U, 'b'), false, 1050).ok());
  const std::uint64_t after_loss_largest = client.value().next_packet_number() - 1U;
  const std::uint64_t drop_pn = first_largest + 1U;
  APPARCH_CHECK(client.value()
                    .receive_packet(
                        make_cubic_ack_packet(s2c, 2U, after_loss_largest, drop_pn),
                        1090)
                    .ok());
  const auto st = client.value().congestion_stats();
  APPARCH_CHECK(st.bbr2_loss_rate > 0.0 && st.bbr2_loss_rate < 0.30);
  APPARCH_CHECK_EQ(st.bbr2_inflight_hi_bytes, 0U);
  APPARCH_CHECK(st.cwnd_bytes >= before.cwnd_bytes);
}

APPARCH_TEST_CASE("QUIC multipath frame codec round-trips draft frames") {
  // PATH_ACK with path id and ranges.
  QuicFrame path_ack;
  path_ack.type = static_cast<std::uint64_t>(QuicFrameType::kPathAck);
  path_ack.path_id = 3U;
  path_ack.largest_ack = 10U;
  path_ack.ack_delay = 7U;
  path_ack.ack_ranges = {{10U, 0U, 4U}, {4U, 0U, 0U}};
  auto enc = quic_encode_frame(path_ack);
  APPARCH_CHECK(enc.ok());
  if (enc.ok()) {
    auto dec = quic_decode_frames(enc.value());
    APPARCH_CHECK(dec.ok());
    if (dec.ok() && dec.value().size() == 1U) {
      const auto& f = dec.value().front();
      APPARCH_CHECK_EQ(f.type, static_cast<std::uint64_t>(QuicFrameType::kPathAck));
      APPARCH_CHECK_EQ(f.path_id, 3U);
      APPARCH_CHECK_EQ(f.largest_ack, 10U);
      APPARCH_CHECK_EQ(f.ack_delay, 7U);
      APPARCH_CHECK_EQ(f.ack_ranges.size(), 2U);
    }
  }

  // PATH_ACK_ECN carries ECN counts after the ranges.
  QuicFrame path_ack_ecn;
  path_ack_ecn.type = static_cast<std::uint64_t>(QuicFrameType::kPathAckEcn);
  path_ack_ecn.path_id = 1U;
  path_ack_ecn.largest_ack = 4U;
  path_ack_ecn.ack_ranges = {{4U, 0U, 4U}};
  path_ack_ecn.ecn_ect0 = 5U;
  path_ack_ecn.ecn_ect1 = 0U;
  path_ack_ecn.ecn_ce = 2U;
  auto enc_ecn = quic_encode_frame(path_ack_ecn);
  APPARCH_CHECK(enc_ecn.ok());
  if (enc_ecn.ok()) {
    auto dec = quic_decode_frames(enc_ecn.value());
    APPARCH_CHECK(dec.ok());
    if (dec.ok() && dec.value().size() == 1U) {
      const auto& f = dec.value().front();
      APPARCH_CHECK_EQ(f.path_id, 1U);
      APPARCH_CHECK_EQ(f.ecn_ect0, 5U);
      APPARCH_CHECK_EQ(f.ecn_ce, 2U);
    }
  }

  // PATH_ABANDON / PATH_STATUS / MAX_PATH_ID.
  QuicFrame abandon;
  abandon.type = static_cast<std::uint64_t>(QuicFrameType::kPathAbandon);
  abandon.path_id = 2U;
  abandon.error_code = 0x11U;
  auto enc_abandon = quic_encode_frame(abandon);
  APPARCH_CHECK(enc_abandon.ok());
  if (enc_abandon.ok()) {
    auto dec = quic_decode_frames(enc_abandon.value());
    APPARCH_CHECK(dec.ok());
    if (dec.ok() && dec.value().size() == 1U) {
      APPARCH_CHECK_EQ(dec.value().front().path_id, 2U);
      APPARCH_CHECK_EQ(dec.value().front().error_code, 0x11U);
    }
  }
  QuicFrame status;
  status.type = static_cast<std::uint64_t>(QuicFrameType::kPathStatus);
  status.path_id = 1U;
  status.path_status = 1U;
  auto enc_status = quic_encode_frame(status);
  APPARCH_CHECK(enc_status.ok());
  if (enc_status.ok()) {
    auto dec = quic_decode_frames(enc_status.value());
    APPARCH_CHECK(dec.ok());
    if (dec.ok() && dec.value().size() == 1U) {
      APPARCH_CHECK_EQ(dec.value().front().path_id, 1U);
      APPARCH_CHECK_EQ(dec.value().front().path_status, 1U);
    }
  }
  status.path_status = 2U;  // invalid status rejected on encode
  APPARCH_CHECK(!quic_encode_frame(status).ok());
  QuicFrame max_path;
  max_path.type = static_cast<std::uint64_t>(QuicFrameType::kMaxPathId);
  max_path.value = 8U;
  auto enc_max = quic_encode_frame(max_path);
  APPARCH_CHECK(enc_max.ok());
  if (enc_max.ok()) {
    auto dec = quic_decode_frames(enc_max.value());
    APPARCH_CHECK(dec.ok());
    if (dec.ok() && dec.value().size() == 1U) {
      APPARCH_CHECK_EQ(dec.value().front().value, 8U);
    }
  }

  // PATH_NEW_CONNECTION_ID / PATH_RETIRE_CONNECTION_ID.
  QuicFrame path_new_cid;
  path_new_cid.type =
      static_cast<std::uint64_t>(QuicFrameType::kPathNewConnectionId);
  path_new_cid.path_id = 1U;
  path_new_cid.sequence_number = 2U;
  path_new_cid.retire_prior_to = 1U;
  path_new_cid.data = "path-cid-1";
  path_new_cid.reset_token = std::string(16U, 'r');
  auto enc_cid = quic_encode_frame(path_new_cid);
  APPARCH_CHECK(enc_cid.ok());
  if (enc_cid.ok()) {
    auto dec = quic_decode_frames(enc_cid.value());
    APPARCH_CHECK(dec.ok());
    if (dec.ok() && dec.value().size() == 1U) {
      const auto& f = dec.value().front();
      APPARCH_CHECK_EQ(f.path_id, 1U);
      APPARCH_CHECK_EQ(f.sequence_number, 2U);
      APPARCH_CHECK_EQ(f.retire_prior_to, 1U);
      APPARCH_CHECK_EQ(f.data, std::string("path-cid-1"));
      APPARCH_CHECK_EQ(f.reset_token, std::string(16U, 'r'));
    }
  }
  path_new_cid.retire_prior_to = 3U;  // > sequence_number rejected
  APPARCH_CHECK(!quic_encode_frame(path_new_cid).ok());
  QuicFrame path_retire;
  path_retire.type =
      static_cast<std::uint64_t>(QuicFrameType::kPathRetireConnectionId);
  path_retire.path_id = 2U;
  path_retire.sequence_number = 5U;
  auto enc_retire = quic_encode_frame(path_retire);
  APPARCH_CHECK(enc_retire.ok());
  if (enc_retire.ok()) {
    auto dec = quic_decode_frames(enc_retire.value());
    APPARCH_CHECK(dec.ok());
    if (dec.ok() && dec.value().size() == 1U) {
      APPARCH_CHECK_EQ(dec.value().front().path_id, 2U);
      APPARCH_CHECK_EQ(dec.value().front().sequence_number, 5U);
    }
  }
  // Truncated PATH_STATUS (missing status field) is a format error.
  const std::string bad_status = unhex("15228c0701");
  APPARCH_CHECK(!quic_decode_frames(bad_status).ok());
}

APPARCH_TEST_CASE("QUIC multipath path validation, scheduling and PATH_ACK") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto co = make_peer_options(true, c2s, s2c);
  auto so = make_peer_options(false, c2s, s2c);
  co.multipath_enabled = true;
  co.initial_max_path_id = 4U;
  so.multipath_enabled = true;
  so.initial_max_path_id = 4U;
  auto client = QuicConnection::create(co);
  auto server = QuicConnection::create(so);
  APPARCH_CHECK(client.ok() && server.ok());
  if (!client.ok() || !server.ok()) return;

  // Server issues a CID the client uses as the path-1 Destination CID.
  auto issued = server.value().issue_connection_id(
      "path1-cid1", std::string(16U, 't'));
  APPARCH_CHECK(issued.ok());
  APPARCH_CHECK(client.value().receive_packet(issued.value(), 1000).ok());

  // Adding path 1 emits PATH_CHALLENGE; it is not usable until validated.
  auto challenge = client.value().add_path(1U, "path1-cid1", 1000);
  APPARCH_CHECK(challenge.ok());
  APPARCH_CHECK_EQ(client.value().active_path_count(), 1U);
  auto send_before = client.value().send_stream_on_path(
      1U, 0U, std::string("blocked"), false, 1001);
  APPARCH_CHECK(!send_before.ok());  // unvalidated path refuses STREAM data
  auto stats = client.value().path_stats();
  APPARCH_CHECK_EQ(stats.size(), 2U);
  APPARCH_CHECK_EQ(stats[1].path_id, 1U);
  APPARCH_CHECK_EQ(stats[1].dcid, std::string("path1-cid1"));
  APPARCH_CHECK(!stats[1].validated);
  APPARCH_CHECK(stats[1].cwnd_bytes > 0U);

  // Server receives PATH_CHALLENGE on path 1 and replies on the same path.
  APPARCH_CHECK(
      server.value()
          .receive_packet_on_path(challenge.value(), 1U, 1010)
          .ok());
  auto response = server.value().take_path_control(1U, 1015);
  APPARCH_CHECK(response.ok());
  APPARCH_CHECK(response.value().has_value());
  APPARCH_CHECK(client.value()
                    .receive_packet_on_path(response.value().value(), 1U, 1020)
                    .ok());
  APPARCH_CHECK_EQ(client.value().active_path_count(), 2U);
  stats = client.value().path_stats();
  APPARCH_CHECK(stats[1].validated);

  // Forced path-1 send, PATH_ACK acknowledgement and path-level counters.
  auto forced = client.value().send_stream_on_path(
      1U, 0U, std::string("hello-path1"), false, 1030);
  APPARCH_CHECK(forced.ok());
  APPARCH_CHECK(!forced.value().empty());
  for (const auto& pkt : forced.value()) {
    APPARCH_CHECK(
        server.value().receive_packet_on_path(pkt, 1U, 1035).ok());
  }
  auto got = server.value().read_stream(0U);
  APPARCH_CHECK(got.ok());
  if (got.ok()) APPARCH_CHECK_EQ(got.value().data, std::string("hello-path1"));
  auto pstats = client.value().path_stats();
  APPARCH_CHECK(pstats[1].packets_sent > 0U);
  APPARCH_CHECK(pstats[1].bytes_in_flight > 0U);

  auto path_ack = server.value().take_path_ack(1U, 1040);
  APPARCH_CHECK(path_ack.ok());
  APPARCH_CHECK(path_ack.value().has_value());
  APPARCH_CHECK(client.value()
                    .receive_packet_on_path(path_ack.value().value(), 1U, 1045)
                    .ok());
  pstats = client.value().path_stats();
  APPARCH_CHECK_EQ(pstats[1].bytes_in_flight, 0U);
  APPARCH_CHECK(pstats[1].packets_acked > 0U);

  // Warm up connection cwnd above path 0's 12000-byte window by ACKing a
  // 6000-byte path-1 transfer; then a large stream must spill onto path 1
  // once path 0 fills up.
  auto warm = client.value().send_stream_on_path(
      1U, 0U, std::string(6000U, 'w'), false, 1050);
  APPARCH_CHECK(warm.ok());
  for (const auto& pkt : warm.value()) {
    APPARCH_CHECK(server.value().receive_packet_on_path(pkt, 1U, 1055).ok());
  }
  auto warm_ack = server.value().take_path_ack(1U, 1060);
  APPARCH_CHECK(warm_ack.ok() && warm_ack.value().has_value());
  APPARCH_CHECK(client.value()
                    .receive_packet_on_path(warm_ack.value().value(), 1U, 1065)
                    .ok());
  const auto p1_bytes_before = client.value().path_stats()[1].bytes_sent;
  auto bulk = client.value().send_stream(4U, std::string(20000U, 'm'), false,
                                         1070);
  APPARCH_CHECK(bulk.ok());
  pstats = client.value().path_stats();
  APPARCH_CHECK(pstats[0].packets_sent > 0U);
  APPARCH_CHECK(pstats[1].bytes_sent > p1_bytes_before);
}

APPARCH_TEST_CASE("QUIC multipath abandon failover, PATH_STATUS and MAX_PATH_ID") {
  const QuicKeys c2s = make_keys(1);
  const QuicKeys s2c = make_keys(40);
  auto co = make_peer_options(true, c2s, s2c);
  auto so = make_peer_options(false, c2s, s2c);
  co.multipath_enabled = true;
  co.initial_max_path_id = 2U;
  so.multipath_enabled = true;
  so.initial_max_path_id = 2U;
  auto client = QuicConnection::create(co);
  auto server = QuicConnection::create(so);
  APPARCH_CHECK(client.ok() && server.ok());
  if (!client.ok() || !server.ok()) return;

  // Path-id bounds and validation.
  APPARCH_CHECK(!client.value().add_path(0U, "x", 1000).ok());
  APPARCH_CHECK(!client.value().add_path(5U, "x", 1000).ok());  // > max path id
  APPARCH_CHECK(!client.value().abandon_path(0U, 0U, 1000).ok());
  APPARCH_CHECK(!client.value().send_stream_on_path(
                     1U, 0U, std::string("x"), false, 1000)
                      .ok());

  // Establish path 1.
  APPARCH_CHECK(server.value().issue_connection_id(
                    "path1-cid", std::string(16U, 't'))
                    .ok());
  APPARCH_CHECK(server.value().issue_connection_id(
                    "unused-cid", std::string(16U, 'u'))
                    .ok());
  auto challenge = client.value().add_path(1U, "path1-cid", 1000);
  APPARCH_CHECK(challenge.ok());
  APPARCH_CHECK(
      server.value().receive_packet_on_path(challenge.value(), 1U, 1005).ok());
  auto response = server.value().take_path_control(1U, 1010);
  APPARCH_CHECK(response.ok() && response.value().has_value());
  APPARCH_CHECK(client.value()
                    .receive_packet_on_path(response.value().value(), 1U, 1015)
                    .ok());
  APPARCH_CHECK_EQ(client.value().active_path_count(), 2U);

  // Data sent on path 1 before it is abandoned is requeued and retransmitted
  // on path 0 by retransmit().
  auto in_flight = client.value().send_stream_on_path(
      1U, 0U, std::string("failover-data"), false, 1020);
  APPARCH_CHECK(in_flight.ok());
  APPARCH_CHECK(!in_flight.value().empty());
  auto abandon = client.value().abandon_path(1U, 0x22U, 1025);
  APPARCH_CHECK(abandon.ok());
  APPARCH_CHECK_EQ(client.value().active_path_count(), 1U);
  APPARCH_CHECK(client.value().path_stats()[1].abandoned);
  // Peer marks path 1 abandoned on PATH_ABANDON.
  APPARCH_CHECK(
      server.value().receive_packet_on_path(abandon.value(), 0U, 1030).ok());
  APPARCH_CHECK(server.value().path_stats()[1].abandoned);
  APPARCH_CHECK(!client.value()
                     .send_stream_on_path(1U, 0U, std::string("x"), false, 1031)
                     .ok());
  // The requeued STREAM frame is retransmitted on the remaining path 0.
  auto resent = client.value().retransmit(1035);
  APPARCH_CHECK(resent.ok());
  APPARCH_CHECK(!resent.value().empty());
  for (const auto& pkt : resent.value()) {
    APPARCH_CHECK(server.value().receive_packet_on_path(pkt, 0U, 1040).ok());
  }
  auto got = server.value().read_stream(0U);
  APPARCH_CHECK(got.ok());
  if (got.ok()) APPARCH_CHECK_EQ(got.value().data, std::string("failover-data"));

  // PATH_STATUS: backup path is skipped while an available path can send.
  auto issued2 = server.value().issue_connection_id(
      "path2-cid", std::string(16U, 'v'));
  APPARCH_CHECK(issued2.ok());
  APPARCH_CHECK(client.value().receive_packet(issued2.value(), 1050).ok());
  auto challenge2 = client.value().add_path(2U, "path2-cid", 1055);
  APPARCH_CHECK(challenge2.ok());
  APPARCH_CHECK(server.value()
                    .receive_packet_on_path(challenge2.value(), 2U, 1060)
                    .ok());
  auto response2 = server.value().take_path_control(2U, 1065);
  APPARCH_CHECK(response2.ok() && response2.value().has_value());
  APPARCH_CHECK(client.value()
                    .receive_packet_on_path(response2.value().value(), 2U, 1070)
                    .ok());
  APPARCH_CHECK_EQ(client.value().active_path_count(), 2U);
  auto backup = client.value().set_path_status(2U, QuicPathStatus::kBackup, 1075);
  APPARCH_CHECK(backup.ok());
  APPARCH_CHECK_EQ(client.value().active_path_count(), 1U);
  APPARCH_CHECK(server.value().receive_packet_on_path(backup.value(), 2U, 1080).ok());
  APPARCH_CHECK(!server.value().path_stats()[2].available);
  const auto before_p0 = server.value().path_stats()[0].packets_sent;
  const auto before_p2 = server.value().path_stats()[2].packets_sent;
  auto srv_send = server.value().send_stream(0U, std::string("from-server"), false, 1085);
  APPARCH_CHECK(srv_send.ok());
  const auto sstats = server.value().path_stats();
  APPARCH_CHECK(sstats[0].packets_sent > before_p0);
  APPARCH_CHECK_EQ(sstats[2].packets_sent, before_p2);  // backup skipped

  // MAX_PATH_ID raises the peer's usable path-id limit.
  auto raise = client.value().set_max_path_id(8U, 1090);
  APPARCH_CHECK(raise.ok());
  APPARCH_CHECK(server.value().receive_packet_on_path(raise.value(), 0U, 1095).ok());
  APPARCH_CHECK(server.value().add_path(6U, "client-scid", 1100).ok());
  APPARCH_CHECK(!client.value().set_max_path_id(7U, 1105).ok());  // no decrease
}

APPARCH_TEST_CASE("QUIC DPLPMTUD probes raise payload and converge on loss") {
  const QuicKeys c2s = make_keys(7);
  const QuicKeys s2c = make_keys(50);
  auto co = make_peer_options(true, c2s, s2c);
  auto so = make_peer_options(false, c2s, s2c);
  co.enable_pmtud = true;
  co.pmtud_max_payload = 1472U;
  auto client = QuicConnection::create(co);
  auto server = QuicConnection::create(so);
  APPARCH_CHECK(client.ok() && server.ok());
  if (!client.ok() || !server.ok()) return;

  auto stats = client.value().pmtud_stats();
  APPARCH_CHECK(stats.enabled);
  APPARCH_CHECK(!stats.search_complete);
  APPARCH_CHECK_EQ(stats.current_max_payload, static_cast<std::size_t>(1200U));
  APPARCH_CHECK_EQ(stats.search_low, static_cast<std::size_t>(1200U));
  APPARCH_CHECK_EQ(stats.search_high, static_cast<std::size_t>(1472U));

  // First probe: (1200 + 1472 + 1) / 2 = 1336 bytes.
  std::int64_t now = 1000;
  auto first = client.value().retransmit(now);
  APPARCH_CHECK(first.ok());
  APPARCH_CHECK_EQ(first.value().size(), static_cast<std::size_t>(1U));
  APPARCH_CHECK_EQ(first.value().front().size(),
                   static_cast<std::size_t>(1336U));
  stats = client.value().pmtud_stats();
  APPARCH_CHECK_EQ(stats.probes_sent, static_cast<std::uint64_t>(1U));
  APPARCH_CHECK_EQ(stats.last_probe_size, static_cast<std::size_t>(1336U));

  // Server accepts the PING+PADDING probe and acknowledges it.
  APPARCH_CHECK(
      server.value().receive_packet(first.value().front(), now + 5).ok());
  auto ack = server.value().take_ack(now + 5);
  APPARCH_CHECK(ack.ok() && ack.value().has_value());
  APPARCH_CHECK(
      client.value().receive_packet(ack.value().value(), now + 10).ok());
  stats = client.value().pmtud_stats();
  APPARCH_CHECK_EQ(stats.probes_acked, static_cast<std::uint64_t>(1U));
  APPARCH_CHECK_EQ(stats.current_max_payload, static_cast<std::size_t>(1336U));
  APPARCH_CHECK_EQ(stats.search_low, static_cast<std::size_t>(1336U));

  // Next probe: (1336 + 1472 + 1) / 2 = 1404; drop it and let one PTO expire.
  now += 100;
  auto second = client.value().retransmit(now);
  APPARCH_CHECK(second.ok());
  APPARCH_CHECK_EQ(second.value().size(), static_cast<std::size_t>(1U));
  APPARCH_CHECK_EQ(second.value().front().size(),
                   static_cast<std::size_t>(1404U));
  auto lost = client.value().retransmit(now + 10000);
  APPARCH_CHECK(lost.ok());
  stats = client.value().pmtud_stats();
  APPARCH_CHECK_EQ(stats.probes_lost, static_cast<std::uint64_t>(1U));
  APPARCH_CHECK_EQ(stats.search_high, static_cast<std::size_t>(1403U));
  // The same retransmit() call emits the next probe: (1336+1403+1)/2 = 1370.
  APPARCH_CHECK_EQ(lost.value().size(), static_cast<std::size_t>(1U));
  APPARCH_CHECK_EQ(lost.value().front().size(),
                   static_cast<std::size_t>(1370U));

  // Acknowledge remaining probes until the binary search converges at 1403.
  std::string pending_probe = lost.value().front();
  for (int round = 0; round < 12; ++round) {
    now += 50;
    APPARCH_CHECK(server.value().receive_packet(pending_probe, now).ok());
    auto probe_ack = server.value().take_ack(now);
    APPARCH_CHECK(probe_ack.ok() && probe_ack.value().has_value());
    APPARCH_CHECK(
        client.value().receive_packet(probe_ack.value().value(), now + 5).ok());
    if (client.value().pmtud_stats().search_complete) break;
    auto next = client.value().retransmit(now + 10);
    APPARCH_CHECK(next.ok());
    APPARCH_CHECK(!next.value().empty());
    if (!next.ok() || next.value().empty()) break;
    pending_probe = next.value().front();
  }
  stats = client.value().pmtud_stats();
  APPARCH_CHECK(stats.search_complete);
  APPARCH_CHECK_EQ(stats.search_low, static_cast<std::size_t>(1403U));
  APPARCH_CHECK_EQ(stats.search_high, static_cast<std::size_t>(1403U));
  APPARCH_CHECK_EQ(stats.current_max_payload, static_cast<std::size_t>(1403U));
  APPARCH_CHECK_EQ(stats.probes_lost, static_cast<std::uint64_t>(1U));
  APPARCH_CHECK_EQ(stats.probes_sent, stats.probes_acked + stats.probes_lost);
  // No further probes once the search is complete.
  auto done = client.value().retransmit(now + 20);
  APPARCH_CHECK(done.ok());
  APPARCH_CHECK(done.value().empty());

  // The validated size is now used for regular STREAM packets.
  auto payload =
      client.value().send_stream(0U, std::string(2000U, 'p'), false, now + 30);
  APPARCH_CHECK(payload.ok());
  if (payload.ok()) {
    APPARCH_CHECK(!payload.value().empty());
    APPARCH_CHECK(payload.value().front().size() > 1200U);
  }
}

APPARCH_TEST_CASE("QUIC DPLPMTUD is off by default and completes when capped") {
  const QuicKeys c2s = make_keys(9);
  const QuicKeys s2c = make_keys(52);
  auto co = make_peer_options(true, c2s, s2c);
  auto client = QuicConnection::create(co);
  APPARCH_CHECK(client.ok());
  if (!client.ok()) return;
  auto stats = client.value().pmtud_stats();
  APPARCH_CHECK(!stats.enabled);
  APPARCH_CHECK_EQ(stats.current_max_payload, static_cast<std::size_t>(1200U));
  auto out = client.value().retransmit(1000);
  APPARCH_CHECK(out.ok());
  APPARCH_CHECK(out.value().empty());
  APPARCH_CHECK_EQ(client.value().pmtud_stats().probes_sent,
                   static_cast<std::uint64_t>(0U));

  // Already at the configured upper bound: the search starts complete.
  co.enable_pmtud = true;
  co.pmtud_max_payload = 1200U;
  auto capped = QuicConnection::create(co);
  APPARCH_CHECK(capped.ok());
  if (!capped.ok()) return;
  stats = capped.value().pmtud_stats();
  APPARCH_CHECK(stats.enabled);
  APPARCH_CHECK(stats.search_complete);
  APPARCH_CHECK_EQ(stats.current_max_payload, static_cast<std::size_t>(1200U));
  auto no_probe = capped.value().retransmit(1000);
  APPARCH_CHECK(no_probe.ok());
  APPARCH_CHECK(no_probe.value().empty());

  // Upper bound is clamped to QUIC's 65527-byte UDP payload ceiling.
  co.pmtud_max_payload = 100000U;
  auto clamped = QuicConnection::create(co);
  APPARCH_CHECK(clamped.ok());
  if (clamped.ok()) {
    APPARCH_CHECK_EQ(clamped.value().pmtud_stats().search_high,
                     static_cast<std::size_t>(65527U));
  }
}

APPARCH_TEST_CASE("QUIC ACK_FREQUENCY frame codec roundtrip") {
  QuicFrame frame;
  frame.type = static_cast<std::uint64_t>(QuicFrameType::kAckFrequency);
  frame.sequence_number = 3U;
  frame.ack_eliciting_threshold = 4U;
  frame.max_ack_delay_us = 12345U;
  frame.reordering_threshold = 2U;
  auto encoded = quic_encode_frame(frame);
  APPARCH_CHECK(encoded.ok());
  if (!encoded.ok()) return;
  APPARCH_CHECK_EQ(encoded.value().substr(0U, 2U),
                   std::string("\x40\xaf", 2U));
  auto decoded = quic_decode_frames(encoded.value());
  APPARCH_CHECK(decoded.ok());
  if (!decoded.ok()) return;
  APPARCH_CHECK_EQ(decoded.value().size(), static_cast<std::size_t>(1U));
  const auto& out = decoded.value().front();
  APPARCH_CHECK_EQ(out.type, frame.type);
  APPARCH_CHECK_EQ(out.sequence_number, 3U);
  APPARCH_CHECK_EQ(out.ack_eliciting_threshold, 4U);
  APPARCH_CHECK_EQ(out.max_ack_delay_us, 12345U);
  APPARCH_CHECK_EQ(out.reordering_threshold, 2U);

  // Type-only frame (missing fields) is rejected.
  APPARCH_CHECK(!quic_decode_frames(std::string("\x40\xaf", 2U)).ok());
  // Out-of-range fields are rejected on encode.
  frame.max_ack_delay_us = 1ULL << 62;
  APPARCH_CHECK(!quic_encode_frame(frame).ok());
}

APPARCH_TEST_CASE("QUIC ACK_FREQUENCY throttles ACKs and ignores stale frames") {
  const QuicKeys c2s = make_keys(11);
  const QuicKeys s2c = make_keys(54);
  auto co = make_peer_options(true, c2s, s2c);
  auto so = make_peer_options(false, c2s, s2c);
  auto client = QuicConnection::create(co);
  auto server = QuicConnection::create(so);
  APPARCH_CHECK(client.ok() && server.ok());
  if (!client.ok() || !server.ok()) return;

  // Before any frame: immediate ACK behaviour is preserved.
  APPARCH_CHECK(!client.value().peer_ack_frequency().received);
  auto hello = server.value().send_stream(0U, "hello", false, 1000);
  APPARCH_CHECK(hello.ok());
  for (const auto& pkt : hello.value()) {
    APPARCH_CHECK(client.value().receive_packet(pkt, 1005).ok());
  }
  auto ack0 = client.value().take_ack(1006);
  APPARCH_CHECK(ack0.ok() && ack0.value().has_value());
  APPARCH_CHECK(
      server.value().receive_packet(ack0.value().value(), 1010).ok());

  // Server requests: ACK after >1 ack-eliciting packet, max 50ms delay,
  // reordering threshold 1.
  auto freq = server.value().send_ack_frequency(1U, 50000U, 1U, 1020);
  APPARCH_CHECK(freq.ok());
  APPARCH_CHECK_EQ(server.value().next_ack_frequency_sequence(),
                   static_cast<std::uint64_t>(1U));
  APPARCH_CHECK(client.value().receive_packet(freq.value(), 1025).ok());
  auto applied = client.value().peer_ack_frequency();
  APPARCH_CHECK(applied.received);
  APPARCH_CHECK_EQ(applied.sequence_number, 0U);
  APPARCH_CHECK_EQ(applied.ack_eliciting_threshold, 1U);
  APPARCH_CHECK_EQ(applied.max_ack_delay_us, 50000U);
  APPARCH_CHECK_EQ(applied.reordering_threshold, 1U);

  // One ack-eliciting packet is not enough and only 5ms passed: no ACK yet.
  auto throttled = client.value().take_ack(1030);
  APPARCH_CHECK(throttled.ok());
  APPARCH_CHECK(!throttled.value().has_value());
  // After the 50ms max ACK delay the pending ACK is released.
  auto delayed = client.value().take_ack(1080);
  APPARCH_CHECK(delayed.ok() && delayed.value().has_value());
  APPARCH_CHECK(server.value().receive_packet(delayed.value().value(), 1085).ok());

  // Two ack-eliciting packets exceed threshold=1, so ACK immediately.
  auto p1 = server.value().send_stream(0U, "a", false, 1100);
  auto p2 = server.value().send_stream(0U, "b", false, 1101);
  APPARCH_CHECK(p1.ok() && p2.ok());
  APPARCH_CHECK(!p1.value().empty() && !p2.value().empty());
  APPARCH_CHECK(client.value().receive_packet(p1.value().front(), 1102).ok());
  APPARCH_CHECK(client.value().receive_packet(p2.value().front(), 1103).ok());
  auto counted = client.value().take_ack(1104);
  APPARCH_CHECK(counted.ok() && counted.value().has_value());
  APPARCH_CHECK(server.value().receive_packet(counted.value().value(), 1108).ok());

  // Newer sequence number with a high threshold: out-of-order delivery still
  // triggers an immediate ACK because reordering_threshold is 1.
  auto freq2 = server.value().send_ack_frequency(5U, 50000U, 1U, 1110);
  APPARCH_CHECK(freq2.ok());
  APPARCH_CHECK(client.value().receive_packet(freq2.value(), 1112).ok());
  auto flush_freq2 = client.value().take_ack(1113);
  APPARCH_CHECK(flush_freq2.ok() && !flush_freq2.value().has_value());
  auto flush_freq2_late = client.value().take_ack(1200);
  APPARCH_CHECK(flush_freq2_late.ok() && flush_freq2_late.value().has_value());
  APPARCH_CHECK(server.value().receive_packet(flush_freq2_late.value().value(),
                                              1205).ok());
  auto q1 = server.value().send_stream(0U, "c", false, 1210);
  auto q2 = server.value().send_stream(0U, "d", false, 1211);
  APPARCH_CHECK(q1.ok() && q2.ok());
  APPARCH_CHECK(!q1.value().empty() && !q2.value().empty());
  // Deliver the higher packet number first, then the lower one (out of order).
  APPARCH_CHECK(client.value().receive_packet(q2.value().front(), 1212).ok());
  APPARCH_CHECK(client.value().receive_packet(q1.value().front(), 1213).ok());
  auto reorder_ack = client.value().take_ack(1214);
  APPARCH_CHECK(reorder_ack.ok() && reorder_ack.value().has_value());

  // Stale sequence numbers are ignored: seq 3 arrives before seq 2.
  auto freq3 = server.value().send_ack_frequency(3U, 40000U, 0U, 1220);
  auto freq4 = server.value().send_ack_frequency(0U, 10000U, 0U, 1221);
  APPARCH_CHECK(freq3.ok() && freq4.ok());
  APPARCH_CHECK(client.value().receive_packet(freq4.value(), 1225).ok());
  APPARCH_CHECK(client.value().receive_packet(freq3.value(), 1226).ok());
  applied = client.value().peer_ack_frequency();
  APPARCH_CHECK_EQ(applied.sequence_number, 3U);
  APPARCH_CHECK_EQ(applied.ack_eliciting_threshold, 0U);
  APPARCH_CHECK_EQ(applied.max_ack_delay_us, 10000U);
  APPARCH_CHECK_EQ(applied.reordering_threshold, 0U);

  // Sender-side validation: max_ack_delay must be below 2^14 ms.
  auto invalid = server.value().send_ack_frequency(1U, 16384000U, 0U, 1230);
  APPARCH_CHECK(!invalid.ok());
  if (!invalid.ok()) {
    APPARCH_CHECK(invalid.error().is(
        apparch::foundation::ErrorCode::kInvalidArgument));
  }
}

APPARCH_TEST_CASE("QUIC ACK_FREQUENCY retransmits until acknowledged") {
  const QuicKeys c2s = make_keys(13);
  const QuicKeys s2c = make_keys(56);
  auto co = make_peer_options(true, c2s, s2c);
  auto so = make_peer_options(false, c2s, s2c);
  auto client = QuicConnection::create(co);
  auto server = QuicConnection::create(so);
  APPARCH_CHECK(client.ok() && server.ok());
  if (!client.ok() || !server.ok()) return;

  // threshold=0 / delay=0 keeps the client's ACK immediate for this test.
  auto sent = server.value().send_ack_frequency(0U, 0U, 0U, 1000);
  APPARCH_CHECK(sent.ok());
  auto resent = server.value().retransmit(1000 + 10000);
  APPARCH_CHECK(resent.ok());
  APPARCH_CHECK_EQ(resent.value().size(), static_cast<std::size_t>(1U));
  // Deliver the retransmission; the client ACKs it and the server stops
  // retransmitting once acknowledged.
  APPARCH_CHECK(client.value().receive_packet(resent.value().front(), 11010).ok());
  auto ack = client.value().take_ack(11015);
  APPARCH_CHECK(ack.ok() && ack.value().has_value());
  if (!ack.ok() || !ack.value().has_value()) return;
  APPARCH_CHECK(
      server.value().receive_packet(ack.value().value(), 11020).ok());
  auto quiet = server.value().retransmit(11020 + 10000);
  APPARCH_CHECK(quiet.ok());
  APPARCH_CHECK(quiet.value().empty());
}

APPARCH_TEST_CASE(
    "QUIC ACK_FREQUENCY max delay starts at first packet since last ACK") {
  const QuicKeys c2s = make_keys(15);
  const QuicKeys s2c = make_keys(58);
  auto co = make_peer_options(true, c2s, s2c);
  auto so = make_peer_options(false, c2s, s2c);
  auto client = QuicConnection::create(co);
  auto server = QuicConnection::create(so);
  APPARCH_CHECK(client.ok() && server.ok());
  if (!client.ok() || !server.ok()) return;

  // High threshold + 50ms max ACK delay, no reordering-triggered ACKs.
  auto freq = server.value().send_ack_frequency(10U, 50000U, 0U, 1000);
  APPARCH_CHECK(freq.ok());
  APPARCH_CHECK(client.value().receive_packet(freq.value(), 1005).ok());
  auto ack0 = client.value().take_ack(1055);
  APPARCH_CHECK(ack0.ok() && ack0.value().has_value());
  if (!ack0.ok() || !ack0.value().has_value()) return;
  APPARCH_CHECK(
      server.value().receive_packet(ack0.value().value(), 1060).ok());

  auto p1 = server.value().send_stream(0U, "x", false, 1100);
  auto p2 = server.value().send_stream(0U, "y", false, 1120);
  APPARCH_CHECK(p1.ok() && p2.ok());
  APPARCH_CHECK(!p1.value().empty() && !p2.value().empty());
  APPARCH_CHECK(client.value().receive_packet(p1.value().front(), 1105).ok());
  APPARCH_CHECK(client.value().receive_packet(p2.value().front(), 1125).ok());
  // 50ms after the first packet (1105), but only 30ms after the second
  // (1125): the timer must not be restarted by subsequent packets.
  auto ack1 = client.value().take_ack(1155);
  APPARCH_CHECK(ack1.ok() && ack1.value().has_value());
}
