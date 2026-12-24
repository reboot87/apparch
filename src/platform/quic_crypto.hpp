#pragma once

// Zero-dependency RFC 9001 packet protection primitives for QUIC v1.
//
// Implements AES-128-ECB (header protection), AES-128-GCM (packet protection),
// HKDF-Extract / HKDF-Expand-Label, Initial secret derivation, packet number
// encoding/decoding, and packet protect/unprotect. The API takes explicit
// traffic keys so it works independently of the TLS backend (SChannel, OpenSSL
// or no-TLS builds); keying material from a TLS 1.3 stack can be supplied by
// the caller. No background thread or socket is involved.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "foundation/core/result.hpp"

namespace apparch::platform {

constexpr std::uint32_t kQuicVersion1 = 0x00000001U;
constexpr std::size_t kQuicInitialSaltSize = 20U;
constexpr std::size_t kQuicAeadTagSize = 16U;
constexpr std::size_t kQuicHeaderProtectionSampleSize = 16U;
extern const std::uint8_t kQuicInitialSaltV1[kQuicInitialSaltSize];

// Traffic keys for one encryption level (RFC 9001 section 5.1/5.4).
// `key` is 16 bytes (AES-128-GCM), `iv` is 12 bytes and `hp` is 16 bytes
// (AES-128-ECB header protection key).
struct QuicKeys {
  std::string key;
  std::string iv;
  std::string hp;
};

struct QuicInitialKeys {
  QuicKeys client;
  QuicKeys server;
};

// TLS 1.3 HKDF-Expand-Label (RFC 9001 section 5.1).
foundation::Result<std::string> quic_hkdf_expand_label(
    std::string_view secret, std::string_view label, std::string_view context,
    std::size_t length);

// Derives client and server Initial keys from the Destination Connection ID
// (RFC 9001 section 5.2).
foundation::Result<QuicInitialKeys> quic_initial_keys(
    std::string_view dest_connection_id,
    std::uint32_t version = kQuicVersion1);

// AES-128-ECB block encryption (16-byte input/output), used for the header
// protection mask (RFC 9001 section 5.4.3).
foundation::Result<std::string> quic_aes128_ecb_encrypt(
    std::string_view key, std::string_view block);

// AES-128-GCM AEAD (RFC 5116): nonce must be 12 bytes, tag is appended.
foundation::Result<std::string> quic_aes128_gcm_encrypt(
    std::string_view key, std::string_view nonce, std::string_view aad,
    std::string_view plaintext);
foundation::Result<std::string> quic_aes128_gcm_decrypt(
    std::string_view key, std::string_view nonce, std::string_view aad,
    std::string_view ciphertext_with_tag);

// Header protection mask: AES-ECB(hp, sample)[0..15].
foundation::Result<std::string> quic_header_protection_mask(
    std::string_view hp_key, std::string_view sample);

// Packet number length in bytes for the given packet number and the largest
// packet number acknowledged so far (RFC 9000 section 17.1).
std::size_t quic_packet_number_length(std::uint64_t packet_number,
                                      std::uint64_t largest_acknowledged);
std::string quic_encode_packet_number(std::uint64_t packet_number,
                                      std::size_t length);
std::uint64_t quic_decode_packet_number(std::uint64_t truncated,
                                        std::size_t length,
                                        std::uint64_t largest_acknowledged);

// Protects an assembled packet: `header` is the plaintext header whose last
// `pn_length` bytes starting at `pn_offset` are the encoded packet number;
// `payload` is the plaintext frame payload. Returns the protected packet
// (header protection applied to the first byte and packet number bytes).
foundation::Result<std::string> quic_protect_packet(
    const QuicKeys& keys, bool long_header, std::string_view header,
    std::size_t pn_offset, std::size_t pn_length, std::uint64_t packet_number,
    std::string_view payload);

// Reverses quic_protect_packet. `pn_offset` is the offset of the packet number
// in the protected packet (derived from the header form and DCID length);
// `largest_acknowledged` is used to reconstruct the full packet number.
struct QuicUnprotectedPacket {
  std::string header;   // plaintext header including packet number bytes
  std::string payload;  // decrypted frame payload
  std::uint64_t packet_number = 0;
  std::size_t pn_length = 0;
};
foundation::Result<QuicUnprotectedPacket> quic_unprotect_packet(
    const QuicKeys& keys, bool long_header, std::string_view packet,
    std::size_t pn_offset, std::uint64_t largest_acknowledged);

}  // namespace apparch::platform
