#include "platform/quic_crypto.hpp"

#include <array>
#include <cstring>
#include <utility>

#include "foundation/text/checksum.hpp"

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

const std::uint8_t kQuicInitialSaltV1[kQuicInitialSaltSize] = {
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};

namespace {

// --------------------------- AES-128 -------------------------------------

constexpr std::uint8_t gf_mul(std::uint8_t a, std::uint8_t b) {
  std::uint8_t p = 0U;
  for (int i = 0; i < 8; ++i) {
    if ((b & 1U) != 0U) p ^= a;
    const bool high = (a & 0x80U) != 0U;
    a = static_cast<std::uint8_t>(a << 1);
    if (high) a ^= 0x1BU;
    b = static_cast<std::uint8_t>(b >> 1);
  }
  return p;
}

constexpr std::uint8_t gf_pow(std::uint8_t a, int n) {
  std::uint8_t r = 1U;
  while (n > 0) {
    if ((n & 1) != 0) r = gf_mul(r, a);
    a = gf_mul(a, a);
    n >>= 1;
  }
  return r;
}

constexpr std::uint8_t rotl8(std::uint8_t v, int shift) {
  return static_cast<std::uint8_t>((v << shift) | (v >> (8 - shift)));
}

constexpr std::array<std::uint8_t, 256> make_sbox() {
  std::array<std::uint8_t, 256> box{};
  for (int i = 0; i < 256; ++i) {
    const std::uint8_t inv =
        i == 0 ? 0U : gf_pow(static_cast<std::uint8_t>(i), 254);
    box[static_cast<std::size_t>(i)] =
        inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^
        0x63U;
  }
  return box;
}

constexpr auto kAesSbox = make_sbox();
constexpr std::uint8_t kRcon[10] = {0x01, 0x02, 0x04, 0x08, 0x10,
                                    0x20, 0x40, 0x80, 0x1B, 0x36};

struct Aes128 {
  std::array<std::uint8_t, 176> round_keys{};

  explicit Aes128(std::string_view key) {
    std::memcpy(round_keys.data(), key.data(), 16U);
    for (std::size_t i = 4U; i < 44U; ++i) {
      std::uint8_t t[4] = {round_keys[(i - 1U) * 4U],
                           round_keys[(i - 1U) * 4U + 1U],
                           round_keys[(i - 1U) * 4U + 2U],
                           round_keys[(i - 1U) * 4U + 3U]};
      if (i % 4U == 0U) {
        const std::uint8_t first = t[0];
        t[0] = static_cast<std::uint8_t>(kAesSbox[t[1]] ^ kRcon[i / 4U - 1U]);
        t[1] = kAesSbox[t[2]];
        t[2] = kAesSbox[t[3]];
        t[3] = kAesSbox[first];
      }
      for (std::size_t j = 0U; j < 4U; ++j) {
        round_keys[i * 4U + j] =
            static_cast<std::uint8_t>(round_keys[(i - 4U) * 4U + j] ^ t[j]);
      }
    }
  }

  void encrypt_block(const std::uint8_t in[16U], std::uint8_t out[16U]) const {
    std::uint8_t s[16U];
    for (std::size_t i = 0U; i < 16U; ++i) {
      s[i] = static_cast<std::uint8_t>(in[i] ^ round_keys[i]);
    }
    for (int round = 1; round <= 10; ++round) {
      for (std::size_t i = 0U; i < 16U; ++i) s[i] = kAesSbox[s[i]];
      // ShiftRows on column-major state s[r + 4*c].
      std::uint8_t t[16U];
      for (std::size_t r = 0U; r < 4U; ++r) {
        for (std::size_t c = 0U; c < 4U; ++c) {
          t[r + 4U * c] = s[r + 4U * ((c + r) % 4U)];
        }
      }
      std::memcpy(s, t, 16U);
      if (round < 10) {
        for (std::size_t c = 0U; c < 4U; ++c) {
          const std::size_t k = 4U * c;
          const std::uint8_t a0 = s[k], a1 = s[k + 1U], a2 = s[k + 2U],
                             a3 = s[k + 3U];
          s[k] = static_cast<std::uint8_t>(gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^
                                           a3);
          s[k + 1U] = static_cast<std::uint8_t>(a0 ^ gf_mul(a1, 2) ^
                                                gf_mul(a2, 3) ^ a3);
          s[k + 2U] = static_cast<std::uint8_t>(a0 ^ a1 ^ gf_mul(a2, 2) ^
                                                gf_mul(a3, 3));
          s[k + 3U] = static_cast<std::uint8_t>(gf_mul(a0, 3) ^ a1 ^ a2 ^
                                                gf_mul(a3, 2));
        }
      }
      for (std::size_t i = 0U; i < 16U; ++i) {
        s[i] = static_cast<std::uint8_t>(s[i] ^
                                         round_keys[static_cast<std::size_t>(round) * 16U + i]);
      }
    }
    std::memcpy(out, s, 16U);
  }
};

// --------------------------- GCM / GHASH ---------------------------------

void ghash_mul(std::uint8_t x[16U], const std::uint8_t h[16U]) {
  std::uint8_t z[16U] = {};
  std::uint8_t v[16U];
  std::memcpy(v, h, 16U);
  for (int bit = 0; bit < 128; ++bit) {
    const std::size_t byte = static_cast<std::size_t>(bit / 8);
    if ((x[byte] & (0x80U >> (bit % 8))) != 0U) {
      for (std::size_t i = 0U; i < 16U; ++i) z[i] ^= v[i];
    }
    // GCM bit reflection: multiply v by x (shift the 128-bit big-endian value
    // right by one bit: bit 0 of v[i-1] becomes bit 7 of v[i], top bit of
    // v[0] becomes 0), reducing with 0xe1 in the top byte when the lowest bit
    // of v was set before the shift.
    const bool lsb = (v[15] & 1U) != 0U;
    for (int i = 15; i > 0; --i) {
      v[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(
          (v[static_cast<std::size_t>(i)] >> 1) |
          ((v[static_cast<std::size_t>(i - 1)] & 1U) != 0U ? 0x80U : 0U));
    }
    v[0] = static_cast<std::uint8_t>(v[0] >> 1);
    if (lsb) v[0] ^= 0xE1U;
  }
  std::memcpy(x, z, 16U);
}

void ghash_update(std::uint8_t y[16U], const std::uint8_t h[16U],
                  std::string_view data) {
  std::size_t offset = 0U;
  while (offset < data.size()) {
    std::uint8_t block[16U] = {};
    const std::size_t take = std::min<std::size_t>(16U, data.size() - offset);
    std::memcpy(block, data.data() + offset, take);
    for (std::size_t i = 0U; i < 16U; ++i) y[i] ^= block[i];
    ghash_mul(y, h);
    offset += take;
  }
}

void ghash(std::uint8_t tag[16U], const std::uint8_t h[16U],
           std::string_view aad, std::string_view ciphertext) {
  std::uint8_t y[16U] = {};
  ghash_update(y, h, aad);
  ghash_update(y, h, ciphertext);
  std::uint8_t lengths[16U] = {};
  const std::uint64_t aad_bits = static_cast<std::uint64_t>(aad.size()) * 8U;
  const std::uint64_t ct_bits =
      static_cast<std::uint64_t>(ciphertext.size()) * 8U;
  for (int i = 0; i < 8; ++i) {
    lengths[static_cast<std::size_t>(i)] =
        static_cast<std::uint8_t>((aad_bits >> (56 - 8 * i)) & 0xFFU);
    lengths[8U + static_cast<std::size_t>(i)] =
        static_cast<std::uint8_t>((ct_bits >> (56 - 8 * i)) & 0xFFU);
  }
  for (std::size_t i = 0U; i < 16U; ++i) y[i] ^= lengths[i];
  ghash_mul(y, h);
  std::memcpy(tag, y, 16U);
}

void increment_counter(std::uint8_t counter[16U]) {
  for (int i = 15; i >= 12; --i) {
    if (++counter[static_cast<std::size_t>(i)] != 0U) break;
  }
}

std::string gctr(const Aes128& aes, std::uint8_t counter[16U],
                 std::string_view input) {
  std::string out(input.size(), '\0');
  std::size_t offset = 0U;
  while (offset < input.size()) {
    std::uint8_t keystream[16U];
    aes.encrypt_block(counter, keystream);
    const std::size_t take = std::min<std::size_t>(16U, input.size() - offset);
    for (std::size_t i = 0U; i < take; ++i) {
      out[offset + i] = static_cast<char>(
          static_cast<unsigned char>(input[offset + i]) ^ keystream[i]);
    }
    offset += take;
    increment_counter(counter);
  }
  return out;
}

bool constant_time_equal(const std::uint8_t* a, const std::uint8_t* b,
                         std::size_t size) {
  std::uint8_t diff = 0U;
  for (std::size_t i = 0U; i < size; ++i) diff |= a[i] ^ b[i];
  return diff == 0U;
}

// --------------------------- HKDF ----------------------------------------

std::string hkdf_extract(std::string_view salt, std::string_view ikm) {
  const auto prk = foundation::hmac_sha256(salt, ikm);
  return std::string(reinterpret_cast<const char*>(prk.bytes.data()),
                     prk.bytes.size());
}

std::string hkdf_expand(std::string_view prk, std::string_view info,
                        std::size_t length) {
  std::string out;
  out.reserve(length);
  std::string previous;
  for (std::uint8_t counter = 1U; out.size() < length; ++counter) {
    previous.append(info);
    previous.push_back(static_cast<char>(counter));
    const auto block = foundation::hmac_sha256(prk, previous);
    out.append(reinterpret_cast<const char*>(block.bytes.data()),
               block.bytes.size());
    previous.clear();
  }
  out.resize(length);
  return out;
}

std::string hkdf_expand_label(std::string_view secret, std::string_view label,
                              std::string_view context, std::size_t length) {
  if (length > 0xFFFFU || label.size() > 0xFFU || context.size() > 0xFFU) {
    return {};
  }
  std::string info;
  info.push_back(static_cast<char>((length >> 8U) & 0xFFU));
  info.push_back(static_cast<char>(length & 0xFFU));
  const std::string full_label = "tls13 " + std::string(label);
  info.push_back(static_cast<char>(full_label.size()));
  info.append(full_label);
  info.push_back(static_cast<char>(context.size()));
  info.append(context);
  return hkdf_expand(secret, info, length);
}

std::string xor_nonce(std::string_view iv, std::uint64_t packet_number) {
  std::string nonce(iv);
  for (int i = 0; i < 8; ++i) {
    nonce[4U + static_cast<std::size_t>(i)] = static_cast<char>(
        static_cast<unsigned char>(nonce[4U + static_cast<std::size_t>(i)]) ^
        static_cast<unsigned char>((packet_number >> (56 - 8 * i)) & 0xFFU));
  }
  return nonce;
}

Result<void> validate_keys(const QuicKeys& keys) {
  if (keys.key.size() != 16U || keys.iv.size() != 12U ||
      keys.hp.size() != 16U) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: keys must be 16-byte key, 12-byte iv, 16-byte hp");
  }
  return {};
}

}  // namespace

Result<std::string> quic_hkdf_expand_label(std::string_view secret,
                                           std::string_view label,
                                           std::string_view context,
                                           std::size_t length) {
  if (length == 0U || length > 0xFFFFU || label.size() > 0xFFU ||
      context.size() > 0xFFU) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: invalid HKDF-Expand-Label parameters");
  }
  return hkdf_expand_label(secret, label, context, length);
}

Result<QuicInitialKeys> quic_initial_keys(std::string_view dest_connection_id,
                                          std::uint32_t version) {
  if (version != kQuicVersion1) {
    return Error(ErrorCode::kUnsupported, "QUIC: unsupported version");
  }
  if (dest_connection_id.empty() || dest_connection_id.size() > 20U) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: invalid Destination Connection ID length");
  }
  const std::string salt(reinterpret_cast<const char*>(kQuicInitialSaltV1),
                         kQuicInitialSaltSize);
  const std::string initial_secret =
      hkdf_extract(salt, dest_connection_id);
  QuicInitialKeys result;
  auto derive = [&](std::string_view label, QuicKeys& keys) {
    const std::string secret =
        hkdf_expand_label(initial_secret, label, {}, 32U);
    keys.key = hkdf_expand_label(secret, "quic key", {}, 16U);
    keys.iv = hkdf_expand_label(secret, "quic iv", {}, 12U);
    keys.hp = hkdf_expand_label(secret, "quic hp", {}, 16U);
  };
  derive("client in", result.client);
  derive("server in", result.server);
  return result;
}

Result<std::string> quic_aes128_ecb_encrypt(std::string_view key,
                                            std::string_view block) {
  if (key.size() != 16U || block.size() != 16U) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: AES-128-ECB requires 16-byte key and block");
  }
  Aes128 aes(key);
  std::string out(16U, '\0');
  aes.encrypt_block(reinterpret_cast<const std::uint8_t*>(block.data()),
                    reinterpret_cast<std::uint8_t*>(out.data()));
  return out;
}

Result<std::string> quic_aes128_gcm_encrypt(std::string_view key,
                                            std::string_view nonce,
                                            std::string_view aad,
                                            std::string_view plaintext) {
  if (key.size() != 16U || nonce.size() != 12U) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: AES-128-GCM requires 16-byte key and 12-byte nonce");
  }
  Aes128 aes(key);
  std::uint8_t h[16U] = {};
  aes.encrypt_block(h, h);
  std::uint8_t j0[16U] = {};
  std::memcpy(j0, nonce.data(), 12U);
  j0[15] = 1U;
  std::uint8_t counter[16U];
  std::memcpy(counter, j0, 16U);
  increment_counter(counter);
  std::string ciphertext = gctr(aes, counter, plaintext);
  std::uint8_t s[16U] = {};
  ghash(s, h, aad, ciphertext);
  std::uint8_t tag[16U] = {};
  aes.encrypt_block(j0, tag);
  for (std::size_t i = 0U; i < 16U; ++i) tag[i] ^= s[i];
  ciphertext.append(reinterpret_cast<const char*>(tag), 16U);
  return ciphertext;
}

Result<std::string> quic_aes128_gcm_decrypt(std::string_view key,
                                            std::string_view nonce,
                                            std::string_view aad,
                                            std::string_view ciphertext_with_tag) {
  if (key.size() != 16U || nonce.size() != 12U ||
      ciphertext_with_tag.size() < kQuicAeadTagSize) {
    return Error(ErrorCode::kInvalidArgument,
                 "QUIC: invalid AES-128-GCM decrypt parameters");
  }
  const std::size_t ct_size = ciphertext_with_tag.size() - kQuicAeadTagSize;
  const std::string_view ciphertext = ciphertext_with_tag.substr(0U, ct_size);
  const auto* provided_tag = reinterpret_cast<const std::uint8_t*>(
      ciphertext_with_tag.data() + ct_size);
  Aes128 aes(key);
  std::uint8_t h[16U] = {};
  aes.encrypt_block(h, h);
  std::uint8_t j0[16U] = {};
  std::memcpy(j0, nonce.data(), 12U);
  j0[15] = 1U;
  std::uint8_t s[16U] = {};
  ghash(s, h, aad, ciphertext);
  std::uint8_t expected_tag[16U] = {};
  aes.encrypt_block(j0, expected_tag);
  for (std::size_t i = 0U; i < 16U; ++i) expected_tag[i] ^= s[i];
  if (!constant_time_equal(expected_tag, provided_tag, 16U)) {
    return Error(ErrorCode::kFormat, "QUIC: AEAD authentication failed");
  }
  std::uint8_t counter[16U];
  std::memcpy(counter, j0, 16U);
  increment_counter(counter);
  return gctr(aes, counter, ciphertext);
}

Result<std::string> quic_header_protection_mask(std::string_view hp_key,
                                                std::string_view sample) {
  return quic_aes128_ecb_encrypt(hp_key, sample);
}

std::size_t quic_packet_number_length(std::uint64_t packet_number,
                                      std::uint64_t largest_acknowledged) {
  const std::uint64_t diff = packet_number >= largest_acknowledged
                                 ? packet_number - largest_acknowledged
                                 : largest_acknowledged - packet_number;
  if (diff < 0x80U) return 1U;
  if (diff < 0x8000U) return 2U;
  if (diff < 0x800000U) return 3U;
  return 4U;
}

std::string quic_encode_packet_number(std::uint64_t packet_number,
                                      std::size_t length) {
  std::string out;
  for (std::size_t i = 0U; i < length; ++i) {
    const int shift = static_cast<int>((length - 1U - i) * 8U);
    out.push_back(
        static_cast<char>((packet_number >> shift) & 0xFFU));
  }
  return out;
}

std::uint64_t quic_decode_packet_number(std::uint64_t truncated,
                                        std::size_t length,
                                        std::uint64_t largest_acknowledged) {
  const std::uint64_t modulus = 1ULL << (8U * length);
  const std::uint64_t half = modulus >> 1;
  const std::uint64_t expected = largest_acknowledged & ~(modulus - 1ULL);
  std::uint64_t pn = expected | (truncated & (modulus - 1ULL));
  if (pn + half <= largest_acknowledged) pn += modulus;
  else if (pn > largest_acknowledged + half && pn >= modulus) pn -= modulus;
  return pn;
}

Result<std::string> quic_protect_packet(const QuicKeys& keys,
                                        bool long_header,
                                        std::string_view header,
                                        std::size_t pn_offset,
                                        std::size_t pn_length,
                                        std::uint64_t packet_number,
                                        std::string_view payload) {
  auto valid = validate_keys(keys);
  if (!valid) return valid.error();
  if (pn_length < 1U || pn_length > 4U || pn_offset + pn_length > header.size()) {
    return Error(ErrorCode::kInvalidArgument, "QUIC: invalid packet number field");
  }
  const std::string nonce = xor_nonce(keys.iv, packet_number);
  auto ciphertext = quic_aes128_gcm_encrypt(keys.key, nonce, header, payload);
  if (!ciphertext) return ciphertext.error();
  std::string packet(header);
  packet.append(ciphertext.value());
  const std::size_t sample_offset = pn_offset + 4U;
  if (packet.size() < sample_offset + kQuicHeaderProtectionSampleSize) {
    return Error(ErrorCode::kInvalidArgument, "QUIC: packet too short for sample");
  }
  auto mask = quic_header_protection_mask(
      keys.hp, std::string_view(packet).substr(
                   sample_offset, kQuicHeaderProtectionSampleSize));
  if (!mask) return mask.error();
  const auto* m = reinterpret_cast<const std::uint8_t*>(mask.value().data());
  auto* p = reinterpret_cast<std::uint8_t*>(packet.data());
  p[0] ^= static_cast<std::uint8_t>(m[0] & (long_header ? 0x0FU : 0x1FU));
  for (std::size_t i = 0U; i < pn_length; ++i) {
    p[pn_offset + i] ^= m[1U + i];
  }
  return packet;
}

Result<QuicUnprotectedPacket> quic_unprotect_packet(
    const QuicKeys& keys, bool long_header, std::string_view packet,
    std::size_t pn_offset, std::uint64_t largest_acknowledged) {
  auto valid = validate_keys(keys);
  if (!valid) return valid.error();
  const std::size_t sample_offset = pn_offset + 4U;
  // RFC 9001 5.4.2: the 16-byte HP sample starts 4 bytes after the packet
  // number and may overlap the ciphertext (including its AEAD tag).
  if (packet.size() < sample_offset + kQuicHeaderProtectionSampleSize ||
      pn_offset == 0U) {
    return Error(ErrorCode::kInvalidArgument, "QUIC: protected packet too short");
  }
  auto mask = quic_header_protection_mask(
      keys.hp, packet.substr(sample_offset, kQuicHeaderProtectionSampleSize));
  if (!mask) return mask.error();
  const auto* m = reinterpret_cast<const std::uint8_t*>(mask.value().data());
  const std::uint8_t first = static_cast<std::uint8_t>(packet[0]) ^
                             static_cast<std::uint8_t>(m[0] &
                                                       (long_header ? 0x0FU : 0x1FU));
  const std::size_t pn_length = (first & 0x03U) + 1U;
  const std::size_t pn_end = pn_offset + pn_length;
  if (packet.size() < pn_end + kQuicAeadTagSize) {
    return Error(ErrorCode::kInvalidArgument, "QUIC: protected packet too short");
  }
  QuicUnprotectedPacket result;
  result.pn_length = pn_length;
  result.header.assign(packet.substr(0U, pn_end));
  auto* h = reinterpret_cast<std::uint8_t*>(result.header.data());
  h[0] = first;
  for (std::size_t i = 0U; i < pn_length; ++i) {
    h[pn_offset + i] ^= m[1U + i];
  }
  std::uint64_t truncated = 0U;
  for (std::size_t i = 0U; i < pn_length; ++i) {
    truncated = (truncated << 8) |
                static_cast<std::uint64_t>(h[pn_offset + i]);
  }
  result.packet_number =
      quic_decode_packet_number(truncated, pn_length, largest_acknowledged);
  const std::string nonce = xor_nonce(keys.iv, result.packet_number);
  auto plaintext = quic_aes128_gcm_decrypt(
      keys.key, nonce, result.header, packet.substr(pn_end));
  if (!plaintext) return plaintext.error();
  result.payload = std::move(plaintext.value());
  return result;
}

}  // namespace apparch::platform
