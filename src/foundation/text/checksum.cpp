#include "foundation/text/checksum.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <string>

namespace apparch::foundation {
namespace {

// First 32 bits of the fractional parts of the cube roots of the first 64
// primes (FIPS 180-4).
constexpr std::array<std::uint32_t, 8> kInitialState = {
    0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
    0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};

constexpr std::array<std::uint32_t, 64> kRoundConstants = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU,
    0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U,
    0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U,
    0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U,
    0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
    0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
    0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U,
    0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U, 0x1e376c08U,
    0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU,
    0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};

constexpr std::uint32_t rotr(std::uint32_t value, int count) noexcept {
  return (value >> count) | (value << (32 - count));
}

void compress(std::array<std::uint32_t, 8>& state,
              const std::uint8_t* block) noexcept {
  std::array<std::uint32_t, 64> schedule{};
  for (std::size_t index = 0; index < 16U; ++index) {
    const std::size_t offset = index * 4U;
    schedule[index] =
        (static_cast<std::uint32_t>(block[offset]) << 24U) |
        (static_cast<std::uint32_t>(block[offset + 1U]) << 16U) |
        (static_cast<std::uint32_t>(block[offset + 2U]) << 8U) |
        static_cast<std::uint32_t>(block[offset + 3U]);
  }
  for (std::size_t index = 16U; index < 64U; ++index) {
    const std::uint32_t previous = schedule[index - 15U];
    const std::uint32_t recent = schedule[index - 2U];
    const std::uint32_t s0 =
        rotr(previous, 7) ^ rotr(previous, 18) ^ (previous >> 3U);
    const std::uint32_t s1 =
        rotr(recent, 17) ^ rotr(recent, 19) ^ (recent >> 10U);
    schedule[index] = schedule[index - 16U] + s0 + schedule[index - 7U] + s1;
  }

  std::uint32_t a = state[0];
  std::uint32_t b = state[1];
  std::uint32_t c = state[2];
  std::uint32_t d = state[3];
  std::uint32_t e = state[4];
  std::uint32_t f = state[5];
  std::uint32_t g = state[6];
  std::uint32_t h = state[7];

  for (std::size_t index = 0; index < 64U; ++index) {
    const std::uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
    const std::uint32_t choice = (e & f) ^ (~e & g);
    const std::uint32_t temp1 = h + s1 + choice + kRoundConstants[index] +
                                schedule[index];
    const std::uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
    const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
    const std::uint32_t temp2 = s0 + majority;

    h = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
  }

  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
}

}  // namespace

std::string Sha256Digest::hex() const {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string result;
  result.reserve(bytes.size() * 2U);
  for (const std::uint8_t byte : bytes) {
    result.push_back(kDigits[(byte >> 4U) & 0x0FU]);
    result.push_back(kDigits[byte & 0x0FU]);
  }
  return result;
}

Sha256Stream::Sha256Stream() : state_(kInitialState) {}

void Sha256Stream::update(std::string_view data) {
  total_bytes_ += data.size();
  std::size_t offset = 0;
  while (offset < data.size()) {
    const std::size_t take =
        std::min<std::size_t>(64U - block_used_, data.size() - offset);
    std::memcpy(block_.data() + block_used_, data.data() + offset, take);
    block_used_ += take;
    offset += take;
    if (block_used_ == 64U) {
      compress(state_, block_.data());
      block_used_ = 0;
    }
  }
}

Sha256Digest Sha256Stream::finish() {
  const std::uint64_t bit_length = total_bytes_ * 8U;
  block_[block_used_++] = 0x80U;
  if (block_used_ > 56U) {
    while (block_used_ < 64U) block_[block_used_++] = 0U;
    compress(state_, block_.data());
    block_used_ = 0;
  }
  while (block_used_ < 56U) block_[block_used_++] = 0U;
  for (int shift = 56; shift >= 0; shift -= 8) {
    block_[block_used_++] =
        static_cast<std::uint8_t>((bit_length >> shift) & 0xFFU);
  }
  compress(state_, block_.data());

  Sha256Digest digest;
  for (std::size_t index = 0; index < 8U; ++index) {
    digest.bytes[index * 4U] =
        static_cast<std::uint8_t>((state_[index] >> 24U) & 0xFFU);
    digest.bytes[index * 4U + 1U] =
        static_cast<std::uint8_t>((state_[index] >> 16U) & 0xFFU);
    digest.bytes[index * 4U + 2U] =
        static_cast<std::uint8_t>((state_[index] >> 8U) & 0xFFU);
    digest.bytes[index * 4U + 3U] =
        static_cast<std::uint8_t>(state_[index] & 0xFFU);
  }
  state_ = kInitialState;
  block_used_ = 0;
  total_bytes_ = 0;
  return digest;
}

Sha256Digest sha256(std::string_view data) {
  Sha256Stream stream;
  stream.update(data);
  return stream.finish();
}

std::string sha256_hex(std::string_view data) { return sha256(data).hex(); }

Sha256Digest hmac_sha256(std::string_view key, std::string_view data) {
  // RFC 2104: H(K XOR opad, H(K XOR ipad, data)). Keys longer than one block
  // are hashed first; shorter keys are zero-padded to the 64-byte block size.
  std::string effective_key(key);
  if (effective_key.size() > 64U) {
    const Sha256Digest shortened = sha256(effective_key);
    effective_key.assign(reinterpret_cast<const char*>(shortened.bytes.data()),
                         shortened.bytes.size());
  }
  effective_key.resize(64U, '\0');

  std::string inner_pad = effective_key;
  std::string outer_pad = effective_key;
  for (std::size_t index = 0; index < inner_pad.size(); ++index) {
    inner_pad[index] = static_cast<char>(
        static_cast<unsigned char>(inner_pad[index]) ^ 0x36U);
    outer_pad[index] = static_cast<char>(
        static_cast<unsigned char>(outer_pad[index]) ^ 0x5CU);
  }

  inner_pad.append(data);
  const Sha256Digest inner = sha256(inner_pad);
  outer_pad.append(reinterpret_cast<const char*>(inner.bytes.data()),
                   inner.bytes.size());
  return sha256(outer_pad);
}

std::string hmac_sha256_hex(std::string_view key, std::string_view data) {
  return hmac_sha256(key, data).hex();
}

}  // namespace apparch::foundation
