#pragma once

// RTP payload formats and RTCP feedback helpers used by WebRTC media:
// - Opus RTP payload format (RFC 7587): TOC parsing, frame duration and
//   shortest-packing of one or more frames into one RTP payload.
// - H.264 RTP payload format (RFC 6184): STAP-A aggregation and FU-A
//   fragmentation of one access unit into RTP payloads, plus a stateful
//   receiver-side depacketizer that reassembles NAL units.
// - RFC 8285 header extensions: one-byte (0xBEDE) and two-byte (0x1000..0x100F)
//   extension item encoding/decoding.
// - RTCP feedback FCI builders/parsers for NACK (RTPFB fmt=1), PLI (PSFB fmt=1)
//   and FIR (PSFB fmt=4), RFC 4585 / RFC 5104.
//
// All helpers are pure wire-format codecs with no sockets, encryption or
// background threads. Callers supply the RTP/RTCP transport (e.g.
// WebRtcSession) and decide how to react to reconstructed frames or feedback.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/rtp.hpp"

namespace apparch::platform {

// RFC 8285 header extension profiles.
constexpr std::uint16_t kRtpOneByteExtensionProfile = 0xBEDEU;
constexpr std::uint16_t kRtpTwoByteExtensionProfile = 0x1000U;
constexpr std::uint8_t kRtpExtensionIdOneByteMax = 14U;
constexpr std::uint8_t kRtpExtensionIdTwoByteMax = 255U;

struct RtpExtensionItem {
  std::uint8_t id = 0U;
  std::string value;

  bool operator==(const RtpExtensionItem& o) const noexcept {
    return id == o.id && value == o.value;
  }
};

// Parses RFC 8285 one-byte (0xBEDE) and two-byte (0x1000..0x100F) extension
// items. Returns an empty vector when the packet has no extension. One-byte
// padding (0x00) is skipped and id=15 terminates one-byte parsing; two-byte
// all-zero padding terminates two-byte parsing. Returns kFormat on malformed
// item lengths or non-zero trailing bytes.
foundation::Result<std::vector<RtpExtensionItem>> rtp_parse_extensions(
    const RtpPacket& packet);

// Writes `items` into `packet` as a one-byte extension when profile is 0xBEDE
// and all ids/values fit (id 1..14, value 0..15 bytes), otherwise as a two-byte
// extension (profile 0x1000, id 1..255, value 0..255 bytes). Replaces any
// existing extension. Returns kInvalidArgument on invalid ids/lengths.
foundation::Result<void> rtp_write_extensions(
    RtpPacket& packet, const std::vector<RtpExtensionItem>& items);

// Opus RTP payload format (RFC 7587).
constexpr std::size_t kOpusMaxFramesPerPacket = 48U;

// Two times the frame duration in milliseconds (2.5ms -> 5, 10ms -> 20,
// 60ms -> 120). Returns 0 for an invalid TOC config (>= 32).
std::uint32_t opus_frame_duration_x2_ms(std::uint8_t config) noexcept;

struct OpusRtpPayload {
  std::uint8_t config = 0U;       // TOC bits 7..3 (0..31)
  bool stereo = false;            // TOC bit 2 (s)
  std::uint8_t code = 0U;         // TOC code 0..3
  std::uint32_t duration_x2_ms = 0U;  // total frame duration in 0.5ms units
  std::vector<std::string> frames;

  bool operator==(const OpusRtpPayload& o) const noexcept {
    return config == o.config && stereo == o.stereo && code == o.code &&
           duration_x2_ms == o.duration_x2_ms && frames == o.frames;
  }
};

// Chooses the shortest valid RFC 7587 code (0..3) for `frames` (1..48 non-empty
// frames) and returns the complete RTP payload beginning with the TOC byte.
foundation::Result<std::string> opus_rtp_pack(
    const std::vector<std::string>& frames, std::uint8_t config, bool stereo);

// Parses an Opus RTP payload into TOC metadata and individual frames.
foundation::Result<OpusRtpPayload> opus_rtp_unpack(std::string_view payload);

// H.264 RTP payload format (RFC 6184, non-interleaved mode).
constexpr std::uint8_t kH264NalTypeSingleMax = 23U;
constexpr std::uint8_t kH264NalTypeStapA = 24U;
constexpr std::uint8_t kH264NalTypeFuA = 28U;
constexpr std::uint8_t kH264NalTypeFuB = 29U;

// Packetizes one access unit (a list of NAL units without Annex-B start codes,
// each with forbidden_zero_bit=0 and type 1..23) into RTP payloads of at most
// `max_payload_bytes` (>= 3). Small NALs are greedily aggregated with STAP-A;
// larger NALs are split into FU-A fragments.
foundation::Result<std::vector<std::string>> h264_packetize_frame(
    const std::vector<std::string>& nals, std::size_t max_payload_bytes);

struct H264AccessUnit {
  std::uint32_t timestamp = 0U;
  std::vector<std::string> nals;

  bool operator==(const H264AccessUnit& o) const noexcept {
    return timestamp == o.timestamp && nals == o.nals;
  }
};

// Reassembles STAP-A, FU-A and single-NAL packets into access units sharing an
// RTP timestamp. A complete access unit is emitted when the RTP marker bit is
// set (or when a new timestamp arrives). Invalid wire formats return kFormat;
// out-of-order/orphaned FU-A fragments are dropped (counted in
// dropped_malformed()) and return an empty optional. An incomplete FU-A
// sequence is discarded when a new timestamp or non-FU-A packet arrives
// (counted in dropped_incomplete()).
class H264Depacketizer final {
 public:
  explicit H264Depacketizer(std::size_t max_nals_per_frame = 256U);

  foundation::Result<std::optional<H264AccessUnit>> push(
      const RtpPacket& packet);

  std::uint64_t dropped_incomplete() const noexcept;
  std::uint64_t dropped_malformed() const noexcept;

 private:
  struct FragmentState {
    std::uint32_t timestamp = 0U;
    std::uint16_t last_sequence = 0U;
    std::string nal;
    std::uint8_t type = 0U;
    std::uint8_t nri = 0U;
    bool active = false;
  };
  struct AccessUnitState {
    std::uint32_t timestamp = 0U;
    std::vector<std::string> nals;
    bool active = false;
  };

  std::size_t max_nals_per_frame_ = 256U;
  FragmentState fragment_;
  AccessUnitState unit_;
  std::uint64_t dropped_incomplete_ = 0U;
  std::uint64_t dropped_malformed_ = 0U;
};

// RTCP feedback format codes and FCI wire helpers.
constexpr std::uint8_t kRtcpFmtNack = 1U;  // RTPFB fmt=1 (RFC 4585)
constexpr std::uint8_t kRtcpFmtPli = 1U;   // PSFB fmt=1 (RFC 4585)
constexpr std::uint8_t kRtcpFmtFir = 4U;   // PSFB fmt=4 (RFC 5104)

struct RtcpNackPair {
  std::uint16_t pid = 0U;  // first lost sequence number
  std::uint16_t blp = 0U;  // bit i set => pid + 1 + i also lost

  bool operator==(const RtcpNackPair& o) const noexcept {
    return pid == o.pid && blp == o.blp;
  }
};

struct RtcpFirEntry {
  std::uint32_t ssrc = 0U;
  std::uint8_t sequence_number = 0U;

  bool operator==(const RtcpFirEntry& o) const noexcept {
    return ssrc == o.ssrc && sequence_number == o.sequence_number;
  }
};

// Packs RTP sequence numbers into PID/BLP pairs (4 bytes each), deduplicated
// and ordered with 16-bit wrap-around handled relative to the first sequence.
foundation::Result<std::string> rtcp_build_nack_fci(
    const std::vector<std::uint16_t>& sequence_numbers);
foundation::Result<std::vector<RtcpNackPair>> rtcp_parse_nack_fci(
    std::string_view fci);
std::vector<std::uint16_t> rtcp_nack_pair_sequences(const RtcpNackPair& pair);

// Packs/unpacks FIR FCI entries (8 bytes each: SSRC, seq number, 3 reserved).
foundation::Result<std::string> rtcp_build_fir_fci(
    const std::vector<RtcpFirEntry>& entries);
foundation::Result<std::vector<RtcpFirEntry>> rtcp_parse_fir_fci(
    std::string_view fci);

}  // namespace apparch::platform
