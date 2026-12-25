#pragma once

// Minimal decoded-frame transport for feeding MediaPlayer from a network
// stream. This deliberately carries already decoded MediaSample frames; it is
// not an RTP payload format for H.264/Opus and does not negotiate codecs. Use
// it for low-rate demos, remote rendering and tests. Production codec streams
// still need a real demuxer/decoder before this layer.

#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "foundation/core/result.hpp"
#include "platform/media_source.hpp"
#include "platform/jitter_buffer.hpp"
#include "platform/rtp.hpp"
#include "platform/socket.hpp"
#include "platform/srtp.hpp"

namespace apparch::platform {

struct RtpMediaOptions {
  std::uint8_t payload_type = 96U;
  std::uint32_t clock_rate = 90000U;
  // Zero lets the sender pick a random SSRC; a non-zero value also makes the
  // receiver accept only that source.
  std::uint32_t ssrc = 0U;
  int receive_timeout_ms = 50;
  std::size_t max_pending = 64U;
  bool has_video = true;
  bool has_audio = false;
  int width = 0;
  int height = 0;
  int sample_rate = 0;
  int channels = 0;
  // When set, RTP/RTCP packets are protected with SRTP using `srtp_suite`
  // (AES-128-CM + HMAC-SHA1-80 by default, or AEAD_AES_128_GCM). Both endpoints
  // must be configured with matching keys and suite. The sender's ROC starts
  // at 0; the receiver estimates it per RFC 3711.
  std::optional<SrtpKeys> srtp_keys;
  SrtpSuite srtp_suite = SrtpSuite::kAes128CmSha1_80;
  // Non-zero enables the receiver playout jitter buffer with this target
  // delay in milliseconds. 0 keeps the original "deliver as soon as decoded"
  // behaviour. Only the receiving side uses it.
  int jitter_delay_ms = 0;
  JitterBufferOptions jitter_options;
};

// CRC-checked little-endian serialization of one decoded MediaSample.
foundation::Result<std::string> encode_media_sample(const MediaSample& sample);
foundation::Result<MediaSample> decode_media_sample(std::string_view payload);

// Sends decoded samples as RTP packets and can emit a matching RTCP SR.
class RtpMediaSender final {
 public:
  ~RtpMediaSender();
  RtpMediaSender(RtpMediaSender&&) noexcept;
  RtpMediaSender& operator=(RtpMediaSender&&) noexcept;

  static foundation::Result<RtpMediaSender> create(
      UdpSocket& socket, Endpoint target,
      const RtpMediaOptions& options = {});

  foundation::Result<void> send(const MediaSample& sample);
  foundation::Result<void> send_sender_report(std::int64_t unix_ms);

  std::uint32_t ssrc() const noexcept;
  std::uint16_t sequence() const noexcept;

 private:
  RtpMediaSender();
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// MediaSource backed by one UDP socket. read_next() returns kTimeout when no
// complete sample is ready so MediaPlayer can keep checking its stop flag.
class RtpMediaSource final : public MediaSource {
 public:
  ~RtpMediaSource() override;

  RtpMediaSource(const RtpMediaSource&) = delete;
  RtpMediaSource& operator=(const RtpMediaSource&) = delete;

  static foundation::Result<std::unique_ptr<RtpMediaSource>> bind(
      const Endpoint& local, const RtpMediaOptions& options = {});

  const MediaInfo& info() const noexcept override;
  foundation::Result<MediaSample> read_next() override;
  void cancel() noexcept override;
  foundation::Result<void> seek(std::int64_t position_ms) override;

  std::uint16_t port() const noexcept;
  std::uint32_t ssrc() const noexcept;
  // Sends one RTCP RR to the last RTP sender seen. No-op until one arrives.
  foundation::Result<void> send_receiver_report();

 private:
  RtpMediaSource();
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
