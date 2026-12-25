#include "platform/net_player.hpp"

#include <algorithm>
#include <optional>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <limits>
#include <mutex>
#include <utility>

#include "foundation/core/bytes.hpp"
#include "foundation/system/random.hpp"
#include "foundation/text/checksum.hpp"

namespace apparch::platform {

namespace {

using foundation::BinaryReader;
using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

constexpr char kSampleMagic[4] = {'A', 'M', 'F', 'S'};
constexpr std::uint8_t kSampleVersion = 1U;
constexpr std::uint8_t kKindVideo = 1U;
constexpr std::uint8_t kKindAudio = 2U;
constexpr std::uint8_t kKindEndOfStream = 3U;
constexpr std::size_t kSampleHeaderBytes = 28U;
constexpr std::size_t kSampleChecksumBytes = 4U;

void append_u8(std::string* out, std::uint8_t value) {
  out->push_back(static_cast<char>(value));
}

void append_u16(std::string* out, std::uint16_t value) {
  out->push_back(static_cast<char>(value & 0xFFU));
  out->push_back(static_cast<char>((value >> 8U) & 0xFFU));
}

void append_u32(std::string* out, std::uint32_t value) {
  for (int i = 0; i < 4; ++i) {
    out->push_back(static_cast<char>((value >> (i * 8)) & 0xFFU));
  }
}

void append_u64(std::string* out, std::uint64_t value) {
  for (int i = 0; i < 8; ++i) {
    out->push_back(static_cast<char>((value >> (i * 8)) & 0xFFU));
  }
}

template <typename T, typename Bits>
T from_bits(Bits bits) {
  static_assert(sizeof(T) == sizeof(Bits), "bit width mismatch");
  T value{};
  std::memcpy(&value, &bits, sizeof(value));
  return value;
}

std::int64_t steady_us() {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::int64_t unix_ms_now() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

Error invalid(const char* function, std::string_view text) {
  return Error(ErrorCode::kInvalidArgument,
               std::string(function) + ": " + std::string(text));
}

Error malformed(const char* function, std::string_view text) {
  return Error(ErrorCode::kFormat,
               std::string(function) + ": " + std::string(text));
}

std::uint32_t random_ssrc() {
  auto bytes = foundation::secure_random_bytes(4U);
  if (!bytes || bytes.value().size() != 4U) return 0xA5A5A5A5U;
  std::uint32_t value = 0U;
  std::memcpy(&value, bytes.value().data(), sizeof(value));
  return value == 0U ? 1U : value;
}

}  // namespace

Result<std::string> encode_media_sample(const MediaSample& sample) {
  std::uint8_t kind = 0U;
  const void* payload_data = nullptr;
  std::size_t payload_size = 0U;
  std::int64_t timestamp_ms = 0;
  std::int32_t field_a = 0;
  std::int32_t field_b = 0;
  switch (sample.kind) {
    case SampleKind::kVideo:
      kind = kKindVideo;
      timestamp_ms = sample.video.timestamp_ms;
      field_a = sample.video.width;
      field_b = sample.video.height;
      payload_data = sample.video.pixels.data();
      payload_size = sample.video.pixels.size();
      break;
    case SampleKind::kAudio:
      kind = kKindAudio;
      timestamp_ms = sample.audio.timestamp_ms;
      field_a = sample.audio.sample_rate;
      field_b = sample.audio.channels;
      payload_data = sample.audio.samples.data();
      payload_size = sample.audio.samples.size();
      break;
    case SampleKind::kEndOfStream:
      kind = kKindEndOfStream;
      break;
    case SampleKind::kTimeout:
      return invalid(__func__, "timeout samples are local-only");
  }
  if (payload_size > std::numeric_limits<std::uint32_t>::max()) {
    return invalid(__func__, "media sample payload is too large");
  }

  std::string out;
  out.reserve(kSampleHeaderBytes + payload_size + kSampleChecksumBytes);
  out.append(kSampleMagic, sizeof(kSampleMagic));
  append_u8(&out, kSampleVersion);
  append_u8(&out, kind);
  append_u16(&out, 0U);
  append_u64(&out, static_cast<std::uint64_t>(timestamp_ms));
  append_u32(&out, static_cast<std::uint32_t>(field_a));
  append_u32(&out, static_cast<std::uint32_t>(field_b));
  append_u32(&out, static_cast<std::uint32_t>(payload_size));
  if (payload_size > 0U) {
    out.append(static_cast<const char*>(payload_data), payload_size);
  }
  const std::uint32_t checksum = foundation::crc32(out);
  append_u32(&out, checksum);
  return out;
}

Result<MediaSample> decode_media_sample(std::string_view payload) {
  const std::size_t minimum =
      kSampleHeaderBytes + kSampleChecksumBytes;
  if (payload.size() < minimum) {
    return malformed(__func__, "media sample is too short");
  }
  const std::uint32_t expected =
      static_cast<std::uint8_t>(payload[payload.size() - 4U]) |
      (static_cast<std::uint32_t>(
           static_cast<std::uint8_t>(payload[payload.size() - 3U])) << 8U) |
      (static_cast<std::uint32_t>(
           static_cast<std::uint8_t>(payload[payload.size() - 2U])) << 16U) |
      (static_cast<std::uint32_t>(
           static_cast<std::uint8_t>(payload[payload.size() - 1U])) << 24U);
  if (foundation::crc32(payload.substr(0U, payload.size() - 4U)) != expected) {
    return malformed(__func__, "media sample checksum mismatch");
  }

  const auto* data = reinterpret_cast<const std::uint8_t*>(payload.data());
  BinaryReader reader(data, payload.size());
  std::array<std::uint8_t, 4> magic{};
  for (std::uint8_t& byte : magic) {
    if (!reader.read_u8(byte)) return malformed(__func__, "truncated sample");
  }
  if (std::memcmp(magic.data(), kSampleMagic, magic.size()) != 0) {
    return malformed(__func__, "bad media sample magic");
  }
  std::uint8_t version = 0U;
  std::uint8_t kind = 0U;
  std::uint16_t reserved = 0U;
  std::uint64_t timestamp_bits = 0U;
  std::uint32_t field_a = 0U;
  std::uint32_t field_b = 0U;
  std::uint32_t payload_size = 0U;
  if (!reader.read_u8(version) || !reader.read_u8(kind) ||
      !reader.read_u16_le(reserved) || !reader.read_u64_le(timestamp_bits) ||
      !reader.read_u32_le(field_a) || !reader.read_u32_le(field_b) ||
      !reader.read_u32_le(payload_size)) {
    return malformed(__func__, "truncated media sample header");
  }
  if (version != kSampleVersion || reserved != 0U) {
    return malformed(__func__, "unsupported media sample version");
  }
  if (payload_size > payload.size() - minimum) {
    return malformed(__func__, "media sample payload length mismatch");
  }

  MediaSample sample;
  const std::string_view bytes(payload.data() + kSampleHeaderBytes,
                               payload_size);
  const std::int64_t timestamp =
      from_bits<std::int64_t>(timestamp_bits);
  switch (kind) {
    case kKindVideo:
      sample.kind = SampleKind::kVideo;
      sample.video.width = from_bits<std::int32_t>(field_a);
      sample.video.height = from_bits<std::int32_t>(field_b);
      sample.video.timestamp_ms = timestamp;
      sample.video.pixels.assign(bytes.begin(), bytes.end());
      break;
    case kKindAudio:
      sample.kind = SampleKind::kAudio;
      sample.audio.sample_rate = from_bits<std::int32_t>(field_a);
      sample.audio.channels = from_bits<std::int32_t>(field_b);
      sample.audio.timestamp_ms = timestamp;
      sample.audio.samples.assign(bytes.begin(), bytes.end());
      break;
    case kKindEndOfStream:
      sample.kind = SampleKind::kEndOfStream;
      break;
    default:
      return malformed(__func__, "unknown media sample kind");
  }
  return sample;
}

struct RtpMediaSender::Impl {
  UdpSocket* socket = nullptr;
  Endpoint target;
  RtpMediaOptions options;
  std::optional<SrtpContext> srtp;
  std::uint32_t ssrc = 0U;
  std::uint16_t sequence = 0U;
  std::uint32_t packet_count = 0U;
  std::uint32_t octet_count = 0U;
  std::uint32_t last_rtp_timestamp = 0U;
};

RtpMediaSender::RtpMediaSender() = default;
RtpMediaSender::~RtpMediaSender() = default;
RtpMediaSender::RtpMediaSender(RtpMediaSender&&) noexcept = default;
RtpMediaSender& RtpMediaSender::operator=(RtpMediaSender&&) noexcept = default;

Result<RtpMediaSender> RtpMediaSender::create(
    UdpSocket& socket, Endpoint target, const RtpMediaOptions& options) {
  if (options.clock_rate == 0U) {
    return invalid(__func__, "RTP clock rate must be positive");
  }
  if (options.payload_type > 0x7FU) {
    return invalid(__func__, "RTP payload type must fit in 7 bits");
  }
  RtpMediaSender sender;
  sender.impl_ = std::make_unique<Impl>();
  sender.impl_->socket = &socket;
  sender.impl_->target = std::move(target);
  sender.impl_->options = options;
  sender.impl_->ssrc = options.ssrc == 0U ? random_ssrc() : options.ssrc;
  if (options.srtp_keys.has_value()) {
    sender.impl_->srtp.emplace(options.srtp_keys.value(), options.srtp_suite);
  }
  return sender;
}

Result<void> RtpMediaSender::send(const MediaSample& sample) {
  if (impl_ == nullptr || impl_->socket == nullptr) {
    return invalid(__func__, "RTP sender is not open");
  }
  auto encoded = encode_media_sample(sample);
  if (!encoded) return encoded.error();

  std::int64_t timestamp_ms = 0;
  if (sample.kind == SampleKind::kVideo) timestamp_ms = sample.video.timestamp_ms;
  if (sample.kind == SampleKind::kAudio) timestamp_ms = sample.audio.timestamp_ms;
  const std::uint32_t rtp_timestamp = static_cast<std::uint32_t>(
      static_cast<std::uint64_t>(std::max<std::int64_t>(0, timestamp_ms)) *
      impl_->options.clock_rate / 1000U);

  RtpPacket packet;
  packet.payload_type = impl_->options.payload_type;
  packet.marker = sample.kind != SampleKind::kAudio;
  packet.sequence = impl_->sequence++;
  packet.timestamp = rtp_timestamp;
  packet.ssrc = impl_->ssrc;
  packet.payload = std::move(encoded.value());

  auto wire = encode_rtp(packet);
  if (!wire) return wire.error();
  if (impl_->srtp.has_value()) {
    auto protected_wire = impl_->srtp->protect_rtp(wire.value());
    if (!protected_wire) return protected_wire.error();
    wire = std::move(protected_wire);
  }
  auto sent = impl_->socket->send_to(impl_->target, wire.value().data(),
                                     wire.value().size());
  if (!sent) return sent.error();
  ++impl_->packet_count;
  impl_->octet_count += static_cast<std::uint32_t>(packet.payload.size());
  impl_->last_rtp_timestamp = rtp_timestamp;
  return {};
}

Result<void> RtpMediaSender::send_sender_report(std::int64_t unix_ms) {
  if (impl_ == nullptr || impl_->socket == nullptr) {
    return invalid(__func__, "RTP sender is not open");
  }
  RtcpSenderReport report;
  report.ssrc = impl_->ssrc;
  report.ntp_timestamp = ntp_from_unix_ms(unix_ms);
  report.rtp_timestamp = impl_->last_rtp_timestamp;
  report.packet_count = impl_->packet_count;
  report.octet_count = impl_->octet_count;
  auto wire = encode_rtcp_sr(report);
  if (!wire) return wire.error();
  if (impl_->srtp.has_value()) {
    auto protected_wire = impl_->srtp->protect_rtcp(wire.value());
    if (!protected_wire) return protected_wire.error();
    wire = std::move(protected_wire);
  }
  auto sent = impl_->socket->send_to(impl_->target, wire.value().data(),
                                     wire.value().size());
  if (!sent) return sent.error();
  return {};
}

std::uint32_t RtpMediaSender::ssrc() const noexcept {
  return impl_ == nullptr ? 0U : impl_->ssrc;
}

std::uint16_t RtpMediaSender::sequence() const noexcept {
  return impl_ == nullptr ? 0U : impl_->sequence;
}

struct RtpMediaSource::Impl {
  std::unique_ptr<UdpSocket> socket;
  RtpMediaOptions options;
  std::optional<SrtpContext> srtp;
  JitterBuffer playout;
  bool use_jitter = false;
  MediaInfo info;
  std::uint32_t ssrc = 0U;
  RtpReorder reorder;
  std::deque<MediaSample> ready;
  std::atomic<bool> cancelled{false};
  mutable std::mutex mutex;
  Endpoint remote;
  std::uint32_t remote_ssrc = 0U;
  bool have_remote = false;
  bool have_sequence = false;
  std::uint32_t cycles = 0U;
  std::uint16_t base_sequence = 0U;
  std::uint32_t extended_max = 0U;
  std::uint32_t received = 0U;
  bool have_transit = false;
  std::int32_t previous_transit = 0;
  std::uint32_t jitter = 0U;
  bool have_sr = false;
  std::uint32_t last_sr_timestamp = 0U;
  std::int64_t last_sr_ms = 0;
  std::uint64_t dropped_samples = 0U;

  void track_sequence(const RtpPacket& packet) {
    if (!have_sequence) {
      have_sequence = true;
      base_sequence = packet.sequence;
      extended_max = packet.sequence;
      cycles = 0U;
    } else if (packet.sequence < static_cast<std::uint16_t>(extended_max) &&
               static_cast<std::uint16_t>(extended_max - packet.sequence) >
                   0x8000U) {
      ++cycles;
    }
    const std::uint32_t extended =
        (cycles << 16U) | packet.sequence;
    if (!have_sequence || extended > extended_max) extended_max = extended;
    ++received;
    remote_ssrc = packet.ssrc;
  }

  void track_jitter(const RtpPacket& packet) {
    const std::int32_t transit = static_cast<std::int32_t>(
        steady_us() -
        static_cast<std::int64_t>(packet.timestamp) * 1000000LL /
            static_cast<std::int64_t>(options.clock_rate));
    if (have_transit) {
      const std::int32_t distance =
          transit >= previous_transit ? transit - previous_transit
                                      : previous_transit - transit;
      jitter += static_cast<std::uint32_t>(
          (static_cast<std::int64_t>(distance) -
           static_cast<std::int64_t>(jitter)) /
          16);
    }
    previous_transit = transit;
    have_transit = true;
  }

  // Pulls the media timestamp out of a decoded sample (video or audio).
  static std::int64_t sample_timestamp(const MediaSample& sample) {
    return sample.kind == SampleKind::kAudio ? sample.audio.timestamp_ms
                                             : sample.video.timestamp_ms;
  }

  void drain(Result<std::string>* error) {
    RtpPacket packet;
    while (reorder.next(&packet)) {
      auto decoded = decode_media_sample(packet.payload);
      if (!decoded) {
        ++dropped_samples;
        if (error != nullptr && !error->ok()) *error = decoded.error();
        continue;
      }
      if (use_jitter) {
        playout.push(decoded.value(), sample_timestamp(decoded.value()));
      } else {
        ready.push_back(std::move(decoded.value()));
      }
    }
  }

  // Returns the next due sample from the jitter buffer at the current time.
  std::optional<MediaSample> take_playout() {
    return playout.next(steady_us() / 1000LL);
  }
};

RtpMediaSource::RtpMediaSource() = default;
RtpMediaSource::~RtpMediaSource() = default;

Result<std::unique_ptr<RtpMediaSource>> RtpMediaSource::bind(
    const Endpoint& local, const RtpMediaOptions& options) {
  if (options.clock_rate == 0U) {
    return invalid(__func__, "RTP clock rate must be positive");
  }
  if (options.payload_type > 0x7FU) {
    return invalid(__func__, "RTP payload type must fit in 7 bits");
  }
  auto socket = UdpSocket::bind(local);
  if (!socket) return socket.error();

  std::unique_ptr<RtpMediaSource> source(new RtpMediaSource());
  source->impl_ = std::make_unique<Impl>();
  source->impl_->socket = std::move(socket).take();
  source->impl_->options = options;
  source->impl_->ssrc = options.ssrc == 0U ? random_ssrc() : options.ssrc;
  if (options.srtp_keys.has_value()) {
    source->impl_->srtp.emplace(options.srtp_keys.value(), options.srtp_suite);
  }
  if (options.jitter_delay_ms > 0) {
    JitterBufferOptions jitter = options.jitter_options;
    jitter.target_delay_ms = options.jitter_delay_ms;
    source->impl_->playout = JitterBuffer(jitter);
    source->impl_->use_jitter = true;
  }
  source->impl_->reorder = RtpReorder(options.max_pending);
  source->impl_->info.duration_ms = 0;
  source->impl_->info.width = options.width;
  source->impl_->info.height = options.height;
  source->impl_->info.sample_rate = options.sample_rate;
  source->impl_->info.channels = options.channels;
  source->impl_->info.has_video = options.has_video;
  source->impl_->info.has_audio = options.has_audio;
  return source;
}

const MediaInfo& RtpMediaSource::info() const noexcept {
  static const MediaInfo empty;
  return impl_ == nullptr ? empty : impl_->info;
}

Result<MediaSample> RtpMediaSource::read_next() {
  if (impl_ == nullptr || impl_->socket == nullptr) {
    return invalid(__func__, "RTP media source is not open");
  }
  if (impl_->cancelled.load()) {
    MediaSample timeout;
    timeout.kind = SampleKind::kTimeout;
    return timeout;
  }
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->ready.empty()) {
      MediaSample sample = std::move(impl_->ready.front());
      impl_->ready.pop_front();
      return sample;
    }
    if (impl_->use_jitter) {
      if (auto due = impl_->take_playout()) return due.value();
    }
  }

  const std::int64_t deadline_us =
      steady_us() + std::max(1, impl_->options.receive_timeout_ms) * 1000LL;
  std::array<char, 2048> buffer{};
  while (!impl_->cancelled.load()) {
    // Cap the socket wait by the jitter buffer's next due time so a buffered
    // sample is not stranded until the full receive timeout expires.
    int wait_ms = 1;
    {
      std::lock_guard<std::mutex> lock(impl_->mutex);
      if (impl_->use_jitter) {
        if (auto due = impl_->take_playout()) return due.value();
        if (auto due_ms = impl_->playout.next_due_ms()) {
          const std::int64_t now_ms = steady_us() / 1000LL;
          wait_ms = static_cast<int>(std::max<std::int64_t>(
              1, std::min<std::int64_t>(*due_ms - now_ms, 60000LL)));
        }
      }
    }
    const std::int64_t remaining_us = deadline_us - steady_us();
    if (remaining_us <= 0) break;
    wait_ms = static_cast<int>(std::min<std::int64_t>(
        wait_ms, (remaining_us + 999LL) / 1000LL));
    wait_ms = std::max(1, wait_ms);

    Endpoint from;
    const IoResult received = impl_->socket->receive_from(
        buffer.data(), buffer.size(), wait_ms, &from);
    if (received.status != IoStatus::kOk || received.bytes == 0U) continue;

    Result<std::string> decode_error{std::string{}};
    {
      std::lock_guard<std::mutex> lock(impl_->mutex);
      std::string plaintext;
      std::string_view datagram(buffer.data(), received.bytes);
      if (impl_->srtp.has_value()) {
        // Try SRTP first, then SRTCP. A packet that fails both is dropped.
        auto unprotected = impl_->srtp->unprotect_rtp(datagram);
        if (!unprotected.ok()) {
          unprotected = impl_->srtp->unprotect_rtcp(datagram);
        }
        if (!unprotected.ok()) {
          ++impl_->dropped_samples;
          continue;
        }
        plaintext = std::move(unprotected).take();
        datagram = plaintext;
      }
      auto rtp = decode_rtp(datagram);
      if (rtp.ok() &&
          (impl_->options.ssrc == 0U || rtp.value().ssrc == impl_->options.ssrc)) {
        if (!impl_->have_remote) {
          impl_->remote = from;
          impl_->have_remote = true;
        }
        impl_->track_sequence(rtp.value());
        impl_->track_jitter(rtp.value());
        auto pushed = impl_->reorder.push(rtp.value());
        if (!pushed) return pushed.error();
        if (pushed.value()) impl_->drain(&decode_error);
      } else {
        auto sr = decode_rtcp_sr(datagram);
        if (sr.ok()) {
          impl_->have_sr = true;
          impl_->last_sr_timestamp =
              static_cast<std::uint32_t>(sr.value().ntp_timestamp >> 16U);
          impl_->last_sr_ms =
              unix_ms_from_ntp(sr.value().ntp_timestamp);
        }
      }
      if (!impl_->ready.empty()) {
        MediaSample sample = std::move(impl_->ready.front());
        impl_->ready.pop_front();
        return sample;
      }
      if (impl_->use_jitter) {
        // Establish the playout base on the first buffered sample; the loop
        // top will release it once its due time arrives.
        (void)impl_->take_playout();
      }
    }
    if (!decode_error.ok()) return decode_error.error();
  }

  // One final playout attempt in case a sample became due at the deadline.
  if (impl_->use_jitter) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (auto due = impl_->take_playout()) return due.value();
  }

  MediaSample timeout;
  timeout.kind = SampleKind::kTimeout;
  return timeout;
}

void RtpMediaSource::cancel() noexcept {
  if (impl_ != nullptr) {
    impl_->cancelled.store(true);
    impl_->socket->close();
  }
}

Result<void> RtpMediaSource::seek(std::int64_t position_ms) {
  (void)position_ms;
  return Error(ErrorCode::kUnsupported, "live RTP sources cannot seek");
}

std::uint16_t RtpMediaSource::port() const noexcept {
  return impl_ == nullptr || impl_->socket == nullptr
             ? 0U
             : impl_->socket->port();
}

std::uint32_t RtpMediaSource::ssrc() const noexcept {
  return impl_ == nullptr ? 0U : impl_->ssrc;
}

Result<void> RtpMediaSource::send_receiver_report() {
  if (impl_ == nullptr || impl_->socket == nullptr) {
    return invalid(__func__, "RTP media source is not open");
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (!impl_->have_remote) {
    return Error(ErrorCode::kInvalidArgument,
                 "no RTP sender has been seen yet");
  }
  const std::uint32_t expected = impl_->have_sequence
                                     ? impl_->extended_max -
                                           impl_->base_sequence + 1U
                                     : 0U;
  const std::uint32_t lost =
      expected > impl_->received ? expected - impl_->received : 0U;
  std::uint32_t fraction = 0U;
  if (expected > 0U) {
    fraction = static_cast<std::uint32_t>(
        std::min<std::uint64_t>(255ULL,
                                static_cast<std::uint64_t>(lost) * 256U /
                                    expected));
  }
  std::uint32_t delay = 0U;
  if (impl_->have_sr) {
    delay = static_cast<std::uint32_t>(std::min<std::int64_t>(
        std::max<std::int64_t>(0, unix_ms_now() - impl_->last_sr_ms) *
            65536LL / 1000LL,
        0xFFFFFFFFLL));
  }
  RtcpReceiverReport report;
  report.sender_ssrc = impl_->ssrc;
  report.source_ssrc = impl_->remote_ssrc;
  report.fraction_lost = static_cast<std::uint8_t>(fraction);
  report.cumulative_lost = static_cast<std::int32_t>(std::min<std::uint32_t>(
      lost, 0x7FFFFFU));
  report.extended_highest_sequence =
      impl_->have_sequence ? impl_->extended_max : 0U;
  report.interarrival_jitter = impl_->jitter;
  report.last_sr_timestamp = impl_->last_sr_timestamp;
  report.delay_since_last_sr = delay;
  auto wire = encode_rtcp_rr(report);
  if (!wire) return wire.error();
  if (impl_->srtp.has_value()) {
    auto protected_wire = impl_->srtp->protect_rtcp(wire.value());
    if (!protected_wire) return protected_wire.error();
    wire = std::move(protected_wire);
  }
  auto sent = impl_->socket->send_to(impl_->remote, wire.value().data(),
                                     wire.value().size());
  if (!sent) return sent.error();
  return {};
}

}  // namespace apparch::platform
