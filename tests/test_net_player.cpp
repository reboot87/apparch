// Decoded-frame transport, RTP relay and MediaPlayer integration tests.
#include "support/test_helpers.hpp"
#include "support/media_fakes.hpp"

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

#include "application/media_player.hpp"
#include "foundation/diagnostics/test.hpp"
#include "platform/net_player.hpp"
#include "platform/rtp.hpp"
#include "platform/socket.hpp"

namespace {

using apparch::platform::Endpoint;
using apparch::platform::MediaSample;
using apparch::platform::RtpMediaOptions;
using apparch::platform::RtpMediaSender;
using apparch::platform::RtpMediaSource;
using apparch::platform::SampleKind;
using apparch::platform::UdpSocket;

MediaSample video_sample(std::int64_t timestamp_ms) {
  MediaSample sample;
  sample.kind = SampleKind::kVideo;
  sample.video.width = 2;
  sample.video.height = 2;
  sample.video.timestamp_ms = timestamp_ms;
  sample.video.pixels.assign(
      {0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U, 0x88U,
       0x99U, 0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU, 0xFFU, 0x00U});
  return sample;
}

}  // namespace

APPARCH_TEST_CASE("decoded media samples serialize and reject corruption") {
  const MediaSample original = video_sample(1234);
  auto encoded = apparch::platform::encode_media_sample(original);
  APPARCH_CHECK(encoded.ok());
  if (!encoded.ok()) return;

  auto decoded = apparch::platform::decode_media_sample(encoded.value());
  APPARCH_CHECK(decoded.ok());
  if (decoded.ok()) {
    APPARCH_CHECK(decoded.value().kind == SampleKind::kVideo);
    APPARCH_CHECK_EQ(decoded.value().video.width, 2);
    APPARCH_CHECK_EQ(decoded.value().video.height, 2);
    APPARCH_CHECK_EQ(decoded.value().video.timestamp_ms, std::int64_t{1234});
    APPARCH_CHECK_EQ(decoded.value().video.pixels,
                     original.video.pixels);
  }

  std::string damaged = encoded.value();
  damaged[damaged.size() - 1U] =
      static_cast<char>(damaged[damaged.size() - 1U] ^ 0x01U);
  APPARCH_CHECK(!apparch::platform::decode_media_sample(damaged).ok());

  MediaSample eos;
  eos.kind = SampleKind::kEndOfStream;
  auto eos_wire = apparch::platform::encode_media_sample(eos);
  APPARCH_CHECK(eos_wire.ok());
  if (eos_wire.ok()) {
    auto eos_decoded = apparch::platform::decode_media_sample(eos_wire.value());
    APPARCH_CHECK(eos_decoded.ok());
    if (eos_decoded.ok()) {
      APPARCH_CHECK(eos_decoded.value().kind == SampleKind::kEndOfStream);
    }
  }
}

APPARCH_TEST_CASE("RTP media source receives samples and reports RTCP") {
  RtpMediaOptions options;
  options.ssrc = 0x12345678U;
  options.has_video = true;
  options.width = 2;
  options.height = 2;
  options.receive_timeout_ms = 300;

  auto source_created = RtpMediaSource::bind({"127.0.0.1", 0U}, options);
  auto sender_socket = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(source_created.ok());
  APPARCH_CHECK(sender_socket.ok());
  if (!source_created.ok() || !sender_socket.ok()) return;
  auto source = std::move(source_created).take();
  auto socket = std::move(sender_socket).take();

  Endpoint target;
  target.host = "127.0.0.1";
  target.port = source->port();
  auto sender_created = RtpMediaSender::create(*socket, target, options);
  APPARCH_CHECK(sender_created.ok());
  if (!sender_created.ok()) return;
  auto sender = std::move(sender_created).take();

  APPARCH_CHECK_EQ(sender.ssrc(), std::uint32_t{0x12345678U});
  APPARCH_CHECK(sender.send(video_sample(0)).ok());
  auto received = source->read_next();
  APPARCH_CHECK(received.ok());
  if (received.ok()) {
    APPARCH_CHECK(received.value().kind == SampleKind::kVideo);
    APPARCH_CHECK_EQ(received.value().video.pixels,
                     video_sample(0).video.pixels);
  }

  const std::int64_t now_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count();
  APPARCH_CHECK(sender.send_sender_report(now_ms).ok());
  auto report_wait = source->read_next();
  APPARCH_CHECK(report_wait.ok());
  if (report_wait.ok()) {
    APPARCH_CHECK(report_wait.value().kind == SampleKind::kTimeout);
  }

  APPARCH_CHECK(source->send_receiver_report().ok());
  std::array<char, 512> buffer{};
  const auto rr = socket->receive_from(buffer.data(), buffer.size(), 1000,
                                       nullptr);
  APPARCH_CHECK(rr.status == apparch::platform::IoStatus::kOk);
  if (rr.status == apparch::platform::IoStatus::kOk && rr.bytes >= 32U) {
    auto decoded = apparch::platform::decode_rtcp_rr(
        std::string_view(buffer.data(), rr.bytes));
    APPARCH_CHECK(decoded.ok());
    if (decoded.ok()) {
      APPARCH_CHECK_EQ(decoded.value().sender_ssrc,
                       std::uint32_t{0x12345678U});
      APPARCH_CHECK_EQ(decoded.value().source_ssrc,
                       std::uint32_t{0x12345678U});
    }
  }
}

APPARCH_TEST_CASE("media player renders frames from an RTP source") {
  RtpMediaOptions options;
  options.ssrc = 0x87654321U;
  options.has_video = true;
  options.width = 2;
  options.height = 2;
  options.receive_timeout_ms = 50;

  auto source_created = RtpMediaSource::bind({"127.0.0.1", 0U}, options);
  auto sender_socket = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(source_created.ok());
  APPARCH_CHECK(sender_socket.ok());
  if (!source_created.ok() || !sender_socket.ok()) return;
  auto source = std::move(source_created).take();
  auto socket = std::move(sender_socket).take();

  Endpoint target;
  target.host = "127.0.0.1";
  target.port = source->port();
  auto sender_created = RtpMediaSender::create(*socket, target, options);
  APPARCH_CHECK(sender_created.ok());
  if (!sender_created.ok()) return;
  auto sender = std::move(sender_created).take();

  std::mutex mutex;
  std::condition_variable cv;
  bool rendered = false;
  apparch::platform::MediaFrame seen;
  apparch::application::MediaPlayer player(
      std::move(source),
      std::make_unique<apparch::test_support::FakeAudioOutput>());
  player.set_video_frame_handler(
      [&](apparch::platform::MediaFrame frame, std::uint64_t) {
        std::lock_guard<std::mutex> lock(mutex);
        seen = std::move(frame);
        rendered = true;
        cv.notify_all();
      });

  APPARCH_CHECK(sender.send(video_sample(0)).ok());
  APPARCH_CHECK(player.play().ok());
  {
    std::unique_lock<std::mutex> lock(mutex);
    cv.wait_for(lock, std::chrono::seconds(2),
                [&] { return rendered; });
  }
  player.stop();

  std::lock_guard<std::mutex> lock(mutex);
  APPARCH_CHECK(rendered);
  APPARCH_CHECK_EQ(seen.pixels, video_sample(0).video.pixels);
  APPARCH_CHECK_EQ(seen.timestamp_ms, std::int64_t{0});
}

APPARCH_TEST_CASE("RTP source plays out through the jitter buffer") {
  RtpMediaOptions options;
  options.ssrc = 0x777U;
  options.receive_timeout_ms = 500;
  options.jitter_delay_ms = 20;
  options.jitter_options.frame_interval_ms = 50;

  auto source_created = RtpMediaSource::bind({"127.0.0.1", 0U}, options);
  auto sender_socket = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(source_created.ok());
  APPARCH_CHECK(sender_socket.ok());
  if (!source_created.ok() || !sender_socket.ok()) return;
  auto source = std::move(source_created).take();
  auto socket = std::move(sender_socket).take();

  Endpoint target{"127.0.0.1", source->port()};
  auto sender_created = RtpMediaSender::create(*socket, target, options);
  APPARCH_CHECK(sender_created.ok());
  if (!sender_created.ok()) return;
  auto sender = std::move(sender_created).take();

  // Send three frames with 50ms-spaced timestamps; playout absorbs them.
  for (int index = 0; index < 3; ++index) {
    APPARCH_CHECK(sender.send(video_sample(index * 50)).ok());
  }
  for (int index = 0; index < 3; ++index) {
    auto received = source->read_next();
    APPARCH_CHECK(received.ok());
    if (received.ok()) {
      APPARCH_CHECK(received.value().kind == SampleKind::kVideo);
      APPARCH_CHECK_EQ(received.value().video.timestamp_ms,
                       static_cast<std::int64_t>(index * 50));
    }
  }
}

APPARCH_TEST_CASE("SRTP and jitter buffer work together end to end") {
  apparch::platform::SrtpKeys keys;
  for (std::size_t index = 0U; index < keys.master_key.size(); ++index) {
    keys.master_key[index] = static_cast<std::uint8_t>(index + 1U);
  }
  for (std::size_t index = 0U; index < keys.master_salt.size(); ++index) {
    keys.master_salt[index] = static_cast<std::uint8_t>(0xA0U + index);
  }
  RtpMediaOptions options;
  options.ssrc = 0x888U;
  options.receive_timeout_ms = 500;
  options.srtp_keys = keys;
  options.jitter_delay_ms = 10;
  options.jitter_options.frame_interval_ms = 50;

  auto source_created = RtpMediaSource::bind({"127.0.0.1", 0U}, options);
  auto sender_socket = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(source_created.ok());
  APPARCH_CHECK(sender_socket.ok());
  if (!source_created.ok() || !sender_socket.ok()) return;
  auto source = std::move(source_created).take();
  auto socket = std::move(sender_socket).take();

  Endpoint target{"127.0.0.1", source->port()};
  auto sender_created = RtpMediaSender::create(*socket, target, options);
  APPARCH_CHECK(sender_created.ok());
  if (!sender_created.ok()) return;
  auto sender = std::move(sender_created).take();

  for (int index = 0; index < 2; ++index) {
    APPARCH_CHECK(sender.send(video_sample(index * 50)).ok());
  }
  for (int index = 0; index < 2; ++index) {
    auto received = source->read_next();
    APPARCH_CHECK(received.ok());
    if (received.ok()) {
      APPARCH_CHECK(received.value().kind == SampleKind::kVideo);
      APPARCH_CHECK_EQ(received.value().video.timestamp_ms,
                       static_cast<std::int64_t>(index * 50));
    }
  }
}

APPARCH_TEST_CASE("RtpMedia transports video with SRTP AEAD_AES_128_GCM") {
  using apparch::platform::SrtpSuite;
  apparch::platform::SrtpKeys keys;
  for (std::size_t index = 0U; index < keys.master_key.size(); ++index) {
    keys.master_key[index] = static_cast<std::uint8_t>(0x30U + index);
  }
  for (std::size_t index = 0U; index < keys.master_salt.size(); ++index) {
    keys.master_salt[index] = static_cast<std::uint8_t>(0x60U + index);
  }
  RtpMediaOptions options;
  options.ssrc = 0x777U;
  options.receive_timeout_ms = 500;
  options.srtp_keys = keys;
  options.srtp_suite = SrtpSuite::kAeadAes128Gcm;

  auto source_created = RtpMediaSource::bind({"127.0.0.1", 0U}, options);
  auto sender_socket = UdpSocket::bind({"127.0.0.1", 0U});
  APPARCH_CHECK(source_created.ok());
  APPARCH_CHECK(sender_socket.ok());
  if (!source_created.ok() || !sender_socket.ok()) return;
  auto source = std::move(source_created).take();
  auto socket = std::move(sender_socket).take();

  auto sender_created = RtpMediaSender::create(
      *socket, Endpoint{"127.0.0.1", source->port()}, options);
  APPARCH_CHECK(sender_created.ok());
  if (!sender_created.ok()) return;
  auto sender = std::move(sender_created).take();

  for (int index = 0; index < 3; ++index) {
    APPARCH_CHECK(sender.send(video_sample(index * 33)).ok());
  }
  APPARCH_CHECK(sender.send_sender_report(1700000000000LL).ok());
  for (int index = 0; index < 3; ++index) {
    auto received = source->read_next();
    APPARCH_CHECK(received.ok());
    if (received.ok()) {
      APPARCH_CHECK_EQ(received.value().video.timestamp_ms,
                       static_cast<std::int64_t>(index * 33));
    }
  }
}
