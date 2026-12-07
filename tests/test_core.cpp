// Winsock must be included before anything that pulls in windows.h.
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "application/file_browser.hpp"
#include "application/media_player.hpp"
#include "application/kv_note_repository.hpp"
#include "application/workspace.hpp"
#include "foundation/core/bit_flags.hpp"
#include "foundation/core/bytes.hpp"
#include "foundation/core/noncopyable.hpp"
#include "foundation/system/config.hpp"
#include "foundation/diagnostics/event.hpp"
#include "foundation/diagnostics/metrics.hpp"
#include "foundation/diagnostics/stopwatch.hpp"
#include "foundation/system/file.hpp"
#include "foundation/system/file_watch.hpp"
#include "foundation/system/error_text.hpp"
#include "foundation/system/env.hpp"
#include "foundation/system/mmap.hpp"
#include "foundation/text/format.hpp"
#include "foundation/text/base64.hpp"
#include "foundation/text/hex.hpp"
#include "foundation/text/humanize.hpp"
#include "foundation/system/id.hpp"
#include "foundation/system/path.hpp"
#include "foundation/system/plugin.hpp"
#include "foundation/system/shared_library.hpp"
#include "foundation/text/json.hpp"
#include "foundation/diagnostics/log.hpp"
#include "foundation/diagnostics/log_format.hpp"
#include "foundation/system/process.hpp"
#include "foundation/core/result.hpp"
#include "foundation/core/scope.hpp"
#include "foundation/text/string.hpp"
#include "foundation/text/checksum.hpp"
#include "foundation/text/compress.hpp"
#include "foundation/text/glob.hpp"
#include "foundation/text/regex.hpp"
#include "foundation/text/unicode.hpp"
#include "foundation/diagnostics/test.hpp"
#include "foundation/system/thread.hpp"
#include "foundation/system/time.hpp"
#include "platform/http.hpp"
#include "platform/store_factory.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

using namespace apparch;
using namespace apparch::platform;

namespace {

bool path_exists(const std::filesystem::path& path) {
  const apparch::foundation::Result<bool> result =
      apparch::foundation::file_exists(path);
  return result.ok() && result.value();
}

std::uintmax_t path_size(const std::filesystem::path& path) {
  const apparch::foundation::Result<std::uintmax_t> result =
      apparch::foundation::file_size(path);
  return result.ok() ? result.value() : 0U;
}

#if defined(_WIN32)
using TestSocket = SOCKET;
constexpr TestSocket kBadSocket = INVALID_SOCKET;
void test_close_socket(TestSocket socket) { ::closesocket(socket); }
#else
using TestSocket = int;
constexpr TestSocket kBadSocket = -1;
void test_close_socket(TestSocket socket) { ::close(socket); }
#endif

// One-shot loopback HTTP server: accepts a single connection, ignores the
// request and writes a canned response. Keeps the HTTP client test offline and
// independent of any external service.
class LoopbackServer {
 public:
  LoopbackServer() = default;
  ~LoopbackServer() { stop(); }
  LoopbackServer(const LoopbackServer&) = delete;
  LoopbackServer& operator=(const LoopbackServer&) = delete;

  bool start(std::string response) {
#if defined(_WIN32)
    WSADATA data{};
    if (::WSAStartup(MAKEWORD(2, 2), &data) != 0) return false;
#endif
    listener_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener_ == kBadSocket) return false;

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if (::bind(listener_, reinterpret_cast<sockaddr*>(&address),
               static_cast<int>(sizeof(address))) != 0) {
      return false;
    }
    if (::listen(listener_, 1) != 0) return false;
#if defined(_WIN32)
    int length = static_cast<int>(sizeof(address));
#else
    socklen_t length = sizeof(address);
#endif
    if (::getsockname(listener_, reinterpret_cast<sockaddr*>(&address),
                      &length) != 0) {
      return false;
    }
    port_ = ::ntohs(address.sin_port);
    response_ = std::move(response);
    thread_ = std::thread([this]() {
      const TestSocket client = ::accept(listener_, nullptr, nullptr);
      if (client == kBadSocket) return;
      char buffer[2048];
      ::recv(client, buffer, static_cast<int>(sizeof(buffer)), 0);
      ::send(client, response_.data(), static_cast<int>(response_.size()), 0);
      test_close_socket(client);
    });
    return true;
  }

  int port() const noexcept { return port_; }

  void stop() {
    if (listener_ != kBadSocket) {
      // Wakes a blocked accept() on both platforms.
#if defined(_WIN32)
      ::shutdown(listener_, SD_BOTH);
#else
      ::shutdown(listener_, SHUT_RDWR);
#endif
      test_close_socket(listener_);
      listener_ = kBadSocket;
    }
    if (thread_.joinable()) thread_.join();
  }

 private:
  TestSocket listener_ = kBadSocket;
  int port_ = 0;
  std::string response_;
  std::thread thread_;
};

// Deterministic media source: three video frames and three 200 ms audio
// frames. Using a fake clock keeps the player tests fast and offline.
class FakeMediaSource : public platform::MediaSource {
 public:
  FakeMediaSource() {
    info_.duration_ms = 600;
    info_.width = 16;
    info_.height = 16;
    info_.sample_rate = 1000;
    info_.channels = 2;
    info_.has_video = true;
    info_.has_audio = true;
  }

  const MediaInfo& info() const noexcept override { return info_; }

  foundation::Result<MediaSample> read_next() override {
    if (index_ >= 6) {
      MediaSample done;
      done.kind = SampleKind::kEndOfStream;
      return done;
    }
    MediaSample sample;
    if (index_ % 2 == 0) {
      sample.kind = SampleKind::kVideo;
      sample.video.timestamp_ms = (index_ / 2) * 200;
      sample.video.width = info_.width;
      sample.video.height = info_.height;
      sample.video.pixels.assign(
          static_cast<std::size_t>(info_.width * info_.height * 4), 0x40);
    } else {
      sample.kind = SampleKind::kAudio;
      sample.audio.timestamp_ms = (index_ / 2) * 200;
      sample.audio.sample_rate = info_.sample_rate;
      sample.audio.channels = info_.channels;
      sample.audio.samples.assign(
          static_cast<std::size_t>(200 * info_.sample_rate / 1000 *
                                   info_.channels * 2),
          0);
    }
    ++index_;
    return sample;
  }

  foundation::Result<void> seek(std::int64_t position_ms) override {
    if (position_ms < 0) {
      position_ms = 0;
    }
    index_ = static_cast<std::size_t>(std::min<std::int64_t>(
        6, (position_ms / 200) * 2));
    return foundation::Result<void>();
  }

 private:
  MediaInfo info_;
  std::size_t index_ = 0;
};

// Simulates the asynchronous Source Reader returning "no sample yet" before
// the first real frame.
class TimeoutMediaSource final : public FakeMediaSource {
 public:
  foundation::Result<MediaSample> read_next() override {
    if (timeouts_ > 0) {
      --timeouts_;
      MediaSample sample;
      sample.kind = SampleKind::kTimeout;
      return sample;
    }
    return FakeMediaSource::read_next();
  }

 private:
  int timeouts_ = 5;
};

// Simulates a decoder blocked in ReadSample (seen on sparse MP4 files).
class BlockingReadSource final : public FakeMediaSource {
 public:
  foundation::Result<MediaSample> read_next() override {
    in_read_.store(true);
    if (block_once_.exchange(false)) {
      std::this_thread::sleep_for(std::chrono::milliseconds(400));
    }
    in_read_.store(false);
    return FakeMediaSource::read_next();
  }

  bool wait_until_reading() {
    for (int attempt = 0; attempt < 200; ++attempt) {
      if (in_read_.load()) return true;
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return false;
  }

 private:
  std::atomic<bool> block_once_{true};
  std::atomic<bool> in_read_{false};
};

// Regression source: a video frame whose deadline is beyond the audio data
// available so far. Waiting for that deadline before reading more audio would
// deadlock the clock, because the fake (and WASAPI) clock only advances when
// another audio frame is written.
class FakeLateVideoSource final : public platform::MediaSource {
 public:
  FakeLateVideoSource() {
    info_.duration_ms = 500;
    info_.sample_rate = 1000;
    info_.channels = 2;
    info_.has_video = true;
    info_.has_audio = true;
  }

  const MediaInfo& info() const noexcept override { return info_; }

  foundation::Result<MediaSample> read_next() override {
    if (index_ == 0) {
      ++index_;
      MediaSample sample;
      sample.kind = SampleKind::kVideo;
      sample.video.timestamp_ms = 300;
      sample.video.width = 4;
      sample.video.height = 4;
      sample.video.pixels.assign(4U * 4U * 4U, 0);
      return sample;
    }
    if (index_ <= 5) {
      const std::int64_t position = static_cast<std::int64_t>(index_ - 1) * 100;
      ++index_;
      MediaSample sample;
      sample.kind = SampleKind::kAudio;
      sample.audio.timestamp_ms = position;
      sample.audio.sample_rate = info_.sample_rate;
      sample.audio.channels = info_.channels;
      sample.audio.samples.assign(
          static_cast<std::size_t>(100 * info_.sample_rate / 1000 *
                                   info_.channels * 2),
          0);
      return sample;
    }
    MediaSample done;
    done.kind = SampleKind::kEndOfStream;
    return done;
  }

  foundation::Result<void> seek(std::int64_t position_ms) override {
    index_ = position_ms <= 0 ? 0 : 6;
    return foundation::Result<void>();
  }

 private:
  MediaInfo info_;
  std::size_t index_ = 0;
};

// Burst source: all video frames are decoded before any audio is written. A
// large audio block then jumps the clock past several queued frames, so the
// player must skip stale frames instead of replaying them after the sound.
class FakeBurstVideoSource final : public platform::MediaSource {
 public:
  FakeBurstVideoSource() {
    info_.duration_ms = 200;
    info_.width = 4;
    info_.height = 4;
    info_.sample_rate = 1000;
    info_.channels = 2;
    info_.has_video = true;
    info_.has_audio = true;
  }

  const MediaInfo& info() const noexcept override { return info_; }

  foundation::Result<MediaSample> read_next() override {
    if (index_ < 4) {
      MediaSample sample;
      sample.kind = SampleKind::kVideo;
      sample.video.timestamp_ms = static_cast<std::int64_t>(index_) * 50;
      sample.video.width = info_.width;
      sample.video.height = info_.height;
      sample.video.pixels.assign(4U * 4U * 4U, 0);
      ++index_;
      return sample;
    }
    if (index_ == 4) {
      MediaSample sample;
      sample.kind = SampleKind::kAudio;
      sample.audio.timestamp_ms = 0;
      sample.audio.sample_rate = info_.sample_rate;
      sample.audio.channels = info_.channels;
      sample.audio.samples.assign(
          static_cast<std::size_t>(200 * info_.sample_rate / 1000 *
                                   info_.channels * 2),
          0);
      ++index_;
      return sample;
    }
    MediaSample done;
    done.kind = SampleKind::kEndOfStream;
    return done;
  }

  foundation::Result<void> seek(std::int64_t position_ms) override {
    index_ = position_ms <= 0 ? 0 : 5;
    return foundation::Result<void>();
  }

 private:
  MediaInfo info_;
  std::size_t index_ = 0;
};

class FakeAudioOutput : public platform::AudioOutput {
 public:
  foundation::Result<void> open(int sample_rate, int channels) override {
    ++open_count_;
    sample_rate_ = sample_rate;
    channels_ = channels;
    written_frames_ = 0;
    return foundation::Result<void>();
  }

  foundation::Result<void> write(const AudioFrame& frame) override {
    if (frame.samples.empty() || channels_ == 0) {
      return foundation::Result<void>();
    }
    written_frames_ += frame.samples.size() / (static_cast<std::size_t>(channels_) * 2U);
    return foundation::Result<void>();
  }

  std::int64_t position_ms() const override {
    if (sample_rate_ == 0) return 0;
    return static_cast<std::int64_t>(written_frames_ * 1000ULL /
                                     static_cast<std::uint64_t>(sample_rate_));
  }

  std::int64_t latency_ms() const override { return 0; }

  void reset() override { written_frames_ = 0; }
  void pause() override {}
  void resume() override {}
  void set_volume(double value) override { volume_ = value; }

  double volume() const noexcept { return volume_; }
  int open_count() const noexcept { return open_count_; }

 private:
  int sample_rate_ = 0;
  int channels_ = 0;
  int open_count_ = 0;
  std::uint64_t written_frames_ = 0;
  double volume_ = 1.0;
};

// Fake audio that takes real time to write, so seek/pause state checks cannot
// race with a playback that finishes in microseconds.
class SlowAudioOutput final : public FakeAudioOutput {
 public:
  foundation::Result<void> write(const AudioFrame& frame) override {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    return FakeAudioOutput::write(frame);
  }
};

bool wait_for_state(application::MediaPlayer& player,
                    application::PlaybackState target) {
  for (int attempt = 0; attempt < 400; ++attempt) {
    if (player.state() == target) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return false;
}

}  // namespace

// File-scope enum so APPARCH_BIT_FLAGS' free operators are found by ADL.
enum class TestPerm : unsigned { kRead = 1U, kWrite = 2U, kExec = 4U };
APPARCH_BIT_FLAGS(TestPerm)

APPARCH_TEST_CASE("string helpers") {
  APPARCH_CHECK_EQ(foundation::trim("  hi \n"), std::string("hi"));
  APPARCH_CHECK_EQ(foundation::to_lower("AbC"), std::string("abc"));
  APPARCH_CHECK_EQ(foundation::split("a,b,c", ',').size(), 3U);
}

APPARCH_TEST_CASE("binary reader") {
  const std::vector<std::uint8_t> bytes = {0x78U, 0x56U, 0x34U, 0x12U,
                                           0xEFU, 0xBEU, 0xADU, 0xDEU};
  foundation::BinaryReader reader(bytes.data(), bytes.size());
  APPARCH_CHECK_EQ(reader.u32_le_at(0U), 0x12345678U);
  APPARCH_CHECK_EQ(reader.u64_le_at(0U), 0xDEADBEEF12345678ULL);

  std::uint32_t value = 0U;
  APPARCH_CHECK(reader.seek(0U) && reader.read_u32_le(value));
  APPARCH_CHECK_EQ(value, 0x12345678U);
  APPARCH_CHECK(reader.seek(bytes.size()) && !reader.read_u32_le(value));
}

APPARCH_TEST_CASE("extended string helpers") {
  APPARCH_CHECK(foundation::contains("hello", "ell"));
  APPARCH_CHECK(foundation::starts_with("hello", "he"));
  APPARCH_CHECK(foundation::ends_with("hello", "lo"));
  APPARCH_CHECK_EQ(
      foundation::join(std::vector<std::string>{"a", "b", "c"}, ","),
      std::string("a,b,c"));
  APPARCH_CHECK_EQ(foundation::replace("a-b-c", "-", "_"),
                   std::string("a_b_c"));
  APPARCH_CHECK(foundation::utf8_valid("中文abc"));
  APPARCH_CHECK_EQ(foundation::utf8_length("中文abc"), 5U);
  APPARCH_CHECK(!foundation::utf8_valid("\xff"));
  APPARCH_CHECK_EQ(foundation::url_encode("a b&c"),
                   std::string("a%20b%26c"));
  APPARCH_CHECK_EQ(foundation::url_decode("a+b%20c"),
                   std::string("a b c"));
}

APPARCH_TEST_CASE("config load reports missing file") {
  const auto path = std::filesystem::temp_directory_path() /
                    ("apparch-missing-" + foundation::new_uuid() + ".ini");
  const auto config = foundation::Config::load(path);
  APPARCH_CHECK(!config.ok());
  // Branch on the code, not the text: the message may be reworded at any time.
  // An absent file is kNotFound, not kIo: the caller can create it.
  APPARCH_CHECK(config.error().is(foundation::ErrorCode::kNotFound));
  // ...but it must still name the file, otherwise the code is all we know.
  APPARCH_CHECK(config.error().message.find(path.string()) !=
                std::string::npos);
}

APPARCH_TEST_CASE("error code tokens") {
  using foundation::ErrorCode;
  APPARCH_CHECK_EQ(std::string(foundation::to_string(ErrorCode::kNone)),
                   std::string("none"));
  APPARCH_CHECK_EQ(std::string(foundation::to_string(ErrorCode::kIo)),
                   std::string("io"));
  APPARCH_CHECK_EQ(std::string(foundation::to_string(ErrorCode::kNotConfigured)),
                   std::string("not_configured"));
  APPARCH_CHECK_EQ(std::string(foundation::to_string(ErrorCode::kUnsupported)),
                   std::string("unsupported"));

  // A default-constructed Error has no code. Nothing in the codebase may return
  // one; kNone exists so the mistake is visible instead of silently kIo.
  const foundation::Error unset{};
  APPARCH_CHECK(unset.is(ErrorCode::kNone));
  APPARCH_CHECK(unset.message.empty());

  const foundation::Error classified{ErrorCode::kNotFound, "key not found: a"};
  APPARCH_CHECK(classified.is(ErrorCode::kNotFound));
  APPARCH_CHECK(!classified.is(ErrorCode::kIo));
  APPARCH_CHECK(classified.message == "key not found: a");
  // The public code is a plain uint derived from the internal class.
  APPARCH_CHECK(classified.code == foundation::error_code(ErrorCode::kNotFound));
  static_assert(std::is_same_v<decltype(classified.code), std::uint32_t>);
}

APPARCH_TEST_CASE("platform errors keep their own code and text") {
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-native-error-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch));
  const std::filesystem::path file = scratch / "a-file";
  APPARCH_CHECK(foundation::write_file(file, "x"));

  // A path whose component is a file makes the OS report ENOTDIR / ERROR_*
  // through std::filesystem; that is the real platform code path.
  const std::filesystem::path impossible = file / "child";
  std::error_code ec;
  const bool is_dir = std::filesystem::is_directory(impossible, ec);
  APPARCH_CHECK(!is_dir && static_cast<bool>(ec));

  const std::string text = foundation::system_error_text(ec);
  APPARCH_CHECK(!text.empty());
  // This is the bug the helper exists for: on Windows error_code::message()
  // returns the ANSI codepage, which is not valid UTF-8 on a Chinese system.
  APPARCH_CHECK(foundation::utf8_valid(text));

  const foundation::Error wrapped = foundation::platform_error(
      foundation::ErrorCode::kIo, "func: cannot inspect '" + impossible.string() + "'", ec);
  APPARCH_CHECK(wrapped.is(foundation::ErrorCode::kIo));
  APPARCH_CHECK(wrapped.message.find(text) != std::string::npos);
  APPARCH_CHECK(wrapped.message.find("(code=" + std::to_string(ec.value()) +
                                     ")") != std::string::npos);

  const auto listed = foundation::list_directory(impossible);
  APPARCH_CHECK(!listed.ok());
  APPARCH_CHECK(listed.error().message.find("list_directory") !=
                std::string::npos);
  // Platform split: Windows reports ERROR_PATH_NOT_FOUND for "file/child" and
  // the standard library clears the code, so the honest answer is kNotFound.
  // POSIX keeps ENOTDIR, which must survive as kIo with its platform text.
  if (listed.error().is(foundation::ErrorCode::kNotFound)) {
    APPARCH_CHECK(listed.error().message.find("does not exist") !=
                  std::string::npos);
  } else {
    APPARCH_CHECK(listed.error().is(foundation::ErrorCode::kIo));
    APPARCH_CHECK(listed.error().message.find(text) != std::string::npos);
  }

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("hex and padding helpers") {
  APPARCH_CHECK_EQ(foundation::hex(0U), std::string("0x0"));
  APPARCH_CHECK_EQ(foundation::hex(0xabcdefU), std::string("0xabcdef"));
  APPARCH_CHECK_EQ(foundation::hex_padded(1U),
                   std::string("0x0000000000000001"));
  APPARCH_CHECK_EQ(foundation::hex_padded(0xabcdefU, 8U),
                   std::string("0x00abcdef"));
  APPARCH_CHECK_EQ(foundation::pad_left("7", 3U), std::string("  7"));
  APPARCH_CHECK_EQ(foundation::pad_right("7", 3U), std::string("7  "));
  APPARCH_CHECK_EQ(foundation::pad_left("abcd", 2U), std::string("abcd"));
}

APPARCH_TEST_CASE("result and format") {
  foundation::Result<int> ok(42);
  APPARCH_CHECK(ok.ok() && ok.value() == 42);
  foundation::Result<int> bad(
      foundation::Error{foundation::ErrorCode::kInvalidArgument, "nope"});
  APPARCH_CHECK(!bad.ok() && bad.error().message == "nope");
  APPARCH_CHECK(bad.error().is(foundation::ErrorCode::kInvalidArgument));
  APPARCH_CHECK_EQ(foundation::format("{} {:.2f}", std::string("x"), 3.14159),
                   std::string("x 3.14"));
}

APPARCH_TEST_CASE("id and time") {
  const std::string id_a = foundation::new_uuid();
  const std::string id_b = foundation::new_uuid();
  APPARCH_CHECK_EQ(id_a.size(), 36U);
  APPARCH_CHECK(id_a != id_b);
  APPARCH_CHECK_EQ(id_a.at(14U), '4');
  APPARCH_CHECK(foundation::iso8601(0).rfind("1970-01-01T00:00:00", 0U) == 0U);
  APPARCH_CHECK(foundation::unix_millis() > 0);
  const auto formatted =
      foundation::format_local_time(std::filesystem::file_time_type::clock::now());
  APPARCH_CHECK(formatted && formatted.value().size() == 16U);
}

APPARCH_TEST_CASE("event and scope") {
  int seen = 0;
  foundation::Event<int> event;
  event.connect([&seen](int value) { seen += value; });
  event.emit(3);
  APPARCH_CHECK_EQ(seen, 3);

  int cleanup = 0;
  {
    auto guard = foundation::make_scope_guard([&cleanup]() { cleanup = 1; });
  }
  APPARCH_CHECK_EQ(cleanup, 1);
}

APPARCH_TEST_CASE("event scoped connection and reentrancy") {
  foundation::Event<int> event;
  int a = 0;
  int b = 0;

  // connect()'s return can be ignored (connection stays alive);
  // connect_scoped() disconnects on destruction / move.
  event.connect([&a](int value) { a += value; });
  APPARCH_CHECK_EQ(event.size(), 1U);
  {
    auto scoped = event.connect_scoped([&a](int value) { a += value; });
    APPARCH_CHECK(scoped.connected());
    APPARCH_CHECK_EQ(event.size(), 2U);
    event.emit(5);
    APPARCH_CHECK_EQ(a, 10);
  }
  APPARCH_CHECK_EQ(event.size(), 1U);
  event.disconnect_all();
  APPARCH_CHECK_EQ(event.size(), 0U);
  event.emit(5);
  APPARCH_CHECK_EQ(a, 10);  // no further calls after disconnect_all

  // Connecting/disconnecting from inside a handler must not invalidate
  // iteration, and the new handler fires on the NEXT emit only.
  foundation::Event<int>::ScopedConnection late;
  event.connect([&](int value) {
    b += value;
    if (b == 2) {
      event.disconnect_all();
      late = event.connect_scoped([&a](int v) { a += v; });
    }
  });
  event.emit(2);  // handler runs, disconnects all, connects 'late'
  APPARCH_CHECK_EQ(b, 2);
  APPARCH_CHECK_EQ(event.size(), 1U);
  event.emit(7);  // only 'late' handler fires now (a was 10)
  APPARCH_CHECK_EQ(a, 17);
  late.disconnect();
  APPARCH_CHECK_EQ(event.size(), 0U);
}

APPARCH_TEST_CASE("event concurrent emit and connect") {
  foundation::Event<> event;
  std::atomic<int> calls{0};
  // Keep a connection alive for the whole test.
  auto keep = event.connect([&calls]() { ++calls; });

  constexpr int kThreads = 4;
  constexpr int kRounds = 200;
  std::vector<std::thread> threads;
  for (int t = 0; t < kThreads; ++t) {
    threads.emplace_back([&]() {
      for (int i = 0; i < kRounds; ++i) {
        event.emit();
      }
    });
  }
  // Another thread churns connections while emits are in flight.
  threads.emplace_back([&]() {
    for (int i = 0; i < kRounds; ++i) {
      auto temp = event.connect([]() {});
      event.emit();
      temp.disconnect();
    }
  });
  for (auto& thread : threads) thread.join();
  APPARCH_CHECK(calls.load() > 0);
  APPARCH_CHECK(event.size() == 1U);  // only 'keep' remains
}

APPARCH_TEST_CASE("storage and workspace") {
  const auto root = std::filesystem::temp_directory_path() / "apparch-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto atomic_path = root / "atomic.txt";
  APPARCH_CHECK(foundation::atomic_write(atomic_path, "first"));
  APPARCH_CHECK(foundation::atomic_write(atomic_path, "second"));
  APPARCH_CHECK(!std::filesystem::exists(atomic_path.string() + ".tmp-1"));

  const auto config_path = root / "apparch.ini";
  std::ofstream(config_path) << "storage.backend=file\n";
  const auto config = foundation::Config::load(config_path);
  APPARCH_CHECK(config.ok());
  APPARCH_CHECK_EQ(config.value().get("storage.backend", "wrong"),
                   std::string("file"));

  foundation::LoggerRegistry loggers;
  auto test_log = loggers.create("tests-storage");
  test_log->remove_all_sinks();

  auto store = platform::make_store(test_log, config.value(), root);
  APPARCH_CHECK(store.ok());
  auto repository = std::make_shared<application::KvNoteRepository>(
      store.value(), test_log);
  application::Workspace workspace(repository, test_log);

  auto added = workspace.add_note("title", "body");
  APPARCH_CHECK(added.ok());
  auto listed = workspace.list_notes();
  APPARCH_CHECK(listed.ok() && listed.value().size() == 1U);
  APPARCH_CHECK_EQ(listed.value().at(0U).title, std::string("title"));
  APPARCH_CHECK_EQ(listed.value().at(0U).body, std::string("body"));

  auto invalid = workspace.add_note("", "body");
  APPARCH_CHECK(!invalid.ok());

  std::ofstream(config_path) << "storage.backend=sqlite\n";
  const auto sqlite_config = foundation::Config::load(config_path);
  const auto previous_level = test_log->min_level();
  test_log->set_min_level(foundation::LogLevel::kError);
  auto fallback = platform::make_store(test_log, sqlite_config.value(), root);
  test_log->set_min_level(previous_level);
  APPARCH_CHECK(fallback.ok());
}

APPARCH_TEST_CASE("logging source location and sinks") {
  const auto root = std::filesystem::temp_directory_path() / "apparch-log-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto log_path = root / "app.log";
  foundation::LoggerRegistry loggers;
  const foundation::LoggerPtr default_log = loggers.default_logger();
  default_log->set_pattern("[%l][%s:%#][%!] %v");
  default_log->flush_on(foundation::LogLevel::kDebug);
  APPARCH_CHECK(default_log->add_file_sink(log_path.string(), true));

  const int expected_line = __LINE__ + 1;
  default_log->info(APPARCH_HERE, "hello log");
  default_log->remove_all_sinks();

  std::ifstream input(log_path);
  const std::string content((std::istreambuf_iterator<char>(input)),
                            std::istreambuf_iterator<char>());
  APPARCH_CHECK(content.find("hello log") != std::string::npos);
  // spdlog's %l is lowercase ("info"), the builtin backend uses uppercase
  // ("INFO"); both are valid, so compare level names case-insensitively.
  {
    const std::string level_needle = "[info]";
    const auto found = content.find("[INFO]") != std::string::npos ||
                       content.find(level_needle) != std::string::npos;
    APPARCH_CHECK(found);
  }
  APPARCH_CHECK(content.find("test_core.cpp") != std::string::npos);
  APPARCH_CHECK(content.find(std::to_string(expected_line)) != std::string::npos);
  APPARCH_CHECK(content.find("test_case_") != std::string::npos);

  const auto rotating_path = root / "rotating.log";
  APPARCH_CHECK(
      default_log->add_rotating_file_sink(rotating_path.string(), 64U, 2U));
  default_log->set_pattern("%v");
  // Both backends roll once cumulative output exceeds max_size.
  for (int i = 0; i < 20; ++i) {
    default_log->log(foundation::LogLevel::kInfo, "rotate payload");
  }
  default_log->remove_all_sinks();
  APPARCH_CHECK(std::filesystem::exists(rotating_path));
  // Builtin backend names rotated files "rotating.log.1"; spdlog names them
  // "rotating.1.log" (index before extension). Accept either.
  bool rotated = std::filesystem::exists(rotating_path.string() + ".1");
  if (!rotated) {
    auto stem = rotating_path.stem().string();
    auto ext = rotating_path.extension().string();
    auto indexed = rotating_path.parent_path() / (stem + ".1" + ext);
    rotated = std::filesystem::exists(indexed);
  }
  APPARCH_CHECK(rotated);

  default_log->set_pattern("[%l] %v");
  default_log->add_console_sink(true);
}

APPARCH_TEST_CASE("multiple named loggers") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-multi-log-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  foundation::LoggerRegistry loggers;
  auto audit = loggers.create("audit");
  auto app = loggers.create("app");
  APPARCH_CHECK(audit && app);
  APPARCH_CHECK(audit.get() != app.get());
  APPARCH_CHECK(loggers.get("audit") == audit);
  APPARCH_CHECK(loggers.get("missing") == nullptr);
  APPARCH_CHECK_EQ(loggers.default_logger()->name(), std::string_view("default"));
  APPARCH_CHECK(loggers.create("audit") == audit);

  const auto audit_path = root / "audit.log";
  const auto app_path = root / "app.log";
  audit->remove_all_sinks();
  app->remove_all_sinks();
  audit->add_file_sink(audit_path.string(), true);
  app->add_file_sink(app_path.string(), true);
  audit->set_pattern("%v");
  app->set_pattern("%v");
  audit->flush_on(foundation::LogLevel::kDebug);
  app->flush_on(foundation::LogLevel::kDebug);

  audit->info("audit event");
  audit->info("count={}", 3);
  app->info("app event");
  loggers.default_logger()->info("default event");

  audit->remove_all_sinks();
  app->remove_all_sinks();

  std::ifstream audit_input(audit_path);
  const std::string audit_content((std::istreambuf_iterator<char>(audit_input)),
                                  std::istreambuf_iterator<char>());
  std::ifstream app_input(app_path);
  const std::string app_content((std::istreambuf_iterator<char>(app_input)),
                                std::istreambuf_iterator<char>());

  APPARCH_CHECK(audit_content.find("audit event") != std::string::npos);
  APPARCH_CHECK(audit_content.find("count=3") != std::string::npos);
  APPARCH_CHECK(audit_content.find("app event") == std::string::npos);
  APPARCH_CHECK(audit_content.find("default event") == std::string::npos);
  APPARCH_CHECK(app_content.find("app event") != std::string::npos);
  APPARCH_CHECK(app_content.find("audit event") == std::string::npos);
  APPARCH_CHECK(app_content.find("default event") == std::string::npos);
}

APPARCH_TEST_CASE("dependency injected logging") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-di-log-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  foundation::LoggerRegistry loggers;
  auto workspace_log = loggers.create("di-workspace");
  auto storage_log = loggers.create("di-storage");
  workspace_log->remove_all_sinks();
  storage_log->remove_all_sinks();
  workspace_log->set_pattern("[%n][%s:%#][%!] %v");
  storage_log->set_pattern("[%n][%s:%#][%!] %v");

  const auto workspace_path = root / "workspace.log";
  const auto storage_path = root / "storage.log";
  APPARCH_CHECK(workspace_log->add_file_sink(workspace_path.string(), true));
  APPARCH_CHECK(storage_log->add_file_sink(storage_path.string(), true));

  const auto config_path = root / "apparch.ini";
  std::ofstream(config_path) << "storage.backend=unknown\n";
  const auto config = foundation::Config::load(config_path);
  APPARCH_CHECK(config.ok());

  auto store = platform::make_store(storage_log, config.value(), root);
  APPARCH_CHECK(store.ok());
  auto repository = std::make_shared<application::KvNoteRepository>(
      store.value(), workspace_log);
  application::Workspace workspace(repository, workspace_log);

  auto invalid = workspace.add_note("", "body");
  APPARCH_CHECK(!invalid.ok());

  workspace_log->remove_all_sinks();
  storage_log->remove_all_sinks();

  std::ifstream workspace_input(workspace_path);
  const std::string workspace_content(
      (std::istreambuf_iterator<char>(workspace_input)),
      std::istreambuf_iterator<char>());
  std::ifstream storage_input(storage_path);
  const std::string storage_content((std::istreambuf_iterator<char>(storage_input)),
                                    std::istreambuf_iterator<char>());

  APPARCH_CHECK(workspace_content.find("[di-workspace]") != std::string::npos);
  APPARCH_CHECK(workspace_content.find("workspace.cpp") != std::string::npos);
  APPARCH_CHECK(workspace_content.find("add_note") != std::string::npos);
  APPARCH_CHECK(workspace_content.find("empty title") != std::string::npos);
  APPARCH_CHECK(workspace_content.find("unknown storage backend") ==
                std::string::npos);
  APPARCH_CHECK(storage_content.find("[di-storage]") != std::string::npos);
  APPARCH_CHECK(storage_content.find("store_factory.cpp") != std::string::npos);
  APPARCH_CHECK(storage_content.find("make_store") != std::string::npos);
  APPARCH_CHECK(storage_content.find("unknown storage backend: unknown") !=
                std::string::npos);
  APPARCH_CHECK(storage_content.find("empty title") == std::string::npos);
}

APPARCH_TEST_CASE("json parse and access") {
  const auto parsed = foundation::JsonValue::parse(R"({
    "name": "apparch",
    "version": 1,
    "ratio": 1.5,
    "active": true,
    "tags": ["a", "b"],
    "nested": {"x": null}
  })");
  APPARCH_CHECK(parsed.ok());
  const auto& root = parsed.value();
  APPARCH_CHECK(root.is_object());
  APPARCH_CHECK_EQ(root["name"].as_string(), std::string("apparch"));
  APPARCH_CHECK_EQ(root["version"].as_int(), 1);
  APPARCH_CHECK_EQ(root["ratio"].as_double(), 1.5);
  APPARCH_CHECK(root["active"].as_bool());
  APPARCH_CHECK_EQ(root["tags"].size(), 2U);
  APPARCH_CHECK_EQ(root["tags"][1].as_string(), std::string("b"));
  APPARCH_CHECK(root["nested"]["x"].is_null());
  APPARCH_CHECK(root.contains("name"));
  APPARCH_CHECK(!root.contains("missing"));
  APPARCH_CHECK_EQ(root["missing"].as_string("fallback"), std::string("fallback"));
}

APPARCH_TEST_CASE("json build and roundtrip") {
  foundation::JsonValue root = foundation::JsonValue::object();
  root["name"] = "apparch";
  root["count"] = 3;
  root["enabled"] = true;
  root["items"] = foundation::JsonValue::array();
  root["items"].push_back("a");
  root["items"].push_back(2);
  root["items"].push_back(foundation::JsonValue::object());
  root["items"][2]["id"] = 7;
  root["unicode"] = "\xE4\xB8\xAD\xE6\x96\x87";

  const std::string compact = root.dump();
  APPARCH_CHECK(compact.find("\"name\":\"apparch\"") != std::string::npos);
  APPARCH_CHECK(compact.find("\"count\":3") != std::string::npos);

  const auto reparsed = foundation::JsonValue::parse(compact);
  APPARCH_CHECK(reparsed.ok());
  APPARCH_CHECK_EQ(reparsed.value()["items"][2]["id"].as_int(), 7);
  APPARCH_CHECK_EQ(reparsed.value()["unicode"].as_string(),
                   std::string("\xE4\xB8\xAD\xE6\x96\x87"));

  const std::string pretty = root.dump(2);
  APPARCH_CHECK(pretty.find('\n') != std::string::npos);
  APPARCH_CHECK(pretty.find("  \"name\"") != std::string::npos);
}

APPARCH_TEST_CASE("json escapes and errors") {
  const auto escaped =
      foundation::JsonValue::parse(R"("line\n\"quote\"\\slash\u4e2d")");
  APPARCH_CHECK(escaped.ok());
  APPARCH_CHECK_EQ(escaped.value().as_string(),
                   std::string("line\n\"quote\"\\slash\xE4\xB8\xAD"));

  APPARCH_CHECK_EQ(foundation::JsonValue("a\nb").dump(), std::string("\"a\\nb\""));

  APPARCH_CHECK(!foundation::JsonValue::parse("{").ok());
  APPARCH_CHECK(!foundation::JsonValue::parse("{\"a\":}").ok());
  APPARCH_CHECK(!foundation::JsonValue::parse("[1,]").ok());
  APPARCH_CHECK(!foundation::JsonValue::parse("true false").ok());
  APPARCH_CHECK(!foundation::JsonValue::parse("\"\\uD800\"").ok());
}

APPARCH_TEST_CASE("foundation file read write and hex bytes") {
  const auto root = std::filesystem::temp_directory_path() / "apparch-file-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto text_path = root / "nested" / "text.bin";
  // 13 bytes: "hello" + NUL + 0xff + " bytes"
  const std::string payload("hello\x00\xff bytes", 13);
  const auto missing_read = foundation::read_file(text_path);
  APPARCH_CHECK(!missing_read);  // missing file reports failure
  APPARCH_CHECK(missing_read.error().is(foundation::ErrorCode::kNotFound));
  APPARCH_CHECK(foundation::write_file(text_path, payload).ok());
  const auto read_back = foundation::read_file(text_path);
  APPARCH_CHECK(read_back.ok());
  APPARCH_CHECK_EQ(read_back.ok() ? read_back.value() : std::string(), payload);
  APPARCH_CHECK_EQ(foundation::hex_bytes(payload),
                   std::string("68656c6c6f00ff206279746573"));

  const std::uint8_t raw[3] = {0x00U, 0xABU, 0xFFU};
  APPARCH_CHECK_EQ(foundation::hex_bytes(raw, 3U), std::string("00abff"));
}

APPARCH_TEST_CASE("foundation process info") {
  const std::optional<std::uint64_t> pid = foundation::process_id();
  APPARCH_CHECK(pid && pid.value() > 0U);
  // On Linux the executable is the test binary; on other platforms the name
  // may be unavailable, so only check it is not a path.
  const foundation::Result<std::string> name = foundation::process_name();
  APPARCH_CHECK(name.ok());
  if (name.ok()) {
    APPARCH_CHECK(name.value().find('/') == std::string::npos);
    APPARCH_CHECK(name.value().find('\\') == std::string::npos);
  }
  const std::optional<unsigned> cpus = foundation::hardware_concurrency();
  APPARCH_CHECK(cpus && cpus.value() <= 1024U);
}

APPARCH_TEST_CASE("thread pool submit and shutdown") {
  {
    foundation::ThreadPool pool(2U);
    auto a = pool.submit([]() { return 6 * 7; });
    auto b = pool.submit([]() { return std::string("ok"); });
    // The return statement has to stay reachable: a lambda that only throws
    // makes MSVC report C4702 (unreachable code) here and inside submit().
    bool should_throw = true;
    auto c = pool.submit([&should_throw]() {
      if (should_throw) {
        throw std::runtime_error("expected");
      }
      return 1;
    });
    APPARCH_CHECK_EQ(a.get(), 42);
    APPARCH_CHECK_EQ(b.get(), std::string("ok"));
    bool threw = false;
    try {
      (void)c.get();
    } catch (const std::runtime_error&) {
      threw = true;
    }
    APPARCH_CHECK(threw);
    APPARCH_CHECK(!pool.stopped());
    pool.shutdown();
    APPARCH_CHECK(pool.stopped());
    pool.shutdown();  // idempotent
  }
  // Tasks posted after shutdown are dropped, not hung.
  foundation::ThreadPool stopped(1U);
  stopped.shutdown();
  bool ran = false;
  stopped.post([&ran]() { ran = true; });
  APPARCH_CHECK(!ran);
}

APPARCH_TEST_CASE("core noncopyable and bit flags") {
  static_assert(!std::is_copy_constructible_v<foundation::Noncopyable>);
  static_assert(!std::is_copy_assignable_v<foundation::Noncopyable>);

  foundation::Flags<TestPerm> p = TestPerm::kRead | TestPerm::kWrite;
  APPARCH_CHECK(p.contains(TestPerm::kRead));
  APPARCH_CHECK(p.contains(TestPerm::kWrite));
  APPARCH_CHECK(!p.contains(TestPerm::kExec));
  // Flags|Enum and Flags&Enum used to resolve back to themselves; clang flags
  // that as -Winfinite-recursion, so keep a runtime assertion on them.
  const foundation::Flags<TestPerm> with_exec = p | TestPerm::kExec;
  APPARCH_CHECK(with_exec.contains(TestPerm::kExec));
  APPARCH_CHECK(with_exec.contains(TestPerm::kRead));
  const foundation::Flags<TestPerm> only_read = p & TestPerm::kRead;
  APPARCH_CHECK(only_read.contains(TestPerm::kRead));
  APPARCH_CHECK((p & TestPerm::kExec).empty());
  p |= TestPerm::kExec;
  APPARCH_CHECK(p.contains(TestPerm::kExec));
  p &= ~(TestPerm::kWrite | TestPerm::kExec);
  APPARCH_CHECK(p.contains(TestPerm::kRead));
  APPARCH_CHECK(!p.contains(TestPerm::kWrite));
}

APPARCH_TEST_CASE("result combinators") {
  foundation::Result<int> good(42);
  foundation::Result<int> bad(
      foundation::Error{foundation::ErrorCode::kInvalidArgument, "nope"});
  APPARCH_CHECK(good.ok());
  APPARCH_CHECK_EQ(good.value_or(0), 42);
  APPARCH_CHECK_EQ(bad.value_or(7), 7);

  auto doubled = good.and_then([](int v) -> foundation::Result<int> {
    return foundation::Result<int>(v * 2);
  });
  APPARCH_CHECK(doubled.ok());
  APPARCH_CHECK_EQ(doubled.value(), 84);
  auto still_bad = bad.and_then([](int v) -> foundation::Result<int> {
    return foundation::Result<int>(v * 2);
  });
  APPARCH_CHECK(!still_bad.ok());

  auto recovered = bad.or_else([](const foundation::Error&) {
    return foundation::Result<int>(99);
  });
  APPARCH_CHECK(recovered.ok());
  APPARCH_CHECK_EQ(recovered.value(), 99);

  foundation::Result<void> void_ok;
  APPARCH_CHECK(void_ok.ok());
  foundation::Result<void> void_err(
      foundation::Error{foundation::ErrorCode::kIo, "e"});
  APPARCH_CHECK(!void_err.ok());
}

APPARCH_TEST_CASE("text extras: case, trim, replace_all, base64") {
  APPARCH_CHECK_EQ(foundation::to_upper("aBc"), std::string("ABC"));
  APPARCH_CHECK_EQ(foundation::ltrim("  hi \t"), std::string("hi \t"));
  APPARCH_CHECK_EQ(foundation::rtrim("  hi \t"), std::string("  hi"));
  std::string text = "a-b-a-b";
  APPARCH_CHECK_EQ(foundation::replace_all(text, "a", "X"), 2U);
  APPARCH_CHECK_EQ(text, std::string("X-b-X-b"));
  APPARCH_CHECK_EQ(foundation::replace_all(text, "", "z"), 0U);

  APPARCH_CHECK_EQ(foundation::base64_encode("Man"), std::string("TWFu"));
  APPARCH_CHECK_EQ(foundation::base64_encode("Ma"), std::string("TWE="));
  APPARCH_CHECK_EQ(foundation::base64_encode("M"), std::string("TQ=="));
  std::string decoded;
  APPARCH_CHECK(foundation::base64_decode("TWFu", decoded));
  APPARCH_CHECK_EQ(decoded, std::string("Man"));
  APPARCH_CHECK(!foundation::base64_decode("TWF@", decoded));  // invalid char
}

APPARCH_TEST_CASE("system file queries and path helpers") {
  const auto root = std::filesystem::temp_directory_path() / "apparch-sys-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto a = root / "a.txt";
  APPARCH_CHECK(foundation::write_file(a, "hello").ok());
  const auto a_exists = foundation::file_exists(a);
  APPARCH_CHECK(a_exists.ok() && a_exists.value());
  const auto missing_exists = foundation::file_exists(root / "missing");
  APPARCH_CHECK(missing_exists.ok() && !missing_exists.value());
  const auto a_size = foundation::file_size(a);
  APPARCH_CHECK(a_size.ok() && a_size.value() == 5U);

  const auto b = root / "sub" / "b.txt";
  APPARCH_CHECK(foundation::copy_file(a, b).ok());
  const auto b_read = foundation::read_file(b);
  APPARCH_CHECK(b_read.ok());
  APPARCH_CHECK_EQ(b_read.ok() ? b_read.value() : std::string(),
                   std::string("hello"));
  const auto clash = foundation::copy_file(a, b);  // exists, no overwrite
  APPARCH_CHECK(!clash.ok());
  APPARCH_CHECK(clash.error().is(foundation::ErrorCode::kAlreadyExists));
  APPARCH_CHECK(foundation::copy_file(a, b, true).ok());
  const auto c = root / "moved.txt";
  APPARCH_CHECK(foundation::move_file(b, c).ok());
  const auto b_after_move = foundation::file_exists(b);
  APPARCH_CHECK(b_after_move.ok() && !b_after_move.value());
  const auto c_exists = foundation::file_exists(c);
  APPARCH_CHECK(c_exists.ok() && c_exists.value());

  const auto p = foundation::expand_home("~/apparch-test");
  APPARCH_CHECK(p.is_absolute());
  const foundation::Result<std::filesystem::path> absolute =
      foundation::absolute_lexical("a/../b");
  APPARCH_CHECK(absolute.ok());
  APPARCH_CHECK(absolute.ok() && absolute.value().filename() == "b");
}

APPARCH_TEST_CASE("diagnostics stopwatch and metrics") {
  foundation::Stopwatch watch;
  APPARCH_CHECK(watch.elapsed_millis() >= 0);
  watch.reset();

  int finished = 0;
  {
    auto sw = foundation::make_scoped_stopwatch(
        [&finished](std::int64_t) { finished = 1; });
    APPARCH_CHECK_EQ(finished, 0);
  }
  APPARCH_CHECK_EQ(finished, 1);

  foundation::MetricsRegistry metrics;
  metrics.clear();
  metrics.increment("events", 3);
  metrics.increment("events", 2);
  metrics.set("gauge", 10);
  APPARCH_CHECK_EQ(metrics.get("events"), 5);
  APPARCH_CHECK_EQ(metrics.get("gauge"), 10);
  const auto snap = metrics.snapshot();
  APPARCH_CHECK_EQ(snap.size(), 2U);
  metrics.clear();
  APPARCH_CHECK(metrics.snapshot().empty());
}

APPARCH_TEST_CASE("shared library and plugin host") {
  // Platform naming helpers drive the scan filter.
  const std::string library_name = foundation::shared_library_name("demo");
  APPARCH_CHECK(library_name.find("demo") != std::string::npos);
  APPARCH_CHECK(foundation::ends_with(library_name,
                                      foundation::shared_library_extension()));

  // A missing file reports an error instead of aborting.
  APPARCH_CHECK(
      !foundation::SharedLibrary::open("apparch-no-such-library-42").ok());

  const foundation::Result<std::filesystem::path> exe_dir =
      foundation::executable_dir();
  APPARCH_CHECK(exe_dir.ok());
  APPARCH_CHECK(exe_dir.ok() && !exe_dir.value().empty());

  // A plain text file is neither a library nor a plugin.
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-plugin-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch));
  const std::filesystem::path text_file = scratch / "not-a-plugin.txt";
  APPARCH_CHECK(foundation::write_file(text_file, "hello"));
  APPARCH_CHECK(!foundation::SharedLibrary::open(text_file).ok());
  APPARCH_CHECK(!foundation::Plugin::load(text_file).ok());

#if defined(APPARCH_TEST_PLUGIN_PATH)
  const std::filesystem::path plugin_path(APPARCH_TEST_PLUGIN_PATH);

  // The primitive: open the library and find the documented entry symbol.
  auto library = foundation::SharedLibrary::open(plugin_path);
  APPARCH_CHECK(library.ok());
  if (library.ok()) {
    APPARCH_CHECK(library.value().has_symbol(APPARCH_PLUGIN_ENTRY_SYMBOL));
    APPARCH_CHECK(!library.value().has_symbol("apparch_no_such_symbol"));
  }

  // Loading through the ABI validates the descriptor and exposes metadata.
  auto plugin = foundation::Plugin::load(plugin_path);
  APPARCH_CHECK(plugin.ok());
  if (plugin.ok()) {
    const std::optional<foundation::PluginInfo> info = plugin.value().info();
    APPARCH_CHECK(info && info.value().name == "test");
    APPARCH_CHECK(info && info.value().version == "1.0.0");
    APPARCH_CHECK(info && info.value().features.size() == 1U);
    APPARCH_CHECK(plugin.value().has_feature("counter"));
    APPARCH_CHECK(!plugin.value().has_feature("missing"));

    const foundation::Result<void*> instance = plugin.value().create("counter");
    APPARCH_CHECK(instance.ok() && instance.value() != nullptr);
    if (instance.ok()) {
      plugin.value().destroy("counter", instance.value());
    }
    const foundation::Result<void*> missing = plugin.value().create("missing");
    APPARCH_CHECK(!missing.ok());
    APPARCH_CHECK(missing.error().is(foundation::ErrorCode::kNotFound));

    // The RAII handle releases the instance through the plugin's own destroy().
    foundation::Result<foundation::FeatureHandle> created =
        plugin.value().create_handle("counter");
    APPARCH_CHECK(created.ok());
    if (created.ok()) {
      foundation::FeatureHandle handle = std::move(created).take();
      APPARCH_CHECK(handle);
      APPARCH_CHECK(handle.get() != nullptr);
      foundation::FeatureHandle moved = std::move(handle);
      APPARCH_CHECK(moved);
      APPARCH_CHECK(!handle);
      moved.reset();
      APPARCH_CHECK(!moved);
    }
    const foundation::Result<foundation::FeatureHandle> missing_handle =
        plugin.value().create_handle("missing");
    APPARCH_CHECK(!missing_handle.ok());
  }

  // An ABI mismatch is rejected before any plugin code runs.
  auto bad =
      foundation::Plugin::load(std::filesystem::path(APPARCH_TEST_BAD_PLUGIN_PATH));
  APPARCH_CHECK(!bad.ok());
  APPARCH_CHECK(bad.error().is(foundation::ErrorCode::kFormat));
  APPARCH_CHECK(bad.error().message.find("ABI") != std::string::npos);

  // Scanning the plugin folder loads the valid plugin and reports the rejected
  // one, so a broken drop-in never takes the host down.
  foundation::PluginHost host;
  const foundation::Result<foundation::ScanReport> scan =
      host.scan(plugin_path.parent_path());
  APPARCH_CHECK(scan.ok());
  if (scan.ok()) {
    APPARCH_CHECK(scan.value().loaded >= 1U);
    APPARCH_CHECK(!scan.value().errors.empty());
  }
  APPARCH_CHECK(host.find("test") != nullptr);
  APPARCH_CHECK(host.find_feature("counter") != nullptr);

  const std::vector<std::string> features = host.feature_names();
  APPARCH_CHECK(std::find(features.begin(), features.end(), "counter") !=
                features.end());

  const foundation::Result<void*> from_host = host.create("counter");
  APPARCH_CHECK(from_host.ok() && from_host.value() != nullptr);
  if (from_host.ok()) {
    if (const foundation::Plugin* owner = host.find_feature("counter")) {
      owner->destroy("counter", from_host.value());
    }
  }
  const foundation::Result<void*> absent = host.create("absent");
  APPARCH_CHECK(!absent.ok());

  // Handles must be released before the library is unloaded: destroy() runs
  // code inside the plugin, so the scope block is load-bearing, not style.
  {
    const foundation::Result<foundation::FeatureHandle> handle =
        host.create_handle("counter");
    APPARCH_CHECK(handle.ok());
    const foundation::Result<foundation::FeatureHandle> absent_handle =
        host.create_handle("absent");
    APPARCH_CHECK(!absent_handle.ok());
  }

  host.unload_all();
  APPARCH_CHECK(host.empty());
#endif

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("path helpers") {
  // home_dir() and expand_home() must agree, whatever the environment is, and
  // expanding "~" must not leave a trailing separator behind.
  const std::optional<std::filesystem::path> home = foundation::home_dir();
  if (!home) {
    return;  // neither HOME nor USERPROFILE is set
  }
  APPARCH_CHECK_EQ(foundation::expand_home("~"), home.value());
  APPARCH_CHECK_EQ(foundation::expand_home("~/notes"), home.value() / "notes");
  APPARCH_CHECK_EQ(foundation::expand_home("notes"), std::filesystem::path("notes"));
}

APPARCH_TEST_CASE("directory listing") {
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-file-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch));

  APPARCH_CHECK(foundation::write_file(scratch / "a.txt", "hello"));
  APPARCH_CHECK(foundation::write_file(scratch / "b.txt", "0123456789"));
  APPARCH_CHECK(foundation::ensure_dir(scratch / "sub"));

  auto listed = foundation::list_directory(scratch);
  APPARCH_CHECK(listed.ok());
  if (listed.ok()) {
    APPARCH_CHECK_EQ(listed.value().size(), 3U);
    // Sorted by name, so the order is stable without the caller sorting again.
    APPARCH_CHECK_EQ(listed.value()[0].name, std::string("a.txt"));
    APPARCH_CHECK_EQ(listed.value()[0].size, static_cast<std::uintmax_t>(5U));
    APPARCH_CHECK(!listed.value()[0].is_directory);
    APPARCH_CHECK_EQ(listed.value()[1].name, std::string("b.txt"));
    APPARCH_CHECK_EQ(listed.value()[1].size, static_cast<std::uintmax_t>(10U));
    APPARCH_CHECK_EQ(listed.value()[2].name, std::string("sub"));
    APPARCH_CHECK(listed.value()[2].is_directory);
    APPARCH_CHECK_EQ(listed.value()[2].size, static_cast<std::uintmax_t>(0U));
  }

  // A missing directory is an error, not an empty listing.
  APPARCH_CHECK(!foundation::list_directory(scratch / "missing").ok());
  // A file is not a directory either.
  APPARCH_CHECK(!foundation::list_directory(scratch / "a.txt").ok());

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("format size") {
  APPARCH_CHECK_EQ(foundation::format_size(0U), std::string("0 B"));
  APPARCH_CHECK_EQ(foundation::format_size(1023U), std::string("1023 B"));
  APPARCH_CHECK_EQ(foundation::format_size(1024U), std::string("1.0 KB"));
  APPARCH_CHECK_EQ(foundation::format_size(1536U), std::string("1.5 KB"));
  APPARCH_CHECK_EQ(foundation::format_size(1024U * 1024U), std::string("1.0 MB"));
}

APPARCH_TEST_CASE("file browser") {
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-browser-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch));
  APPARCH_CHECK(foundation::write_file(scratch / "zeta.txt", "z"));
  APPARCH_CHECK(foundation::write_file(scratch / "alpha.txt", "aaaa"));
  APPARCH_CHECK(foundation::ensure_dir(scratch / "folder"));

  foundation::LoggerRegistry loggers;
  const auto logger = loggers.create("browser-tests");
  application::FileBrowser browser(logger, scratch);
  APPARCH_CHECK_EQ(browser.entries().size(), 3U);
  APPARCH_CHECK_EQ(browser.directory_count(), 1U);
  APPARCH_CHECK_EQ(browser.file_count(), 2U);

  // Directories lead, then names in ascending order.
  APPARCH_CHECK_EQ(browser.entries()[0].name, std::string("folder"));
  APPARCH_CHECK_EQ(browser.entries()[1].name, std::string("alpha.txt"));
  APPARCH_CHECK_EQ(browser.entries()[2].name, std::string("zeta.txt"));

  // Size sorting keeps the directory pinned to the top.
  browser.sort_by(application::SortKey::kSize, true);
  APPARCH_CHECK_EQ(browser.entries()[0].name, std::string("folder"));
  APPARCH_CHECK_EQ(browser.entries()[1].name, std::string("zeta.txt"));

  APPARCH_CHECK(browser.navigate(scratch / "folder").ok());
  APPARCH_CHECK_EQ(browser.entries().size(), 0U);
  APPARCH_CHECK(browser.go_up());
  APPARCH_CHECK_EQ(browser.entries().size(), 3U);

  // A failed navigation keeps the previous listing on screen.
  APPARCH_CHECK(!browser.navigate(scratch / "missing").ok());
  APPARCH_CHECK_EQ(browser.entries().size(), 3U);
  APPARCH_CHECK(!browser.last_error().empty());

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("file removal and copy") {
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-copy-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch / "tree" / "inner"));
  APPARCH_CHECK(foundation::write_file(scratch / "tree" / "a.txt", "alpha"));
  APPARCH_CHECK(
      foundation::write_file(scratch / "tree" / "inner" / "b.txt", "beta"));

  // A directory copy recreates the whole tree, not just the top level.
  APPARCH_CHECK(foundation::copy_path(scratch / "tree", scratch / "copy"));
  APPARCH_CHECK(path_exists(scratch / "copy" / "a.txt"));
  APPARCH_CHECK(path_exists(scratch / "copy" / "inner" / "b.txt"));
  APPARCH_CHECK_EQ(path_size(scratch / "copy" / "inner" / "b.txt"),
                   static_cast<std::uintmax_t>(4U));

  // An existing destination is kept unless overwrite is requested.
  APPARCH_CHECK(!foundation::copy_path(scratch / "tree", scratch / "copy"));

  // remove_path() must refuse a non-empty directory: that is its safety net.
  APPARCH_CHECK(!foundation::remove_path(scratch / "copy"));
  APPARCH_CHECK(path_exists(scratch / "copy"));

  APPARCH_CHECK(foundation::remove_path(scratch / "copy" / "a.txt"));
  APPARCH_CHECK(!path_exists(scratch / "copy" / "a.txt"));

  // remove_all() is the recursive one.
  APPARCH_CHECK(foundation::remove_all(scratch / "copy"));
  APPARCH_CHECK(!path_exists(scratch / "copy"));

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("file browser write operations") {
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-write-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch));

  foundation::LoggerRegistry loggers;
  const auto logger = loggers.create("write-tests");
  application::FileBrowser browser(logger, scratch);
  const auto find = [&browser](std::string_view name)
      -> const application::FileEntry* {
    for (const application::FileEntry& entry : browser.entries()) {
      if (entry.name == name) {
        return &entry;
      }
    }
    return nullptr;
  };

  APPARCH_CHECK(browser.create_folder("docs").ok());
  APPARCH_CHECK(path_exists(scratch / "docs"));
  const auto duplicate = browser.create_folder("docs");
  APPARCH_CHECK(!duplicate.ok());
  APPARCH_CHECK(duplicate.error().is(foundation::ErrorCode::kAlreadyExists));
  const auto separator = browser.create_folder("a/b");
  APPARCH_CHECK(!separator.ok());
  APPARCH_CHECK(separator.error().is(foundation::ErrorCode::kInvalidArgument));
  const auto traversal = browser.create_folder("..");
  APPARCH_CHECK(!traversal.ok());
  APPARCH_CHECK(traversal.error().is(foundation::ErrorCode::kInvalidArgument));

  APPARCH_CHECK(browser.create_file("empty.txt").ok());
  APPARCH_CHECK(path_exists(scratch / "empty.txt"));
  APPARCH_CHECK(path_size(scratch / "empty.txt") == 0U);
  APPARCH_CHECK(find("empty.txt") != nullptr);
  const auto fileDuplicate = browser.create_file("empty.txt");
  APPARCH_CHECK(!fileDuplicate.ok());
  APPARCH_CHECK(fileDuplicate.error().is(foundation::ErrorCode::kAlreadyExists));
  const auto fileSeparator = browser.create_file("x/y.txt");
  APPARCH_CHECK(!fileSeparator.ok());
  APPARCH_CHECK(fileSeparator.error().is(foundation::ErrorCode::kInvalidArgument));

  const application::FileEntry* docs = find("docs");
  APPARCH_CHECK(docs != nullptr);
  if (docs != nullptr) {
    APPARCH_CHECK(browser.rename_entry(docs->path, "archive").ok());
    APPARCH_CHECK(path_exists(scratch / "archive"));
    APPARCH_CHECK(!path_exists(scratch / "docs"));
  }

  APPARCH_CHECK(foundation::write_file(scratch / "note.txt", "hi"));
  APPARCH_CHECK(browser.refresh().ok());
  const application::FileEntry* note = find("note.txt");
  APPARCH_CHECK(note != nullptr);
  if (note != nullptr) {
    // Copy into a sibling directory; the current listing stays as it is.
    APPARCH_CHECK(browser.copy_into(note->path, scratch / "archive").ok());
    APPARCH_CHECK(path_exists(scratch / "archive" / "note.txt"));
    // Copying the same name again must not silently overwrite.
    const auto clash = browser.copy_into(note->path, scratch / "archive");
    APPARCH_CHECK(!clash.ok());
    APPARCH_CHECK(clash.error().is(foundation::ErrorCode::kAlreadyExists));

    APPARCH_CHECK(browser.remove_entry(note->path).ok());
    APPARCH_CHECK(!path_exists(scratch / "note.txt"));
    APPARCH_CHECK(find("note.txt") == nullptr);
  }

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("file browser move, empty directory and filter") {
  const std::filesystem::path scratch =
      std::filesystem::temp_directory_path() / "apparch-move-tests";
  std::filesystem::remove_all(scratch);
  APPARCH_CHECK(foundation::ensure_dir(scratch));
  foundation::LoggerRegistry loggers;
  application::FileBrowser browser(loggers.create("move-tests"), scratch);

  APPARCH_CHECK(browser.create_folder("src").ok());
  APPARCH_CHECK(browser.create_folder("dst").ok());
  // Files live in the listed directory; src stays non-empty for the
  // remove_path test at the end.
  APPARCH_CHECK(foundation::write_file(scratch / "a.txt", "a"));
  APPARCH_CHECK(foundation::write_file(scratch / "Abc.txt", "b"));
  APPARCH_CHECK(foundation::write_file(scratch / "src" / "keep.txt", "k"));
  APPARCH_CHECK(browser.refresh().ok());

  const auto moved = browser.move_into(scratch / "a.txt", scratch / "dst");
  APPARCH_CHECK(moved.ok());
  APPARCH_CHECK(path_exists(scratch / "dst" / "a.txt"));
  APPARCH_CHECK(!path_exists(scratch / "a.txt"));

  // A same-name target is never overwritten; a vanished source is not found.
  const auto again = browser.move_into(scratch / "a.txt", scratch / "dst");
  APPARCH_CHECK(!again.ok());
  APPARCH_CHECK(again.error().is(foundation::ErrorCode::kNotFound));

  // Filter is case-insensitive and does not mutate the filesystem.
  browser.set_filter("abc");
  APPARCH_CHECK_EQ(browser.entries().size(), std::size_t(1));
  APPARCH_CHECK(path_exists(scratch / "Abc.txt"));
  browser.set_filter("");
  APPARCH_CHECK(browser.entries().size() > 1U);

  APPARCH_CHECK(browser.sort_key() == application::SortKey::kName);
  browser.sort_by(application::SortKey::kSize, false);
  APPARCH_CHECK(browser.sort_key() == application::SortKey::kSize);
  APPARCH_CHECK(!browser.ascending());

  // remove_path only takes an empty directory; remove_all is the explicit
  // "take the whole tree" operation and is tested separately.
  APPARCH_CHECK(browser.create_folder("empty").ok());
  const auto emptied = browser.remove_empty_directory(scratch / "empty");
  APPARCH_CHECK(emptied.ok());
  APPARCH_CHECK(!path_exists(scratch / "empty"));
  const auto non_empty = browser.remove_empty_directory(scratch / "src");
  APPARCH_CHECK(!non_empty.ok());
  APPARCH_CHECK(non_empty.error().is(foundation::ErrorCode::kIo));
  APPARCH_CHECK(path_exists(scratch / "src"));

  std::filesystem::remove_all(scratch);
}

APPARCH_TEST_CASE("glob matching") {
  using foundation::glob_is_literal;
  using foundation::glob_match;

  APPARCH_CHECK(glob_match("*.txt", "a.txt"));
  APPARCH_CHECK(!glob_match("*.txt", "a.md"));
  APPARCH_CHECK(glob_match("a?c", "abc"));
  APPARCH_CHECK(!glob_match("a?c", "a/c"));
  // A single star never crosses a separator; a double star does.
  APPARCH_CHECK(!glob_match("*", "a/b"));
  APPARCH_CHECK(glob_match("**", "a/b"));
  APPARCH_CHECK(glob_match("[a-c]x", "bx"));
  APPARCH_CHECK(!glob_match("[a-c]x", "dx"));
  APPARCH_CHECK(glob_match("[!a-c]x", "dx"));
  APPARCH_CHECK(glob_match("[^a-c]x", "dx"));
  APPARCH_CHECK(glob_match("src/**/test.cpp", "src/test.cpp"));
  APPARCH_CHECK(glob_match("src/**/test.cpp", "src/a/b/test.cpp"));
  APPARCH_CHECK(!glob_match("src/**/test.cpp", "src/a/b/test.hpp"));
  APPARCH_CHECK(glob_match("a/**", "a/b/c"));
  // An unterminated class is a literal '['.
  APPARCH_CHECK(glob_match("[abc", "[abc"));
  APPARCH_CHECK(glob_is_literal("plain.txt"));
  APPARCH_CHECK(!glob_is_literal("a*"));
  APPARCH_CHECK(!glob_is_literal("a?"));
  APPARCH_CHECK(!glob_is_literal("a[bc]"));
}

APPARCH_TEST_CASE("checksums and hashes") {
  // Standard check value for CRC-32/IEEE.
  APPARCH_CHECK_EQ(foundation::crc32("123456789"), 0xCBF43926U);
  // Chunked hashing must equal hashing the whole buffer at once.
  APPARCH_CHECK_EQ(foundation::crc32("456789", foundation::crc32("123")),
                   foundation::crc32("123456789"));

  APPARCH_CHECK_EQ(foundation::fnv1a64(""), 14695981039346656037ULL);
  APPARCH_CHECK_EQ(foundation::fnv1a64("a"), 0xaf63dc4c8601ec8cULL);

  APPARCH_CHECK_EQ(
      foundation::sha256_hex(""),
      std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b78"
                  "52b855"));
  APPARCH_CHECK_EQ(
      foundation::sha256_hex("abc"),
      std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f2"
                  "0015ad"));
  APPARCH_CHECK_EQ(
      foundation::sha256_hex(
          "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
      std::string("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419"
                  "db06c1"));
}

APPARCH_TEST_CASE("unicode conversion") {
  const auto chinese = foundation::utf8_to_utf16("\xE4\xB8\xAD\xE6\x96\x87");
  APPARCH_CHECK(chinese.ok());
  APPARCH_CHECK_EQ(chinese.value().size(), std::size_t(2));
  APPARCH_CHECK_EQ(static_cast<std::uint32_t>(chinese.value()[0]), 0x4E2DU);

  // U+1F600 becomes a surrogate pair in UTF-16 and must round-trip.
  const auto emoji = foundation::utf8_to_utf16("\xF0\x9F\x98\x80");
  APPARCH_CHECK(emoji.ok());
  APPARCH_CHECK_EQ(emoji.value().size(), std::size_t(2));
  APPARCH_CHECK_EQ(static_cast<std::uint32_t>(emoji.value()[0]), 0xD83DU);
  APPARCH_CHECK_EQ(static_cast<std::uint32_t>(emoji.value()[1]), 0xDE00U);
  const auto back = foundation::utf16_to_utf8(emoji.value());
  APPARCH_CHECK(back.ok());
  const std::string back_text = back.value();
  APPARCH_CHECK_EQ(back_text, std::string("\xF0\x9F\x98\x80"));

  const auto code_points =
      foundation::utf8_to_utf32("a\xE4\xB8\xAD\xF0\x9F\x98\x80");
  APPARCH_CHECK(code_points.ok());
  APPARCH_CHECK_EQ(code_points.value().size(), std::size_t(3));
  APPARCH_CHECK_EQ(static_cast<std::uint32_t>(code_points.value()[1]), 0x4E2DU);
  const auto utf8_again = foundation::utf32_to_utf8(code_points.value());
  APPARCH_CHECK(utf8_again.ok());
  const std::string utf8_again_text = utf8_again.value();
  APPARCH_CHECK_EQ(utf8_again_text,
                   std::string("a\xE4\xB8\xAD\xF0\x9F\x98\x80"));

  // Invalid input fails instead of silently becoming U+FFFD.
  APPARCH_CHECK(!foundation::utf8_to_utf16("\xFF").ok());
  APPARCH_CHECK(!foundation::utf8_to_utf16("\xC0\x80").ok());      // overlong
  APPARCH_CHECK(!foundation::utf8_to_utf16("\xED\xA0\x80").ok());  // surrogate
  APPARCH_CHECK(!foundation::utf8_to_utf16("\xE4\xB8").ok());      // truncated
  const auto lone = foundation::utf16_to_utf8(std::u16string(1, u'\xD800'));
  APPARCH_CHECK(!lone.ok());
  APPARCH_CHECK(lone.error().is(foundation::ErrorCode::kFormat));
}

APPARCH_TEST_CASE("config typed access and save") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-config-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto path = root / "apparch.ini";
  {
    std::ofstream out(path);
    out << "# comment\n";
    out << "storage.backend = file\n";
    out << "retries=3\n";
    out << "ratio=1.5\n";
    out << "verbose=yes\n";
    out << "broken=abc\n";
    out << "no equals sign\n";
  }

  const auto config = foundation::Config::load(path);
  APPARCH_CHECK(config.ok());
  APPARCH_CHECK_EQ(config.value().size(), std::size_t(5));
  APPARCH_CHECK_EQ(config.value().get("storage.backend"), std::string("file"));
  APPARCH_CHECK_EQ(config.value().get("missing", "fallback"),
                   std::string("fallback"));
  APPARCH_CHECK(!config.value().find("missing").has_value());
  const auto retries = config.value().get_int("retries");
  APPARCH_CHECK(retries.ok());
  const std::int64_t retries_value = retries.value();
  APPARCH_CHECK_EQ(retries_value, std::int64_t(3));
  const auto ratio = config.value().get_double("ratio");
  APPARCH_CHECK(ratio.ok());
  const double ratio_value = ratio.value();
  APPARCH_CHECK_EQ(ratio_value, 1.5);
  APPARCH_CHECK(config.value().get_bool("verbose").value());
  APPARCH_CHECK(!config.value().get_bool("storage.backend").ok());
  APPARCH_CHECK(config.value().get_int("broken").error().is(
      foundation::ErrorCode::kFormat));
  APPARCH_CHECK(config.value().get_int("missing").error().is(
      foundation::ErrorCode::kNotFound));

  // save() round-trips and writes keys in sorted order.
  foundation::Config edited = config.value();
  edited.set("retries", "5");
  edited.erase("broken");
  const auto saved = edited.save(path);
  APPARCH_CHECK(saved.ok());
  const auto reloaded = foundation::Config::load(path);
  APPARCH_CHECK(reloaded.ok());
  const auto reloaded_retries = reloaded.value().get_int("retries");
  APPARCH_CHECK(reloaded_retries.ok());
  const std::int64_t reloaded_retries_value = reloaded_retries.value();
  APPARCH_CHECK_EQ(reloaded_retries_value, std::int64_t(5));
  APPARCH_CHECK(!reloaded.value().find("broken").has_value());
  const std::vector<std::string> reloaded_keys = reloaded.value().keys();
  APPARCH_CHECK_EQ(reloaded_keys.front(), std::string("ratio"));
}

APPARCH_TEST_CASE("walk directory") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-walk-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root / "a" / "b");
  std::ofstream(root / "top.txt") << "x";
  std::ofstream(root / "a" / "one.txt") << "x";
  std::ofstream(root / "a" / "b" / "two.txt") << "x";
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto all = foundation::walk_directory(root);
  APPARCH_CHECK(all.ok());
  APPARCH_CHECK(all.value().errors.empty());
  // 3 files plus the directories a and a/b.
  APPARCH_CHECK_EQ(all.value().entries.size(), std::size_t(5));

  foundation::WalkOptions files_only;
  files_only.include_directories = false;
  const auto files = foundation::walk_directory(root, files_only);
  APPARCH_CHECK(files.ok());
  APPARCH_CHECK_EQ(files.value().entries.size(), std::size_t(3));

  foundation::WalkOptions shallow;
  shallow.max_depth = 0;
  const auto shallow_result = foundation::walk_directory(root, shallow);
  APPARCH_CHECK(shallow_result.ok());
  // Only the direct children: top.txt and the directory a.
  APPARCH_CHECK_EQ(shallow_result.value().entries.size(), std::size_t(2));

  const auto missing = foundation::walk_directory(root / "absent");
  APPARCH_CHECK(!missing.ok());
  APPARCH_CHECK(missing.error().is(foundation::ErrorCode::kNotFound));
}

APPARCH_TEST_CASE("memory mapped file") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-mmap-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  const auto path = root / "data.txt";
  APPARCH_CHECK(foundation::write_file(path, "hello mmap").ok());

  auto mapped = foundation::MappedFile::open(path);
  APPARCH_CHECK(mapped.ok());
  APPARCH_CHECK_EQ(mapped.value().size(), std::size_t(10));
  const std::string_view view = mapped.value().view();
  APPARCH_CHECK_EQ(std::string(view), std::string("hello mmap"));

  // Moving keeps the mapping valid and empties the source.
  foundation::MappedFile moved = std::move(mapped).take();
  APPARCH_CHECK_EQ(moved.size(), std::size_t(10));
  APPARCH_CHECK_EQ(std::string(moved.view()), std::string("hello mmap"));
  moved.reset();
  APPARCH_CHECK_EQ(moved.size(), std::size_t(0));

  // An empty file is a valid mapping with nothing in it.
  const auto empty_path = root / "empty.bin";
  APPARCH_CHECK(foundation::write_file(empty_path, "").ok());
  const auto empty = foundation::MappedFile::open(empty_path);
  APPARCH_CHECK(empty.ok());
  APPARCH_CHECK_EQ(empty.value().size(), std::size_t(0));
  APPARCH_CHECK(empty.value().data() == nullptr);

  const auto missing = foundation::MappedFile::open(root / "absent.bin");
  APPARCH_CHECK(!missing.ok());
  APPARCH_CHECK(missing.error().is(foundation::ErrorCode::kNotFound));

  // A directory cannot be mapped on either platform.
  const auto directory = foundation::MappedFile::open(root);
  APPARCH_CHECK(!directory.ok());
}

APPARCH_TEST_CASE("run process") {
#if defined(_WIN32)
  const std::string comspec = foundation::get_env("COMSPEC");
  const std::filesystem::path shell =
      comspec.empty() ? std::filesystem::path("cmd.exe")
                      : std::filesystem::path(comspec);
  const std::vector<std::string> echo_args = {"/c", "echo hello"};
  const std::vector<std::string> exit_args = {"/c", "exit 3"};
#else
  const std::filesystem::path shell = "/bin/sh";
  const std::vector<std::string> echo_args = {"-c", "echo hello"};
  const std::vector<std::string> exit_args = {"-c", "exit 3"};
#endif

  const auto echoed = foundation::run_process(shell, echo_args);
  APPARCH_CHECK(echoed.ok());
  APPARCH_CHECK_EQ(echoed.value().exit_code, 0);
  APPARCH_CHECK(echoed.value().stdout_text.find("hello") != std::string::npos);

  const auto failed = foundation::run_process(shell, exit_args);
  APPARCH_CHECK(failed.ok());
  APPARCH_CHECK_EQ(failed.value().exit_code, 3);

  foundation::ProcessOptions capped;
  capped.max_output_bytes = 4U;
  const auto truncated = foundation::run_process(shell, echo_args, capped);
  APPARCH_CHECK(truncated.ok());
  APPARCH_CHECK(truncated.value().truncated);
  APPARCH_CHECK(truncated.value().stdout_text.size() <= 4U);

  const auto missing = foundation::run_process(
      std::filesystem::path("definitely-not-a-real-program-xyz"), {});
#if defined(_WIN32)
  APPARCH_CHECK(!missing.ok());
  APPARCH_CHECK(missing.error().is(foundation::ErrorCode::kNotFound));
#else
  // POSIX cannot see the child's exec() failure, so 127 is the contract.
  APPARCH_CHECK(missing.ok());
  APPARCH_CHECK_EQ(missing.value().exit_code, 127);
#endif
}

APPARCH_TEST_CASE("compression roundtrip") {
  const std::string input =
      "apparch compression roundtrip " + std::string(1000, 'x');

  if (!foundation::compression_available()) {
    // A build without a backend must say so instead of storing the data as-is.
    const auto packed = foundation::compress(input);
    APPARCH_CHECK(!packed.ok());
    APPARCH_CHECK(packed.error().is(foundation::ErrorCode::kNotConfigured));
    return;
  }

  for (const foundation::CompressionFormat format :
       {foundation::CompressionFormat::kZlib,
        foundation::CompressionFormat::kGzip,
        foundation::CompressionFormat::kDeflate}) {
    const auto packed = foundation::compress(input, format);
    APPARCH_CHECK(packed.ok());
    const std::string packed_text = packed.value();
    APPARCH_CHECK(packed_text.size() < input.size());

    const auto unpacked = foundation::decompress(packed_text, format);
    APPARCH_CHECK(unpacked.ok());
    const std::string unpacked_text = unpacked.value();
    APPARCH_CHECK_EQ(unpacked_text, input);
  }

  const auto packed = foundation::compress(input);
  APPARCH_CHECK(packed.ok());
  std::string corrupt = packed.value();
  corrupt[corrupt.size() / 2U] ^= 0xFF;
  APPARCH_CHECK(!foundation::decompress(corrupt).ok());

  const std::string truncated = packed.value().substr(0U, packed.value().size() / 2U);
  APPARCH_CHECK(!foundation::decompress(truncated).ok());

  // The output cap must stop a decompression bomb, not just be advisory.
  APPARCH_CHECK(!foundation::decompress(packed.value(),
                                        foundation::CompressionFormat::kZlib, 16U)
                     .ok());
}

APPARCH_TEST_CASE("file watcher") {
  const auto root =
      std::filesystem::temp_directory_path() / "apparch-watch-tests";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto cleanup = foundation::make_scope_guard(
      [&root]() { std::filesystem::remove_all(root); });

  auto watcher = foundation::FileWatcher::create(root);
  if (!watcher.ok()) {
    // macOS has no backend; that must be kUnsupported, not a vague failure.
    APPARCH_CHECK(watcher.error().is(foundation::ErrorCode::kUnsupported));
    return;
  }
  APPARCH_CHECK(watcher.value().valid());

  APPARCH_CHECK(foundation::write_file(root / "new.txt", "x").ok());

  bool saw_added = false;
  for (int attempt = 0; attempt < 200 && !saw_added; ++attempt) {
    const auto events = watcher.value().poll();
    APPARCH_CHECK(events.ok());
    for (const foundation::FileEvent& event : events.value()) {
      if (event.path.filename() == "new.txt") {
        saw_added = true;
      }
    }
    if (!saw_added) {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  }
  APPARCH_CHECK(saw_added);

  APPARCH_CHECK(foundation::remove_path(root / "new.txt").ok());
  bool saw_removed = false;
  for (int attempt = 0; attempt < 200 && !saw_removed; ++attempt) {
    const auto events = watcher.value().poll();
    APPARCH_CHECK(events.ok());
    for (const foundation::FileEvent& event : events.value()) {
      if (event.path.filename() == "new.txt" &&
          event.change == foundation::FileChange::kRemoved) {
        saw_removed = true;
      }
    }
    if (!saw_removed) {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  }
  APPARCH_CHECK(saw_removed);
}

APPARCH_TEST_CASE("regex") {
  const auto number = foundation::Regex::compile("\\d{3}-\\d{4}");
  APPARCH_CHECK(number.ok());
  APPARCH_CHECK(number.value().matches("555-1234"));
  APPARCH_CHECK(!number.value().matches("555-12345"));
  APPARCH_CHECK(number.value().search("call 555-1234 now"));

  const auto groups = foundation::Regex::compile("(\\w+)@(\\w+)\\.com");
  APPARCH_CHECK(groups.ok());
  const auto user = groups.value().capture("mail: alice@example.com", 1);
  APPARCH_CHECK(user.has_value());
  const std::string user_text = user.value_or("");
  APPARCH_CHECK_EQ(user_text, std::string("alice"));

  const auto missing_group = groups.value().capture("no match here", 1);
  APPARCH_CHECK(!missing_group.has_value());

  const std::string replaced =
      groups.value().replace_all("a@x.com b@y.com", "$1");
  APPARCH_CHECK_EQ(replaced, std::string("a b"));

  const auto insensitive = foundation::Regex::compile("hello", true);
  APPARCH_CHECK(insensitive.ok());
  APPARCH_CHECK(insensitive.value().matches("HeLLo"));

  // An invalid pattern is a compile failure, not an empty regex.
  const auto broken = foundation::Regex::compile("(");
  APPARCH_CHECK(!broken.ok());
  APPARCH_CHECK(broken.error().is(foundation::ErrorCode::kFormat));
}

APPARCH_TEST_CASE("http client") {
  // URL parsing needs no network.
  const auto parsed = platform::parse_http_url("http://example.com:8080/a?b=1");
  APPARCH_CHECK(parsed.ok());
  const std::string parsed_host = parsed.value().host;
  const std::string parsed_port = parsed.value().port;
  const std::string parsed_target = parsed.value().target;
  APPARCH_CHECK_EQ(parsed_host, std::string("example.com"));
  APPARCH_CHECK_EQ(parsed_port, std::string("8080"));
  APPARCH_CHECK_EQ(parsed_target, std::string("/a?b=1"));

  const auto default_port = platform::parse_http_url("http://example.com/");
  APPARCH_CHECK(default_port.ok());
  const std::string default_port_text = default_port.value().port;
  APPARCH_CHECK_EQ(default_port_text, std::string("80"));

  APPARCH_CHECK(!platform::parse_http_url("example.com").ok());
  APPARCH_CHECK(!platform::parse_http_url("http://[::1]/").ok());

  LoopbackServer server;
  const bool started = server.start(
      "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
  APPARCH_CHECK(started);
  if (started) {
    platform::HttpRequest request;
    request.url =
        "http://127.0.0.1:" + std::to_string(server.port()) + "/test";
    const auto response = platform::http_request(request);
    APPARCH_CHECK(response.ok());
    APPARCH_CHECK_EQ(response.value().status, 200);
    const std::string body = response.value().body;
    APPARCH_CHECK_EQ(body, std::string("hello"));
    server.stop();
  }

  // https must fail loudly instead of silently falling back to plaintext.
  platform::HttpRequest secure;
  secure.url = "https://example.com/";
  const auto unsupported = platform::http_request(secure);
  APPARCH_CHECK(!unsupported.ok());
  APPARCH_CHECK(unsupported.error().is(foundation::ErrorCode::kUnsupported));
}

APPARCH_TEST_CASE("media player playback") {
  auto frames = std::make_shared<std::vector<std::int64_t>>();
  auto states = std::make_shared<std::vector<application::PlaybackState>>();
  std::mutex log_mutex;

  application::MediaPlayer player(std::make_unique<FakeMediaSource>(),
                                  std::make_unique<FakeAudioOutput>());
  player.set_video_frame_handler([&](const platform::VideoFrame& frame) {
    std::lock_guard<std::mutex> lock(log_mutex);
    frames->push_back(frame.timestamp_ms);
  });
  player.set_state_handler([&](application::PlaybackState value) {
    std::lock_guard<std::mutex> lock(log_mutex);
    states->push_back(value);
  });

  APPARCH_CHECK_EQ(player.duration_ms(), std::int64_t(600));
  const foundation::Result<void> started = player.play();
  APPARCH_CHECK(started.ok());
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
  APPARCH_CHECK_EQ(player.position_ms(), std::int64_t(600));

  std::vector<std::int64_t> seen;
  {
    std::lock_guard<std::mutex> lock(log_mutex);
    seen = *frames;
    APPARCH_CHECK(!states->empty());
    APPARCH_CHECK(states->front() == application::PlaybackState::kPlaying);
    APPARCH_CHECK(states->back() == application::PlaybackState::kEnded);
  }
  APPARCH_CHECK_EQ(seen.size(), std::size_t(3));
  if (seen.size() == 3) {
    APPARCH_CHECK_EQ(seen[0], std::int64_t(0));
    APPARCH_CHECK_EQ(seen[1], std::int64_t(200));
    APPARCH_CHECK_EQ(seen[2], std::int64_t(400));
  }
  APPARCH_CHECK_EQ(player.dropped_frames(), std::uint64_t(0));
}

APPARCH_TEST_CASE("media player tolerates async decode timeouts") {
  auto frames = std::make_shared<std::vector<std::int64_t>>();
  std::mutex log_mutex;
  application::MediaPlayer player(std::make_unique<TimeoutMediaSource>(),
                                  std::make_unique<FakeAudioOutput>());
  player.set_video_frame_handler([&](const platform::VideoFrame& frame) {
    std::lock_guard<std::mutex> lock(log_mutex);
    frames->push_back(frame.timestamp_ms);
  });

  APPARCH_CHECK(player.play().ok());
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
  std::lock_guard<std::mutex> lock(log_mutex);
  APPARCH_CHECK_EQ(frames->size(), std::size_t(3));
  APPARCH_CHECK_EQ(player.dropped_frames(), std::uint64_t(0));
}

APPARCH_TEST_CASE("media player keeps audio flowing while video is late") {
  auto frames = std::make_shared<std::vector<std::int64_t>>();
  std::mutex log_mutex;
  application::MediaPlayer player(std::make_unique<FakeLateVideoSource>(),
                                  std::make_unique<FakeAudioOutput>());
  player.set_video_frame_handler([&](const platform::VideoFrame& frame) {
    std::lock_guard<std::mutex> lock(log_mutex);
    frames->push_back(frame.timestamp_ms);
  });

  const foundation::Result<void> started = player.play();
  APPARCH_CHECK(started.ok());
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
  APPARCH_CHECK_EQ(frames->size(), std::size_t(1));
  APPARCH_CHECK_EQ(player.position_ms(), std::int64_t(500));
}

APPARCH_TEST_CASE("media player drops stale video frames") {
  auto observe = [](bool enabled) {
    auto frames = std::make_shared<std::vector<std::int64_t>>();
    std::mutex log_mutex;
    application::MediaPlayer player(std::make_unique<FakeBurstVideoSource>(),
                                    std::make_unique<FakeAudioOutput>());
    player.set_frame_drop_enabled(enabled);
    player.set_video_frame_handler([&](const platform::VideoFrame& frame) {
      std::lock_guard<std::mutex> lock(log_mutex);
      frames->push_back(frame.timestamp_ms);
    });
    const foundation::Result<void> started = player.play();
    APPARCH_CHECK(started.ok());
    APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
    std::vector<std::int64_t> seen;
    {
      std::lock_guard<std::mutex> lock(log_mutex);
      seen = *frames;
    }
    return std::make_pair(seen, player.dropped_frames());
  };

  application::MediaPlayer defaults(std::make_unique<FakeBurstVideoSource>(),
                                    std::make_unique<FakeAudioOutput>());
  APPARCH_CHECK(defaults.frame_drop_enabled());
  APPARCH_CHECK_EQ(defaults.dropped_frames(), std::uint64_t(0));

  // Frame 0 is due immediately and is shown; the queue then holds 50/100/150.
  // The overflow drops frame 50. When the audio block jumps the clock to 200,
  // frame 100 is stale and must be skipped in favour of frame 150.
  const auto dropped = observe(true);
  APPARCH_CHECK_EQ(dropped.first.size(), std::size_t(2));
  if (dropped.first.size() == 2) {
    APPARCH_CHECK_EQ(dropped.first[0], std::int64_t(0));
    APPARCH_CHECK_EQ(dropped.first[1], std::int64_t(150));
  }
  APPARCH_CHECK(dropped.second >= std::uint64_t(2));

  const auto kept = observe(false);
  APPARCH_CHECK_EQ(kept.first.size(), std::size_t(3));
  if (kept.first.size() == 3) {
    APPARCH_CHECK_EQ(kept.first[0], std::int64_t(0));
    APPARCH_CHECK_EQ(kept.first[1], std::int64_t(100));
    APPARCH_CHECK_EQ(kept.first[2], std::int64_t(150));
  }
  APPARCH_CHECK_EQ(kept.second, std::uint64_t(1));
}

APPARCH_TEST_CASE("media player seeks without reopening audio") {
  auto audio = std::make_unique<SlowAudioOutput>();
  FakeAudioOutput* audio_observer = audio.get();
  std::atomic<int> frames{0};
  application::MediaPlayer player(std::make_unique<FakeMediaSource>(),
                                  std::move(audio));
  player.set_video_frame_handler(
      [&](const platform::VideoFrame&) { ++frames; });

  APPARCH_CHECK(player.play().ok());
  APPARCH_CHECK_EQ(audio_observer->open_count(), 1);

  // Forward/backward seeks while playing must not restart the audio device.
  APPARCH_CHECK(player.seek(200).ok());
  APPARCH_CHECK(player.seek(0).ok());
  APPARCH_CHECK_EQ(audio_observer->open_count(), 1);
  APPARCH_CHECK(player.state() == application::PlaybackState::kPlaying);
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
  APPARCH_CHECK(frames.load() > 0);

  // Seek while paused, then resume: the stream is reused and frames resume.
  APPARCH_CHECK(player.play().ok());
  player.pause();
  APPARCH_CHECK(player.state() == application::PlaybackState::kPaused);
  const int before = frames.load();
  APPARCH_CHECK(player.seek(400).ok());
  APPARCH_CHECK(player.state() == application::PlaybackState::kPaused);
  APPARCH_CHECK_EQ(frames.load(), before);
  APPARCH_CHECK(player.play().ok());
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
  APPARCH_CHECK(frames.load() > before);
  APPARCH_CHECK_EQ(audio_observer->open_count(), 1);
}

APPARCH_TEST_CASE("media player seek returns while decoder is blocked") {
  auto source = std::make_unique<BlockingReadSource>();
  BlockingReadSource* source_observer = source.get();
  application::MediaPlayer player(std::move(source),
                                  std::make_unique<FakeAudioOutput>());
  APPARCH_CHECK(player.play().ok());
  APPARCH_CHECK(source_observer->wait_until_reading());

  const auto start = std::chrono::steady_clock::now();
  const auto seeked = player.seek(200);
  const auto elapsed =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - start)
          .count();
  APPARCH_CHECK(seeked.ok());
  APPARCH_CHECK(elapsed < 200);
  APPARCH_CHECK_EQ(player.position_ms(), std::int64_t(200));
  APPARCH_CHECK(player.state() == application::PlaybackState::kPlaying);
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
}

APPARCH_TEST_CASE("media player seek stop and volume") {
  auto frames = std::make_shared<std::vector<std::int64_t>>();
  std::mutex log_mutex;
  auto audio = std::make_unique<FakeAudioOutput>();
  FakeAudioOutput* audio_observer = audio.get();

  application::MediaPlayer player(std::make_unique<FakeMediaSource>(),
                                  std::move(audio));
  player.set_video_frame_handler([&](const platform::VideoFrame& frame) {
    std::lock_guard<std::mutex> lock(log_mutex);
    frames->push_back(frame.timestamp_ms);
  });

  player.set_volume(0.25);
  APPARCH_CHECK_EQ(player.volume(), 0.25);
  APPARCH_CHECK_EQ(audio_observer->volume(), 0.25);

  const foundation::Result<void> started = player.play();
  APPARCH_CHECK(started.ok());
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));

  const foundation::Result<void> moved = player.seek(200);
  APPARCH_CHECK(moved.ok());
  APPARCH_CHECK_EQ(player.position_ms(), std::int64_t(200));
  APPARCH_CHECK(player.state() == application::PlaybackState::kStopped);

  const foundation::Result<void> replayed = player.play();
  APPARCH_CHECK(replayed.ok());
  APPARCH_CHECK(wait_for_state(player, application::PlaybackState::kEnded));
  std::vector<std::int64_t> replayed_frames;
  {
    std::lock_guard<std::mutex> lock(log_mutex);
    replayed_frames = *frames;
  }
  APPARCH_CHECK_EQ(replayed_frames.size(), std::size_t(5));
  if (replayed_frames.size() == 5) {
    APPARCH_CHECK_EQ(replayed_frames[3], std::int64_t(200));
    APPARCH_CHECK_EQ(replayed_frames[4], std::int64_t(400));
  }

  player.stop();
  APPARCH_CHECK_EQ(player.position_ms(), std::int64_t(0));
  APPARCH_CHECK(player.state() == application::PlaybackState::kStopped);
}

int main() { return foundation::test::run_all(); }
