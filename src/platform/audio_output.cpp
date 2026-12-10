#include "platform/audio_output.hpp"

#include "foundation/text/hex.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
// Emit the WASAPI IIDs/CLSID in this translation unit. MinGW does not export
// them from an import library, and MSVC only needs them once as well.
#include <initguid.h>
#include <audioclient.h>
#include <mmdeviceapi.h>
#include <wrl/client.h>

#include <algorithm>
#include <cstring>
#include <string>

using Microsoft::WRL::ComPtr;

// MSVC does not emit the WASAPI IID/CLSID definitions from initguid.h in this
// translation unit, so use the compiler's UUID operator there. MinGW keeps the
// link-time symbols it already exports.
#if defined(_MSC_VER)
#define APPARCH_IID(name) __uuidof(name)
#define APPARCH_CLSID(name) __uuidof(name)
#else
#define APPARCH_IID(name) IID_##name
#define APPARCH_CLSID(name) CLSID_##name
#endif

namespace apparch::platform {
namespace {

foundation::Error hresult_error(const char* function, HRESULT status,
                                std::string_view what) {
  return foundation::Error{
      foundation::ErrorCode::kIo,
      std::string(function) + ": " + std::string(what) + " (HRESULT 0x" +
          foundation::hex(static_cast<std::uint32_t>(status)) + ")"};
}

// 200 ms of slack absorbs scheduling jitter without making seeks feel laggy.
constexpr REFERENCE_TIME kBufferDuration = 2000000;

// WASAPI objects may be touched from the UI thread (pause/seek) and from the
// decoding thread (write/position). Give every entry point its own COM scope so
// neither thread has to know about the other's initialisation.
class ComScope final {
 public:
  ComScope() : status_(::CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {}
  ~ComScope() {
    if (SUCCEEDED(status_)) ::CoUninitialize();
  }

  ComScope(const ComScope&) = delete;
  ComScope& operator=(const ComScope&) = delete;

  bool ok() const noexcept {
    // RPC_E_CHANGED_MODE means another component already owns COM as STA on
    // this thread; that is safe for the calls this class makes.
    return SUCCEEDED(status_) || status_ == RPC_E_CHANGED_MODE;
  }
  HRESULT status() const noexcept { return status_; }

 private:
  HRESULT status_;
};

class WasapiOutput final : public AudioOutput {
 public:
  ~WasapiOutput() override { close(); }

  foundation::Result<void> open(int sample_rate, int channels) override;
  foundation::Result<void> write(const AudioFrame& frame) override;
  std::int64_t position_ms() const override;
  std::int64_t latency_ms() const override;
  void reset() override;
  void pause() override;
  void resume() override;
  void set_volume(double value) override;

 private:
  void close() noexcept;
  bool wait_for_room(UINT32 frames) const;
  void apply_volume();

  ComPtr<IAudioClient> client_;
  ComPtr<IAudioRenderClient> render_;
  ComPtr<ISimpleAudioVolume> volume_;
  HANDLE event_ = nullptr;
  WAVEFORMATEX format_{};
  UINT32 buffer_frames_ = 0;
  std::uint64_t written_frames_ = 0;
  double ui_volume_ = 1.0;
  bool started_ = false;
};

foundation::Result<void> WasapiOutput::open(int sample_rate, int channels) {
  // A second play() after a stop re-opens the stream; release the old client
  // first instead of leaking its event handle and reference counts.
  close();
  if (sample_rate <= 0 || channels <= 0) {
    return foundation::Result<void>(
        foundation::Error{foundation::ErrorCode::kInvalidArgument,
                          std::string(__func__) + ": invalid format " +
                              std::to_string(sample_rate) + " Hz / " +
                              std::to_string(channels) + " ch"});
  }

  const ComScope com;
  if (!com.ok()) {
    return foundation::Result<void>(
        hresult_error(__func__, com.status(), "CoInitializeEx failed"));
  }

  ComPtr<IMMDeviceEnumerator> enumerator;
  HRESULT status = ::CoCreateInstance(
      APPARCH_CLSID(MMDeviceEnumerator), nullptr, CLSCTX_ALL,
      APPARCH_IID(IMMDeviceEnumerator),
      reinterpret_cast<void**>(enumerator.GetAddressOf()));
  if (FAILED(status)) {
    return foundation::Result<void>(
        hresult_error(__func__, status, "no device enumerator"));
  }

  ComPtr<IMMDevice> device;
  status = enumerator->GetDefaultAudioEndpoint(eRender, eConsole, &device);
  if (FAILED(status)) {
    return foundation::Result<void>(
        hresult_error(__func__, status, "no default render device"));
  }

  status = device->Activate(APPARCH_IID(IAudioClient), CLSCTX_ALL, nullptr,
                            reinterpret_cast<void**>(client_.GetAddressOf()));
  if (FAILED(status)) {
    return foundation::Result<void>(
        hresult_error(__func__, status, "cannot activate IAudioClient"));
  }

  format_.wFormatTag = WAVE_FORMAT_PCM;
  format_.nChannels = static_cast<WORD>(channels);
  format_.nSamplesPerSec = static_cast<DWORD>(sample_rate);
  format_.wBitsPerSample = 16;
  format_.nBlockAlign = static_cast<WORD>(channels * 2);
  format_.nAvgBytesPerSec = format_.nSamplesPerSec * format_.nBlockAlign;
  format_.cbSize = 0;

  // AUTOCONVERTPCM lets us hand WASAPI the decoder's format directly and let
  // the audio engine resample to the mix format.
  status = client_->Initialize(
      AUDCLNT_SHAREMODE_SHARED,
      AUDCLNT_STREAMFLAGS_EVENTCALLBACK | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM |
          AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
      kBufferDuration, 0, &format_, nullptr);
  if (FAILED(status)) {
    return foundation::Result<void>(
        hresult_error(__func__, status, "IAudioClient::Initialize failed"));
  }

  status = client_->GetBufferSize(&buffer_frames_);
  if (FAILED(status)) {
    return foundation::Result<void>(
        hresult_error(__func__, status, "GetBufferSize failed"));
  }

  event_ = ::CreateEventW(nullptr, FALSE, FALSE, nullptr);
  if (event_ == nullptr) {
    return foundation::Result<void>(
        foundation::Error{foundation::ErrorCode::kIo,
                          std::string(__func__) + ": CreateEventW failed"});
  }
  status = client_->SetEventHandle(event_);
  if (FAILED(status)) {
    return foundation::Result<void>(
        hresult_error(__func__, status, "SetEventHandle failed"));
  }

  status = client_->GetService(APPARCH_IID(IAudioRenderClient),
                               reinterpret_cast<void**>(
                                   render_.GetAddressOf()));
  if (FAILED(status)) {
    return foundation::Result<void>(
        hresult_error(__func__, status, "GetService(IAudioRenderClient)"));
  }
  volume_.Reset();
  client_->GetService(APPARCH_IID(ISimpleAudioVolume),
                      reinterpret_cast<void**>(volume_.GetAddressOf()));
  apply_volume();

  status = client_->Start();
  if (FAILED(status)) {
    return foundation::Result<void>(
        hresult_error(__func__, status, "IAudioClient::Start failed"));
  }
  started_ = true;
  written_frames_ = 0;
  return foundation::Result<void>();
}

bool WasapiOutput::wait_for_room(UINT32 frames) const {
  for (;;) {
    UINT32 padding = 0;
    if (FAILED(client_->GetCurrentPadding(&padding))) return false;
    if (buffer_frames_ - padding >= frames) return true;
    // The event fires when the engine has consumed a period; a timeout keeps
    // a dead device from hanging the playback thread forever.
    if (::WaitForSingleObject(event_, 100) == WAIT_FAILED) return false;
  }
}

foundation::Result<void> WasapiOutput::write(const AudioFrame& frame) {
  const ComScope com;
  if (!com.ok()) {
    return foundation::Result<void>(
        hresult_error(__func__, com.status(), "CoInitializeEx failed"));
  }
  if (render_ == nullptr || !started_) {
    return foundation::Result<void>(
        foundation::Error{foundation::ErrorCode::kInvalidState,
                          std::string(__func__) + ": output is not open"});
  }
  if (frame.sample_rate != static_cast<int>(format_.nSamplesPerSec) ||
      frame.channels != static_cast<int>(format_.nChannels)) {
    return foundation::Result<void>(
        foundation::Error{foundation::ErrorCode::kInvalidArgument,
                          std::string(__func__) +
                              ": frame format differs from the open format"});
  }

  const UINT32 frames = static_cast<UINT32>(frame.samples.size() /
                                            format_.nBlockAlign);
  if (frames == 0) {
    return foundation::Result<void>();
  }
  if (frames > buffer_frames_) {
    return foundation::Result<void>(
        foundation::Error{foundation::ErrorCode::kInvalidArgument,
                          std::string(__func__) + ": frame of " +
                              std::to_string(frames) +
                              " frames exceeds the device buffer"});
  }
  if (!wait_for_room(frames)) {
    return foundation::Result<void>(
        foundation::Error{foundation::ErrorCode::kIo,
                          std::string(__func__) +
                              ": render device stopped responding"});
  }

  BYTE* buffer = nullptr;
  const HRESULT status = render_->GetBuffer(frames, &buffer);
  if (FAILED(status)) {
    return foundation::Result<void>(
        hresult_error(__func__, status, "GetBuffer failed"));
  }
  std::memcpy(buffer, frame.samples.data(), frame.samples.size());
  render_->ReleaseBuffer(frames, 0);
  written_frames_ += frames;
  return foundation::Result<void>();
}

std::int64_t WasapiOutput::position_ms() const {
  const ComScope com;
  if (!com.ok() || client_ == nullptr) return 0;
  UINT32 padding = 0;
  if (FAILED(client_->GetCurrentPadding(&padding))) return 0;
  const std::uint64_t played =
      written_frames_ > padding ? written_frames_ - padding : 0;
  if (format_.nSamplesPerSec == 0) return 0;
  return static_cast<std::int64_t>(played * 1000ULL / format_.nSamplesPerSec);
}

std::int64_t WasapiOutput::latency_ms() const {
  if (format_.nSamplesPerSec == 0) return 0;
  return static_cast<std::int64_t>(buffer_frames_ * 1000ULL /
                                   format_.nSamplesPerSec);
}

void WasapiOutput::reset() {
  const ComScope com;
  if (!com.ok() || client_ == nullptr) return;
  if (started_) client_->Stop();
  client_->Reset();
  written_frames_ = 0;
  if (started_) client_->Start();
}

void WasapiOutput::pause() {
  const ComScope com;
  if (com.ok() && client_ != nullptr && started_) client_->Stop();
}

void WasapiOutput::resume() {
  const ComScope com;
  if (com.ok() && client_ != nullptr && started_) client_->Start();
}

void WasapiOutput::apply_volume() {
  if (volume_ == nullptr) return;
  const double linear = std::max(0.0, std::min(1.0, ui_volume_));
  volume_->SetMasterVolume(static_cast<float>(linear), nullptr);
}

void WasapiOutput::set_volume(double value) {
  ui_volume_ = std::max(0.0, std::min(1.0, value));
  const ComScope com;
  if (com.ok()) apply_volume();
}

void WasapiOutput::close() noexcept {
  const ComScope com;
  if (com.ok() && client_ != nullptr && started_) {
    client_->Stop();
    started_ = false;
  }
  render_.Reset();
  volume_.Reset();
  client_.Reset();
  if (event_ != nullptr) {
    ::CloseHandle(event_);
    event_ = nullptr;
  }
}

}  // namespace

foundation::Result<std::unique_ptr<AudioOutput>> AudioOutput::create() {
  auto output = std::make_unique<WasapiOutput>();
  return foundation::Result<std::unique_ptr<AudioOutput>>(
      std::unique_ptr<AudioOutput>(std::move(output)));
}

}  // namespace apparch::platform

#else

namespace apparch::platform {

foundation::Result<std::unique_ptr<AudioOutput>> AudioOutput::create() {
  return foundation::Result<std::unique_ptr<AudioOutput>>(
      foundation::Error{foundation::ErrorCode::kUnsupported,
                        std::string(__func__) +
                            ": audio output is only implemented on Windows "
                            "(WASAPI)"});
}

}  // namespace apparch::platform

#endif
