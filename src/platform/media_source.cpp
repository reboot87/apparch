#include "platform/media_source.hpp"

#include "foundation/text/hex.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
// Emit the MF interface GUIDs in this translation unit (MinGW has no import
// library for them).
#include <initguid.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <d3d11.h>
#include <dxgi.h>
#include <wrl/client.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>

using Microsoft::WRL::ComPtr;

namespace apparch::platform {
namespace {

// MinGW does not name this MF error code; it means a request was cancelled by
// Flush/Seek and is not a real decode failure.
constexpr HRESULT kMfInvalidRequest = static_cast<HRESULT>(0xC00D36B5U);

foundation::Error hresult_error(const char* function, HRESULT status,
                                std::string_view what) {
  return foundation::Error{
      foundation::ErrorCode::kIo,
      std::string(function) + ": " + std::string(what) + " (HRESULT 0x" +
          foundation::hex(static_cast<std::uint32_t>(status)) + ")"};
}

// MFStartup/MFShutdown are process-wide and reference counted internally; this
// runs once on first use and stays up for the life of the process, which is
// what a player does anyway.
bool ensure_media_foundation() {
  static const bool started = []() {
    return SUCCEEDED(::MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET));
  }();
  return started;
}

struct PendingSample {
  HRESULT status = S_OK;
  DWORD stream_index = 0;
  DWORD flags = 0;
  LONGLONG timestamp = 0;
  ComPtr<IMFSample> sample;
};

// Owns the D3D11 device handed to Media Foundation for DXVA decoding. It lives
// entirely inside this translation unit so no GPU type reaches a public header.
// Declaration order matters: Source Reader must be released before the device
// manager, and the manager before the device, or MF tears down a device that is
// still being used by a decoder.
class GpuDecoder {
 public:
  bool available() const noexcept { return device_ != nullptr; }

  bool initialize() {
    D3D_FEATURE_LEVEL level{};
    const HRESULT status = ::D3D11CreateDevice(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr,
        D3D11_CREATE_DEVICE_VIDEO_SUPPORT, nullptr, 0, D3D11_SDK_VERSION,
        &device_, &level, &context_);
    if (FAILED(status)) return false;

    // MF decoders call into D3D from several threads at once.
    ComPtr<ID3D10Multithread> multithread;
    if (SUCCEEDED(device_.As(&multithread))) {
      multithread->SetMultithreadProtected(TRUE);
    }

    UINT token = 0;
    ComPtr<IMFDXGIDeviceManager> manager;
    if (FAILED(::MFCreateDXGIDeviceManager(&token, &manager)) ||
        FAILED(manager->ResetDevice(device_.Get(), token))) {
      return false;
    }
    token_ = token;
    manager_ = std::move(manager);
    return true;
  }

  void configure(IMFAttributes* attributes) const {
    // ENABLE_VIDEO_PROCESSING and D3D_MANAGER are mutually exclusive: MF
    // rejects their combination with E_INVALIDARG. Advanced video processing
    // is the DXVA-aware variant that works with a device manager.
    attributes->SetUINT32(MF_SOURCE_READER_ENABLE_ADVANCED_VIDEO_PROCESSING,
                          TRUE);
    attributes->SetUnknown(MF_SOURCE_READER_D3D_MANAGER, manager_.Get());
  }

  // Reads an RGB32 DXGI surface back into top-down CPU pixels. A hardware
  // frame is a DEFAULT-usage texture, so it is staged before it can be mapped.
  bool copy_rgb32(IMFSample* sample, MediaFrame& frame) const {
    ComPtr<IMFMediaBuffer> buffer;
    if (FAILED(sample->ConvertToContiguousBuffer(&buffer))) return false;

    ComPtr<IMFDXGIBuffer> dxgi_buffer;
    if (FAILED(buffer.As(&dxgi_buffer))) return false;
    ComPtr<ID3D11Texture2D> source;
    if (FAILED(dxgi_buffer->GetResource(IID_PPV_ARGS(&source)))) return false;

    D3D11_TEXTURE2D_DESC source_description{};
    source->GetDesc(&source_description);
    const int width = static_cast<int>(source_description.Width);
    const int height = static_cast<int>(source_description.Height);
    if (width <= 0 || height <= 0) return false;

    D3D11_TEXTURE2D_DESC staged_description = source_description;
    staged_description.Usage = D3D11_USAGE_STAGING;
    staged_description.BindFlags = 0;
    staged_description.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    staged_description.MiscFlags = 0;
    staged_description.ArraySize = 1;
    staged_description.MipLevels = 1;
    staged_description.SampleDesc.Count = 1;
    staged_description.SampleDesc.Quality = 0;

    ComPtr<ID3D11Texture2D> staged;
    if (FAILED(device_->CreateTexture2D(&staged_description, nullptr,
                                        &staged))) {
      return false;
    }
    context_->CopyResource(staged.Get(), source.Get());

    D3D11_MAPPED_SUBRESOURCE mapped{};
    if (FAILED(context_->Map(staged.Get(), 0, D3D11_MAP_READ, 0, &mapped))) {
      return false;
    }
    const std::size_t row_bytes = static_cast<std::size_t>(width) * 4U;
    frame.pixels.resize(row_bytes * static_cast<std::size_t>(height));
    const auto* src = static_cast<const std::uint8_t*>(mapped.pData);
    for (int y = 0; y < height; ++y) {
      std::memcpy(frame.pixels.data() + static_cast<std::size_t>(y) * row_bytes,
                  src + static_cast<std::size_t>(y) * mapped.RowPitch,
                  row_bytes);
    }
    context_->Unmap(staged.Get(), 0);
    frame.width = width;
    frame.height = height;
    return true;
  }

 private:
  ComPtr<ID3D11Device> device_;
  ComPtr<ID3D11DeviceContext> context_;
  ComPtr<IMFDXGIDeviceManager> manager_;
  UINT token_ = 0;
};

// Asynchronous Source Reader callback. It only queues the sample; pixel
// copying stays on the playback thread. ReadSample therefore never blocks a
// UI thread that needs to join the decoder.
class ReadCallback final : public IMFSourceReaderCallback {
 public:
  STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
    if (IsEqualGUID(riid, IID_IUnknown) ||
        IsEqualGUID(riid, IID_IMFSourceReaderCallback)) {
      *ppv = static_cast<IMFSourceReaderCallback*>(this);
      AddRef();
      return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }
  STDMETHODIMP_(ULONG) AddRef() override { return ++ref_count_; }
  STDMETHODIMP_(ULONG) Release() override {
    const ULONG count = --ref_count_;
    if (count == 0) delete this;
    return count;
  }

  STDMETHODIMP OnReadSample(HRESULT status, DWORD stream_index, DWORD flags,
                            LONGLONG timestamp, IMFSample* sample) override {
    {
      PendingSample item;
      item.status = status;
      item.stream_index = stream_index;
      item.flags = flags;
      item.timestamp = timestamp;
      item.sample.Attach(sample);
      std::lock_guard<std::mutex> lock(mutex_);
      queue_.push_back(std::move(item));
    }
    cv_.notify_one();
    return S_OK;
  }
  STDMETHODIMP OnFlush(DWORD) override { return S_OK; }
  STDMETHODIMP OnEvent(DWORD, IMFMediaEvent*) override { return S_OK; }

  bool wait(PendingSample& out, int timeout_ms) {
    std::unique_lock<std::mutex> lock(mutex_);
    if (!cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms),
                      [this] { return !queue_.empty(); })) {
      return false;
    }
    out = std::move(queue_.front());
    queue_.pop_front();
    return true;
  }

  void clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    queue_.clear();
  }

 private:
  std::atomic<ULONG> ref_count_{1};
  std::mutex mutex_;
  std::condition_variable cv_;
  std::deque<PendingSample> queue_;
};

bool read_frame_size(IMFMediaType* type, int& width, int& height) {
  UINT64 packed = 0;
  if (FAILED(type->GetUINT64(MF_MT_FRAME_SIZE, &packed))) return false;
  width = static_cast<int>(packed >> 32U);
  height = static_cast<int>(packed & 0xFFFFFFFFULL);
  return width > 0 && height > 0;
}

class MfMediaSource final : public MediaSource {
 public:
  static foundation::Result<std::unique_ptr<MediaSource>> create(
      const std::filesystem::path& path, const MediaSourceOptions& options);

  ~MfMediaSource() override = default;

  const MediaInfo& info() const noexcept override { return info_; }

  foundation::Result<MediaSample> read_next() override;

  void cancel() noexcept override;

  foundation::Result<void> seek(std::int64_t position_ms) override;

 private:
  MfMediaSource() = default;

  // Creates the reader and configures both streams. Returns false when the
  // video output type cannot be negotiated (hardware paths can fail here on
  // unsupported codecs), leaving the object ready for a software retry.
  bool setup_reader(const std::wstring& native, bool hardware);
  bool configure_video_format();
  bool configure_audio_format();
  void discover_stream_indexes();

  bool copy_video(IMFSample* sample, MediaFrame& frame) const;
  void copy_audio(IMFSample* sample, AudioFrame& frame) const;
  void refresh_video_format();

  // Declared before reader_/callback_: they are destroyed first, so the GPU
  // device stays alive until the readers and their callbacks are gone.
  GpuDecoder gpu_;
  ComPtr<IMFSourceReader> reader_;
  ComPtr<ReadCallback> callback_;
  MediaInfo info_;
  LONG video_stride_ = 0;
  // ReadSample reports zero-based stream indexes, not the MF_SOURCE_READER_FIRST_*
  // pseudo IDs used by SetCurrentMediaType.
  DWORD video_stream_index_ = 0xFFFFFFFF;
  DWORD audio_stream_index_ = 0xFFFFFFFF;
  bool read_requested_ = false;
};

bool MfMediaSource::setup_reader(const std::wstring& native, bool hardware) {
  ComPtr<IMFAttributes> attributes;
  if (FAILED(::MFCreateAttributes(&attributes, 4))) return false;

  if (hardware && gpu_.available()) {
    gpu_.configure(attributes.Get());
  } else {
    // Software path needs the converter MFT inserted for RGB32 output.
    attributes->SetUINT32(MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, TRUE);
  }
  callback_ = new ReadCallback();
  attributes->SetUnknown(MF_SOURCE_READER_ASYNC_CALLBACK, callback_.Get());
  if (FAILED(::MFCreateSourceReaderFromURL(native.c_str(), attributes.Get(),
                                           &reader_))) {
    return false;
  }

  // Duration comes from the presentation descriptor, not from the last sample.
  PROPVARIANT value;
  ::PropVariantInit(&value);
  if (SUCCEEDED(reader_->GetPresentationAttribute(
          static_cast<DWORD>(MF_SOURCE_READER_MEDIASOURCE), MF_PD_DURATION, &value)) &&
      value.vt == VT_UI8) {
    info_.duration_ms =
        static_cast<std::int64_t>(value.uhVal.QuadPart / 10000ULL);
  }
  ::PropVariantClear(&value);

  if (!configure_video_format()) return false;
  configure_audio_format();
  discover_stream_indexes();

  if (info_.has_video) {
    reader_->SetStreamSelection(static_cast<DWORD>(MF_SOURCE_READER_FIRST_VIDEO_STREAM), TRUE);
  }
  if (info_.has_audio) {
    reader_->SetStreamSelection(static_cast<DWORD>(MF_SOURCE_READER_FIRST_AUDIO_STREAM), TRUE);
  }
  return true;
}

bool MfMediaSource::configure_video_format() {
  ComPtr<IMFMediaType> native_type;
  if (FAILED(reader_->GetNativeMediaType(static_cast<DWORD>(MF_SOURCE_READER_FIRST_VIDEO_STREAM), 0,
                                         &native_type))) {
    return false;
  }
  // Ask for RGB32: on the hardware path the video processor converts on the
  // GPU; on the software path the converter MFT does it on the CPU.
  ComPtr<IMFMediaType> output_type;
  ::MFCreateMediaType(&output_type);
  output_type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
  output_type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_RGB32);
  if (FAILED(reader_->SetCurrentMediaType(static_cast<DWORD>(MF_SOURCE_READER_FIRST_VIDEO_STREAM),
                                          nullptr, output_type.Get()))) {
    return false;
  }
  ComPtr<IMFMediaType> current;
  if (FAILED(reader_->GetCurrentMediaType(static_cast<DWORD>(MF_SOURCE_READER_FIRST_VIDEO_STREAM),
                                          &current)) ||
      !read_frame_size(current.Get(), info_.width, info_.height)) {
    return false;
  }
  info_.has_video = true;
  UINT32 stride = 0;
  if (SUCCEEDED(current->GetUINT32(MF_MT_DEFAULT_STRIDE, &stride))) {
    video_stride_ = static_cast<LONG>(stride);
  }
  if (video_stride_ == 0) {
    // Software MF hands out RGB32 bottom-up; GPU textures are top-down and
    // report their stride explicitly, so this only affects the fallback.
    video_stride_ = -info_.width * 4;
  }
  return true;
}

bool MfMediaSource::configure_audio_format() {
  ComPtr<IMFMediaType> native_type;
  if (FAILED(reader_->GetNativeMediaType(static_cast<DWORD>(MF_SOURCE_READER_FIRST_AUDIO_STREAM), 0,
                                         &native_type))) {
    return false;
  }
  ComPtr<IMFMediaType> output_type;
  ::MFCreateMediaType(&output_type);
  output_type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
  output_type->SetGUID(MF_MT_SUBTYPE, MFAudioFormat_PCM);
  if (FAILED(reader_->SetCurrentMediaType(static_cast<DWORD>(MF_SOURCE_READER_FIRST_AUDIO_STREAM),
                                          nullptr, output_type.Get()))) {
    return false;
  }
  ComPtr<IMFMediaType> current;
  if (FAILED(reader_->GetCurrentMediaType(static_cast<DWORD>(MF_SOURCE_READER_FIRST_AUDIO_STREAM),
                                          &current))) {
    return false;
  }
  UINT32 rate = 0;
  UINT32 channels = 0;
  current->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
  current->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &channels);
  if (rate == 0 || channels == 0) return false;
  info_.sample_rate = static_cast<int>(rate);
  info_.channels = static_cast<int>(channels);
  info_.has_audio = true;
  return true;
}

void MfMediaSource::discover_stream_indexes() {
  // ReadSample() returns zero-based indexes, not the MF_SOURCE_READER_FIRST_*
  // pseudo IDs used when configuring the streams.
  for (DWORD index = 0; index < 16; ++index) {
    ComPtr<IMFMediaType> type;
    if (FAILED(reader_->GetNativeMediaType(index, 0, &type))) continue;
    GUID major{};
    if (FAILED(type->GetGUID(MF_MT_MAJOR_TYPE, &major))) continue;
    if (info_.has_video && ::IsEqualGUID(major, MFMediaType_Video)) {
      video_stream_index_ = index;
    } else if (info_.has_audio && ::IsEqualGUID(major, MFMediaType_Audio)) {
      audio_stream_index_ = index;
    }
  }
}

foundation::Result<std::unique_ptr<MediaSource>> MfMediaSource::create(
    const std::filesystem::path& path, const MediaSourceOptions& options) {
  if (path.empty()) {
    return foundation::Result<std::unique_ptr<MediaSource>>(
        foundation::Error{foundation::ErrorCode::kInvalidArgument,
                          std::string(__func__) + ": path is empty"});
  }
  if (!ensure_media_foundation()) {
    return foundation::Result<std::unique_ptr<MediaSource>>(
        foundation::Error{foundation::ErrorCode::kNotConfigured,
                          std::string(__func__) +
                              ": MFStartup failed (Media Foundation missing)"});
  }

  std::error_code probe;
  if (!std::filesystem::exists(path, probe)) {
    return foundation::Result<std::unique_ptr<MediaSource>>(
        foundation::Error{foundation::ErrorCode::kNotFound,
                          std::string(__func__) + ": '" + path.u8string() +
                              "' does not exist"});
  }

  auto source = std::unique_ptr<MfMediaSource>(new MfMediaSource());
  const std::wstring native = path.native();

#if APPARCH_ENABLE_HW_DECODE
  bool try_hardware = options.video_backend != VideoDecoderBackend::kSoftware;
#else
  bool try_hardware = false;
  if (options.video_backend == VideoDecoderBackend::kHardware) {
    return foundation::Result<std::unique_ptr<MediaSource>>(foundation::Error{
        foundation::ErrorCode::kNotConfigured,
        std::string(__func__) +
            ": hardware decoding was compiled out (APPARCH_ENABLE_HW_DECODE=0)"});
  }
#endif
  if (try_hardware && !source->gpu_.initialize()) {
    if (options.video_backend == VideoDecoderBackend::kHardware) {
      return foundation::Result<std::unique_ptr<MediaSource>>(foundation::Error{
          foundation::ErrorCode::kNotConfigured,
          std::string(__func__) +
              ": hardware video decoding is unavailable on this device"});
    }
    try_hardware = false;  // Auto: no D3D11 device, fall through to software.
  }

  bool ready = source->setup_reader(native, try_hardware);
  if (!ready && try_hardware) {
    // The codec may not have a DXVA decoder. Reset state and retry in software.
    source->reader_.Reset();
    source->info_ = MediaInfo{};
    source->video_stride_ = 0;
    source->video_stream_index_ = 0xFFFFFFFF;
    source->audio_stream_index_ = 0xFFFFFFFF;
    if (options.video_backend == VideoDecoderBackend::kHardware) {
      return foundation::Result<std::unique_ptr<MediaSource>>(foundation::Error{
          foundation::ErrorCode::kNotConfigured,
          std::string(__func__) +
              ": this codec cannot be decoded on the GPU"});
    }
    try_hardware = false;
    ready = source->setup_reader(native, false);
  }
  if (!ready) {
    return foundation::Result<std::unique_ptr<MediaSource>>(
        foundation::Error{foundation::ErrorCode::kUnsupported,
                          std::string(__func__) + ": '" + path.u8string() +
                              "' has no decodable audio or video stream"});
  }
  source->info_.hardware_decoding = try_hardware;

  return foundation::Result<std::unique_ptr<MediaSource>>(
      std::unique_ptr<MediaSource>(std::move(source)));
}

bool MfMediaSource::copy_video(IMFSample* sample, MediaFrame& frame) const {
  if (info_.hardware_decoding) {
    return gpu_.copy_rgb32(sample, frame);
  }

  ComPtr<IMFMediaBuffer> buffer;
  if (FAILED(sample->ConvertToContiguousBuffer(&buffer))) return false;

  BYTE* data = nullptr;
  DWORD length = 0;
  if (FAILED(buffer->Lock(&data, nullptr, &length))) return false;

  const std::size_t row = static_cast<std::size_t>(info_.width) * 4U;
  const std::size_t total = row * static_cast<std::size_t>(info_.height);
  if (length < total) {
    buffer->Unlock();
    return false;
  }

  frame.pixels.resize(total);
  if (video_stride_ < 0) {
    // Bottom-up rows: flip so callers always get top-down data.
    for (int y = 0; y < info_.height; ++y) {
      std::memcpy(frame.pixels.data() + static_cast<std::size_t>(y) * row,
                  data + static_cast<std::size_t>(info_.height - 1 - y) * row,
                  row);
    }
  } else {
    std::memcpy(frame.pixels.data(), data, total);
  }
  buffer->Unlock();

  frame.width = info_.width;
  frame.height = info_.height;
  return true;
}

void MfMediaSource::copy_audio(IMFSample* sample, AudioFrame& frame) const {
  ComPtr<IMFMediaBuffer> buffer;
  if (FAILED(sample->ConvertToContiguousBuffer(&buffer))) return;

  BYTE* data = nullptr;
  DWORD length = 0;
  if (FAILED(buffer->Lock(&data, nullptr, &length))) return;

  frame.samples.assign(data, data + length);
  frame.sample_rate = info_.sample_rate;
  frame.channels = info_.channels;
  buffer->Unlock();
}

void MfMediaSource::refresh_video_format() {
  ComPtr<IMFMediaType> current;
  if (FAILED(reader_->GetCurrentMediaType(video_stream_index_, &current))) {
    return;
  }
  int width = 0;
  int height = 0;
  if (!read_frame_size(current.Get(), width, height)) {
    return;
  }
  info_.width = width;
  info_.height = height;
  UINT32 stride = 0;
  video_stride_ = 0;
  if (SUCCEEDED(current->GetUINT32(MF_MT_DEFAULT_STRIDE, &stride))) {
    video_stride_ = static_cast<LONG>(stride);
  }
  if (video_stride_ == 0) {
    video_stride_ = -info_.width * 4;
  }
}

foundation::Result<MediaSample> MfMediaSource::read_next() {
  if (!read_requested_) {
    const HRESULT status = reader_->ReadSample(
        static_cast<DWORD>(MF_SOURCE_READER_ANY_STREAM), 0, nullptr, nullptr,
        nullptr, nullptr);
    if (status == kMfInvalidRequest) {
      // A flush from the previous seek cancelled this request; retry later.
      MediaSample timeout;
      timeout.kind = SampleKind::kTimeout;
      return timeout;
    }
    if (FAILED(status)) {
      return foundation::Result<MediaSample>(
          hresult_error(__func__, status, "ReadSample failed"));
    }
    read_requested_ = true;
  }

  PendingSample pending;
  if (!callback_->wait(pending, 100)) {
    MediaSample timeout;
    timeout.kind = SampleKind::kTimeout;
    return timeout;
  }
  read_requested_ = false;

  if (pending.status == kMfInvalidRequest) {
    // Flush/Seek cancels the outstanding async request; this is not a failure.
    MediaSample timeout;
    timeout.kind = SampleKind::kTimeout;
    return timeout;
  }
  if (FAILED(pending.status)) {
    return foundation::Result<MediaSample>(
        hresult_error(__func__, pending.status, "ReadSample failed"));
  }
  if ((pending.flags & MF_SOURCE_READERF_ENDOFSTREAM) != 0) {
    MediaSample end;
    end.kind = SampleKind::kEndOfStream;
    return end;
  }
  if ((pending.flags & MF_SOURCE_READERF_ERROR) != 0) {
    return foundation::Result<MediaSample>(
        foundation::Error{foundation::ErrorCode::kIo,
                          std::string(__func__) +
                              ": source reader reported an error"});
  }
  if ((pending.flags & MF_SOURCE_READERF_STREAMTICK) != 0 ||
      pending.sample == nullptr) {
    MediaSample gap;
    gap.kind = SampleKind::kTimeout;
    return gap;
  }

  // A seek can change the decoder output format. Refresh the cached stride
  // before copying pixels, otherwise every later frame fails to copy.
  if (pending.stream_index == video_stream_index_ &&
      (pending.flags & (MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED |
                        MF_SOURCE_READERF_NATIVEMEDIATYPECHANGED)) != 0) {
    refresh_video_format();
  }

  if (pending.stream_index == video_stream_index_) {
    MediaSample result;
    result.kind = SampleKind::kVideo;
    result.video.timestamp_ms =
        static_cast<std::int64_t>(pending.timestamp / 10000LL);
    if (!copy_video(pending.sample.Get(), result.video)) {
      MediaSample timeout;
      timeout.kind = SampleKind::kTimeout;
      return timeout;
    }
    return result;
  }

  if (pending.stream_index == audio_stream_index_) {
    MediaSample result;
    result.kind = SampleKind::kAudio;
    result.audio.timestamp_ms =
        static_cast<std::int64_t>(pending.timestamp / 10000LL);
    copy_audio(pending.sample.Get(), result.audio);
    if (result.audio.samples.empty()) {
      MediaSample timeout;
      timeout.kind = SampleKind::kTimeout;
      return timeout;
    }
    return result;
  }

  MediaSample unknown;
  unknown.kind = SampleKind::kTimeout;
  return unknown;
}

void MfMediaSource::cancel() noexcept {
  if (reader_ != nullptr) {
    reader_->Flush(static_cast<DWORD>(MF_SOURCE_READER_ALL_STREAMS));
  }
  callback_->clear();
  read_requested_ = false;
}

foundation::Result<void> MfMediaSource::seek(std::int64_t position_ms) {
  if (position_ms < 0) {
    position_ms = 0;
  }
  // Drop samples buffered from the old position; otherwise Source Reader can
  // hand back stale data and stall on the next ReadSample after a long seek.
  cancel();
  // IMFSourceReader::SetCurrentPosition takes 100-nanosecond units when the
  // format GUID is GUID_NULL (which also selects precise seek).
  PROPVARIANT position;
  ::PropVariantInit(&position);
  position.vt = VT_I8;
  position.hVal.QuadPart = position_ms * 10000LL;
  // GUID_NULL is missing from MinGW's initguid.h path; use an explicit null
  // GUID, which is the documented "100 ns time" format for SetCurrentPosition.
  static const GUID kTimeFormat100Ns = {0U, 0U, 0U, {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}};
  const HRESULT status =
      reader_->SetCurrentPosition(kTimeFormat100Ns, position);
  ::PropVariantClear(&position);
  if (FAILED(status)) {
    return foundation::Result<void>(
        hresult_error(__func__, status, "Seek failed"));
  }
  return foundation::Result<void>();
}

}  // namespace

foundation::Result<std::unique_ptr<MediaSource>> MediaSource::open(
    const std::filesystem::path& path, const MediaSourceOptions& options) {
  return MfMediaSource::create(path, options);
}

}  // namespace apparch::platform

#else

namespace apparch::platform {

foundation::Result<std::unique_ptr<MediaSource>> MediaSource::open(
    const std::filesystem::path& /*path*/,
    const MediaSourceOptions& /*options*/) {
  return foundation::Result<std::unique_ptr<MediaSource>>(
      foundation::Error{foundation::ErrorCode::kUnsupported,
                        std::string(__func__) +
                            ": media decoding is only implemented on Windows "
                            "(Media Foundation)"});
}

}  // namespace apparch::platform

#endif
