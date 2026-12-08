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
      const std::filesystem::path& path);

  ~MfMediaSource() override = default;

  const MediaInfo& info() const noexcept override { return info_; }

  foundation::Result<MediaSample> read_next() override;

  void cancel() noexcept override;

  foundation::Result<void> seek(std::int64_t position_ms) override;

 private:
  MfMediaSource() = default;

  bool copy_video(IMFSample* sample, MediaFrame& frame) const;
  void copy_audio(IMFSample* sample, AudioFrame& frame) const;
  void refresh_video_format();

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

foundation::Result<std::unique_ptr<MediaSource>> MfMediaSource::create(
    const std::filesystem::path& path) {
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
  // Without this attribute Source Reader does not insert the video processor
  // MFT, so SetCurrentMediaType(RGB32) fails for compressed formats.
  ComPtr<IMFAttributes> attributes;
  HRESULT status = ::MFCreateAttributes(&attributes, 2);
  if (FAILED(status)) {
    return foundation::Result<std::unique_ptr<MediaSource>>(
        hresult_error(__func__, status, "MFCreateAttributes failed"));
  }
  attributes->SetUINT32(MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, TRUE);
  source->callback_ = new ReadCallback();
  attributes->SetUnknown(MF_SOURCE_READER_ASYNC_CALLBACK,
                         source->callback_.Get());
  status = ::MFCreateSourceReaderFromURL(native.c_str(), attributes.Get(),
                                         &source->reader_);
  if (FAILED(status)) {
    return foundation::Result<std::unique_ptr<MediaSource>>(
        hresult_error(__func__, status,
                      "cannot open '" + path.u8string() + "'"));
  }

  // Duration comes from the presentation descriptor, not from the last sample.
  {
    PROPVARIANT value;
    ::PropVariantInit(&value);
    if (SUCCEEDED(source->reader_->GetPresentationAttribute(
            MF_SOURCE_READER_MEDIASOURCE, MF_PD_DURATION, &value)) &&
        value.vt == VT_UI8) {
      source->info_.duration_ms =
          static_cast<std::int64_t>(value.uhVal.QuadPart / 10000ULL);
    }
    ::PropVariantClear(&value);
  }

  // Video: ask for RGB32 so the decoder (or the video processor MFT it inserts)
  // does the colour conversion for us.
  {
    ComPtr<IMFMediaType> native_type;
    if (SUCCEEDED(source->reader_->GetNativeMediaType(
            MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &native_type))) {
      ComPtr<IMFMediaType> output_type;
      ::MFCreateMediaType(&output_type);
      output_type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
      output_type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_RGB32);
      if (SUCCEEDED(source->reader_->SetCurrentMediaType(
              MF_SOURCE_READER_FIRST_VIDEO_STREAM, nullptr,
              output_type.Get()))) {
        ComPtr<IMFMediaType> current;
        if (SUCCEEDED(source->reader_->GetCurrentMediaType(
                MF_SOURCE_READER_FIRST_VIDEO_STREAM, &current)) &&
            read_frame_size(current.Get(), source->info_.width,
                            source->info_.height)) {
          source->info_.has_video = true;
          UINT32 stride = 0;
          if (SUCCEEDED(current->GetUINT32(MF_MT_DEFAULT_STRIDE, &stride))) {
            source->video_stride_ = static_cast<LONG>(stride);
          }
          if (source->video_stride_ == 0) {
            // MF hands out RGB32 bottom-up unless told otherwise.
            source->video_stride_ = -source->info_.width * 4;
          }
        }
      }
      if (!source->info_.has_video) {
        // No usable video: leave the stream out so ReadSample never returns an
        // unconverted sample.
        source->reader_->SetStreamSelection(
            MF_SOURCE_READER_FIRST_VIDEO_STREAM, FALSE);
      }
    }
  }

  // Audio: PCM s16 interleaved, resampled by MF when the file differs.
  {
    ComPtr<IMFMediaType> native_type;
    if (SUCCEEDED(source->reader_->GetNativeMediaType(
            MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &native_type))) {
      ComPtr<IMFMediaType> output_type;
      ::MFCreateMediaType(&output_type);
      output_type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
      output_type->SetGUID(MF_MT_SUBTYPE, MFAudioFormat_PCM);
      if (SUCCEEDED(source->reader_->SetCurrentMediaType(
              MF_SOURCE_READER_FIRST_AUDIO_STREAM, nullptr,
              output_type.Get()))) {
        ComPtr<IMFMediaType> current;
        if (SUCCEEDED(source->reader_->GetCurrentMediaType(
                MF_SOURCE_READER_FIRST_AUDIO_STREAM, &current))) {
          UINT32 rate = 0;
          UINT32 channels = 0;
          current->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
          current->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &channels);
          if (rate > 0 && channels > 0) {
            source->info_.sample_rate = static_cast<int>(rate);
            source->info_.channels = static_cast<int>(channels);
            source->info_.has_audio = true;
          }
        }
      }
      if (!source->info_.has_audio) {
        source->reader_->SetStreamSelection(
            MF_SOURCE_READER_FIRST_AUDIO_STREAM, FALSE);
      }
    }
  }

  // Remember the real stream indexes: ReadSample() returns those, while the
  // MF_SOURCE_READER_FIRST_* values above are only selector aliases.
  for (DWORD index = 0; index < 16; ++index) {
    ComPtr<IMFMediaType> type;
    if (FAILED(source->reader_->GetNativeMediaType(index, 0, &type))) {
      continue;
    }
    GUID major{};
    if (FAILED(type->GetGUID(MF_MT_MAJOR_TYPE, &major))) {
      continue;
    }
    if (source->info_.has_video && ::IsEqualGUID(major, MFMediaType_Video)) {
      source->video_stream_index_ = index;
    } else if (source->info_.has_audio &&
               ::IsEqualGUID(major, MFMediaType_Audio)) {
      source->audio_stream_index_ = index;
    }
  }

  if (!source->info_.has_video && !source->info_.has_audio) {
    return foundation::Result<std::unique_ptr<MediaSource>>(
        foundation::Error{foundation::ErrorCode::kUnsupported,
                          std::string(__func__) + ": '" + path.u8string() +
                              "' has no decodable audio or video stream"});
  }

  // Make the usable streams explicit; relying on the reader's default
  // selection can silently turn a file with valid media types into an
  // immediate end-of-stream.
  if (source->info_.has_video) {
    source->reader_->SetStreamSelection(
        MF_SOURCE_READER_FIRST_VIDEO_STREAM, TRUE);
  }
  if (source->info_.has_audio) {
    source->reader_->SetStreamSelection(
        MF_SOURCE_READER_FIRST_AUDIO_STREAM, TRUE);
  }

  return foundation::Result<std::unique_ptr<MediaSource>>(
      std::unique_ptr<MediaSource>(std::move(source)));
}

bool MfMediaSource::copy_video(IMFSample* sample, MediaFrame& frame) const {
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
        MF_SOURCE_READER_ANY_STREAM, 0, nullptr, nullptr, nullptr, nullptr);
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
    reader_->Flush(MF_SOURCE_READER_ALL_STREAMS);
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
    const std::filesystem::path& path) {
  return MfMediaSource::create(path);
}

}  // namespace apparch::platform

#else

namespace apparch::platform {

foundation::Result<std::unique_ptr<MediaSource>> MediaSource::open(
    const std::filesystem::path& /*path*/) {
  return foundation::Result<std::unique_ptr<MediaSource>>(
      foundation::Error{foundation::ErrorCode::kUnsupported,
                        std::string(__func__) +
                            ": media decoding is only implemented on Windows "
                            "(Media Foundation)"});
}

}  // namespace apparch::platform

#endif
