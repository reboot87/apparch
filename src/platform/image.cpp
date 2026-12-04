#include "platform/image.hpp"

#include <utility>

namespace apparch::platform {
namespace {

foundation::Error decoder_error(const std::string& message) {
  return foundation::Error{message};
}

}  // namespace

bool Image::valid() const noexcept {
  return width != 0U && height != 0U && channels != 0U &&
         pixels.size() == byte_size();
}

std::size_t Image::byte_size() const noexcept {
  return static_cast<std::size_t>(width) * height * channels;
}

const std::uint8_t* Image::at(std::uint32_t x, std::uint32_t y) const noexcept {
  if (x >= width || y >= height || channels == 0U) {
    return nullptr;
  }
  const std::size_t offset =
      (static_cast<std::size_t>(y) * width + x) * channels;
  return offset + channels <= pixels.size() ? pixels.data() + offset : nullptr;
}

ImageDecoder::ImageDecoder(foundation::FeatureHandle handle)
    : handle_(std::move(handle)) {
  abi_ = static_cast<const apparch_image_decoder*>(handle_.get());
}

foundation::Result<ImageDecoder> ImageDecoder::from_handle(
    foundation::FeatureHandle handle) {
  if (!handle) {
    return foundation::Result<ImageDecoder>(
        decoder_error("plugin returned no decoder instance"));
  }
  const auto* abi = static_cast<const apparch_image_decoder*>(handle.get());
  if (abi->abi_version != APPARCH_IMAGE_DECODER_ABI_VERSION) {
    return foundation::Result<ImageDecoder>(
        decoder_error("image decoder requires ABI " +
                      std::to_string(abi->abi_version) +
                      " but this host provides " +
                      std::to_string(APPARCH_IMAGE_DECODER_ABI_VERSION)));
  }
  if (abi->struct_size < sizeof(apparch_image_decoder)) {
    return foundation::Result<ImageDecoder>(
        decoder_error("image decoder descriptor is smaller than the host's"));
  }
  if (abi->name == nullptr || abi->decode == nullptr) {
    return foundation::Result<ImageDecoder>(
        decoder_error("image decoder is missing a name or decode function"));
  }
  return foundation::Result<ImageDecoder>(ImageDecoder(std::move(handle)));
}

std::string_view ImageDecoder::name() const noexcept {
  if (abi_ == nullptr || abi_->name == nullptr) {
    return {};
  }
  return std::string_view(abi_->name);
}

bool ImageDecoder::can_decode(const std::uint8_t* data,
                              std::size_t size) const noexcept {
  if (abi_ == nullptr || abi_->can_decode == nullptr || data == nullptr) {
    return false;
  }
  return abi_->can_decode(data, size) != 0;
}

foundation::Result<Image> ImageDecoder::decode(const std::uint8_t* data,
                                               std::size_t size) const {
  if (abi_ == nullptr || abi_->decode == nullptr) {
    return foundation::Result<Image>(decoder_error("decoder is not available"));
  }
  if (data == nullptr || size == 0U) {
    return foundation::Result<Image>(decoder_error("empty image buffer"));
  }

  apparch_image raw = {};
  const int code = abi_->decode(handle_.get(), data, size, &raw);
  if (code != 0) {
    std::string message = "decode failed";
    if (abi_->error_text != nullptr) {
      const char* text = abi_->error_text(code);
      if (text != nullptr) {
        message = text;
      }
    }
    return foundation::Result<Image>(decoder_error(message));
  }

  Image image;
  image.width = raw.width;
  image.height = raw.height;
  image.channels = raw.channels;
  if (raw.pixels != nullptr) {
    const std::size_t bytes =
        static_cast<std::size_t>(raw.width) * raw.height * raw.channels;
    image.pixels.assign(raw.pixels, raw.pixels + bytes);
  }
  // The buffer belongs to the plugin; release it before returning.
  if (abi_->release != nullptr) {
    abi_->release(handle_.get(), &raw);
  }

  if (!image.valid()) {
    return foundation::Result<Image>(
        decoder_error("decoder returned an inconsistent image"));
  }
  return foundation::Result<Image>(std::move(image));
}

foundation::Result<Image> ImageDecoder::decode(
    const std::vector<std::uint8_t>& bytes) const {
  return decode(bytes.data(), bytes.size());
}

ImageDecoders ImageDecoders::scan(const std::filesystem::path& directory) {
  ImageDecoders result;
  result.host_.scan(directory);
  result.errors_ = result.host_.errors();

  for (const foundation::Plugin& plugin : result.host_.plugins()) {
    if (!plugin.has_feature(APPARCH_IMAGE_DECODER_FEATURE)) {
      continue;
    }
    foundation::FeatureHandle handle =
        plugin.create_handle(APPARCH_IMAGE_DECODER_FEATURE);
    if (!handle) {
      result.errors_.push_back("plugin '" + plugin.info().name +
                               "' could not create an image decoder");
      continue;
    }
    auto decoder = ImageDecoder::from_handle(std::move(handle));
    if (!decoder) {
      result.errors_.push_back("plugin '" + plugin.info().name +
                               "': " + decoder.error().message);
      continue;
    }
    result.decoders_.push_back(std::move(decoder.value()));
  }
  return result;
}

std::vector<std::string> ImageDecoders::names() const {
  std::vector<std::string> result;
  result.reserve(decoders_.size());
  for (const ImageDecoder& decoder : decoders_) {
    result.emplace_back(decoder.name());
  }
  return result;
}

const ImageDecoder* ImageDecoders::find(std::string_view name) const {
  for (const ImageDecoder& decoder : decoders_) {
    if (decoder.name() == name) {
      return &decoder;
    }
  }
  return nullptr;
}

const ImageDecoder* ImageDecoders::detect(const std::uint8_t* data,
                                          std::size_t size) const {
  for (const ImageDecoder& decoder : decoders_) {
    if (decoder.can_decode(data, size)) {
      return &decoder;
    }
  }
  return nullptr;
}

foundation::Result<Image> ImageDecoders::decode(
    const std::vector<std::uint8_t>& bytes) const {
  const ImageDecoder* decoder = detect(bytes.data(), bytes.size());
  if (decoder == nullptr) {
    return foundation::Result<Image>(
        decoder_error("no plugin decoder recognised this image"));
  }
  return decoder->decode(bytes);
}

}  // namespace apparch::platform
