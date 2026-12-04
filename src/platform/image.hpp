#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"
#include "foundation/system/plugin.hpp"
#include "platform/image_decoder_abi.h"

namespace apparch::platform {

// A decoded image owned by the host: the plugin's pixel buffer is copied here
// and released immediately, so no plugin memory outlives the call.
struct Image {
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  std::uint32_t channels = 0;
  std::vector<std::uint8_t> pixels;

  bool valid() const noexcept;
  std::size_t byte_size() const noexcept;
  // First byte of the pixel at (x, y); nullptr when out of range.
  const std::uint8_t* at(std::uint32_t x, std::uint32_t y) const noexcept;
};

// Host-side view of one "image.decode" feature. Move-only: it owns the feature
// instance, which is destroyed through the plugin before the library unloads.
class ImageDecoder {
 public:
  ImageDecoder() = default;
  ImageDecoder(ImageDecoder&&) noexcept = default;
  ImageDecoder& operator=(ImageDecoder&&) noexcept = default;
  ImageDecoder(const ImageDecoder&) = delete;
  ImageDecoder& operator=(const ImageDecoder&) = delete;

  // Validates the decoder's ABI header and takes ownership of the instance.
  static foundation::Result<ImageDecoder> from_handle(
      foundation::FeatureHandle handle);

  bool valid() const noexcept { return abi_ != nullptr; }
  explicit operator bool() const noexcept { return valid(); }
  std::string_view name() const noexcept;

  bool can_decode(const std::uint8_t* data, std::size_t size) const noexcept;
  foundation::Result<Image> decode(const std::uint8_t* data,
                                   std::size_t size) const;
  foundation::Result<Image> decode(const std::vector<std::uint8_t>& bytes) const;

 private:
  explicit ImageDecoder(foundation::FeatureHandle handle);

  foundation::FeatureHandle handle_;
  const apparch_image_decoder* abi_ = nullptr;
};

// Every image decoder found in a plugin directory, dispatched by content
// sniffing. Decoders are destroyed before their plugin is unloaded.
class ImageDecoders {
 public:
  ImageDecoders() = default;
  ImageDecoders(ImageDecoders&&) noexcept = default;
  ImageDecoders& operator=(ImageDecoders&&) noexcept = default;
  ImageDecoders(const ImageDecoders&) = delete;
  ImageDecoders& operator=(const ImageDecoders&) = delete;

  // Loads plugins from `directory` and keeps the ones exposing a decoder.
  // Libraries that fail to load or whose decoder ABI does not match are
  // reported in errors() and skipped.
  static ImageDecoders scan(const std::filesystem::path& directory);

  const foundation::PluginHost& host() const noexcept { return host_; }
  const std::vector<std::string>& errors() const noexcept { return errors_; }
  std::size_t size() const noexcept { return decoders_.size(); }
  bool empty() const noexcept { return decoders_.empty(); }
  std::vector<std::string> names() const;

  // Lookup by decoder name ("bmp"), not by plugin name.
  const ImageDecoder* find(std::string_view name) const;
  // First decoder that accepts the buffer, or nullptr.
  const ImageDecoder* detect(const std::uint8_t* data,
                             std::size_t size) const;

  foundation::Result<Image> decode(const std::vector<std::uint8_t>& bytes) const;

 private:
  // Declared before decoders_ so decoders are destroyed first, while the
  // libraries that own their code are still loaded.
  foundation::PluginHost host_;
  std::vector<ImageDecoder> decoders_;
  std::vector<std::string> errors_;
};

}  // namespace apparch::platform
