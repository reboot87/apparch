// BMP image decoder plugin.
//
// This is the end-to-end proof of the plugin contract: it includes only the two
// C ABI headers, links nothing from the host, and is picked up by dropping the
// library into the plugin directory.
//
// Supported: uncompressed (BI_RGB) 24- and 32-bit BMP, both bottom-up (positive
// height) and top-down (negative height).

#include "foundation/system/plugin_abi.h"
#include "platform/image_decoder_abi.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>

namespace {

constexpr std::size_t kFileHeaderSize = 14U;
constexpr std::size_t kInfoHeaderMinSize = 40U;
constexpr std::uint32_t kMaxDimension = 32768U;

enum DecodeStatus : int {
  kOk = 0,
  kTruncated = 1,
  kNotBmp = 2,
  kBadHeader = 3,
  kBadGeometry = 4,
  kUnsupportedCompression = 5,
  kUnsupportedDepth = 6,
  kPixelDataOutOfRange = 7,
  kOutOfMemory = 8,
};

std::uint16_t read_u16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[0]) |
                                    (static_cast<std::uint16_t>(p[1]) << 8U));
}

std::uint32_t read_u32(const std::uint8_t* p) {
  return static_cast<std::uint32_t>(p[0]) |
         (static_cast<std::uint32_t>(p[1]) << 8U) |
         (static_cast<std::uint32_t>(p[2]) << 16U) |
         (static_cast<std::uint32_t>(p[3]) << 24U);
}

std::int32_t read_i32(const std::uint8_t* p) {
  // memcpy avoids relying on the implementation-defined unsigned-to-signed
  // conversion, and keeps MSVC quiet about it.
  const std::uint32_t raw = read_u32(p);
  std::int32_t value = 0;
  std::memcpy(&value, &raw, sizeof(value));
  return value;
}

int can_decode_bmp(const std::uint8_t* data, std::size_t size) {
  return data != nullptr && size >= 2U && data[0] == 'B' && data[1] == 'M' ? 1
                                                                          : 0;
}

int decode_bmp(void* /*self*/, const std::uint8_t* data, std::size_t size,
               apparch_image* out) {
  if (out == nullptr) {
    return kTruncated;
  }
  std::memset(out, 0, sizeof(*out));
  if (data == nullptr || size < kFileHeaderSize + kInfoHeaderMinSize) {
    return kTruncated;
  }
  if (data[0] != 'B' || data[1] != 'M') {
    return kNotBmp;
  }

  const std::uint32_t pixel_offset = read_u32(data + 10U);
  const std::uint32_t header_size = read_u32(data + 14U);
  if (header_size < kInfoHeaderMinSize || size < kFileHeaderSize + header_size) {
    return kBadHeader;
  }

  const std::int32_t width_raw = read_i32(data + 18U);
  const std::int32_t height_raw = read_i32(data + 22U);
  const std::uint16_t planes = read_u16(data + 26U);
  const std::uint16_t bits_per_pixel = read_u16(data + 28U);
  const std::uint32_t compression = read_u32(data + 30U);

  if (planes != 1U) {
    return kBadHeader;
  }
  if (compression != 0U) {
    return kUnsupportedCompression;
  }
  if (bits_per_pixel != 24U && bits_per_pixel != 32U) {
    return kUnsupportedDepth;
  }
  if (width_raw <= 0 || height_raw == 0 ||
      height_raw == std::numeric_limits<std::int32_t>::min()) {
    return kBadGeometry;
  }

  const auto width = static_cast<std::uint32_t>(width_raw);
  const bool top_down = height_raw < 0;
  const auto height =
      static_cast<std::uint32_t>(top_down ? -height_raw : height_raw);
  if (width > kMaxDimension || height > kMaxDimension) {
    return kBadGeometry;
  }

  const std::uint32_t bytes_per_pixel = bits_per_pixel / 8U;
  const std::uint32_t stride = ((width * bytes_per_pixel) + 3U) / 4U * 4U;
  const std::uint64_t needed = static_cast<std::uint64_t>(pixel_offset) +
                               static_cast<std::uint64_t>(stride) * height;
  if (needed > size) {
    return kPixelDataOutOfRange;
  }

  const std::uint32_t channels = bytes_per_pixel;
  const std::size_t total = static_cast<std::size_t>(width) * height * channels;
  auto* pixels = static_cast<std::uint8_t*>(std::malloc(total));
  if (pixels == nullptr) {
    return kOutOfMemory;
  }

  for (std::uint32_t y = 0; y < height; ++y) {
    const std::uint32_t source_y = top_down ? y : (height - 1U - y);
    const std::uint8_t* row =
        data + pixel_offset + static_cast<std::size_t>(source_y) * stride;
    std::uint8_t* target =
        pixels + static_cast<std::size_t>(y) * width * channels;
    for (std::uint32_t x = 0; x < width; ++x) {
      const std::uint8_t* source =
          row + static_cast<std::size_t>(x) * bytes_per_pixel;
      std::uint8_t* pixel = target + static_cast<std::size_t>(x) * channels;
      pixel[0] = source[2];  // BMP stores BGR.
      pixel[1] = source[1];
      pixel[2] = source[0];
      if (channels == 4U) {
        pixel[3] = source[3];
      }
    }
  }

  out->width = width;
  out->height = height;
  out->channels = channels;
  out->stride = width * channels;
  out->pixels = pixels;
  return kOk;
}

void release_bmp(void* /*self*/, apparch_image* image) {
  if (image == nullptr) {
    return;
  }
  std::free(const_cast<std::uint8_t*>(image->pixels));
  image->pixels = nullptr;
  image->width = 0;
  image->height = 0;
  image->channels = 0;
  image->stride = 0;
}

const char* error_text(int code) {
  switch (code) {
    case kOk:
      return "ok";
    case kTruncated:
      return "buffer is too small to be a BMP";
    case kNotBmp:
      return "buffer does not start with the BMP signature";
    case kBadHeader:
      return "unsupported BMP header";
    case kBadGeometry:
      return "unsupported BMP dimensions";
    case kUnsupportedCompression:
      return "compressed BMP is not supported";
    case kUnsupportedDepth:
      return "only 24- and 32-bit BMP is supported";
    case kPixelDataOutOfRange:
      return "BMP pixel data is truncated";
    case kOutOfMemory:
      return "out of memory while decoding BMP";
    default:
      return "unknown BMP decode error";
  }
}

apparch_image_decoder make_decoder() {
  apparch_image_decoder decoder = {};
  decoder.abi_version = APPARCH_IMAGE_DECODER_ABI_VERSION;
  decoder.struct_size =
      static_cast<std::uint32_t>(sizeof(apparch_image_decoder));
  decoder.name = "bmp";
  decoder.can_decode = &can_decode_bmp;
  decoder.decode = &decode_bmp;
  decoder.release = &release_bmp;
  decoder.error_text = &error_text;
  return decoder;
}

void* create_decoder() {
  // Function-local static: initialised on first use, no global init ordering.
  static apparch_image_decoder decoder = make_decoder();
  return &decoder;
}

void destroy_decoder(void* /*instance*/) {}

const apparch_plugin_feature kFeatures[] = {
    {APPARCH_IMAGE_DECODER_FEATURE, &create_decoder, &destroy_decoder},
};

apparch_plugin_descriptor make_plugin_descriptor() {
  apparch_plugin_descriptor descriptor = {};
  descriptor.abi_version = APPARCH_PLUGIN_ABI_VERSION;
  descriptor.struct_size =
      static_cast<std::uint32_t>(sizeof(apparch_plugin_descriptor));
  descriptor.name = "image-bmp";
  descriptor.version = "1.0.0";
  descriptor.description = "BMP image decoder (24/32-bit, uncompressed)";
  descriptor.features = kFeatures;
  descriptor.feature_count =
      static_cast<std::uint32_t>(sizeof(kFeatures) / sizeof(kFeatures[0]));
  return descriptor;
}

}  // namespace

extern "C" APPARCH_PLUGIN_EXPORT const apparch_plugin_descriptor*
apparch_plugin_entry(void) {
  static const apparch_plugin_descriptor kDescriptor = make_plugin_descriptor();
  return &kDescriptor;
}
