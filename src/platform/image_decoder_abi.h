#pragma once

// C ABI for image decoder plugins.
//
// Same rules as foundation/system/plugin_abi.h: plain C only. A decoder built
// with another compiler or standard library must be loadable by this host, so
// no C++ type may cross this boundary.

#include <stddef.h>
#include <stdint.h>

// Feature name a decoder plugin exposes through its plugin descriptor.
#define APPARCH_IMAGE_DECODER_FEATURE "image.decode"

// Bump when a field below is removed, reordered or given a new meaning.
#define APPARCH_IMAGE_DECODER_ABI_VERSION 1u

#ifdef __cplusplus
extern "C" {
#endif

// Decoded pixels. `pixels` stays owned by the decoder until release() runs; the
// host copies what it needs before releasing.
typedef struct apparch_image {
  uint32_t width;
  uint32_t height;
  uint32_t channels;      // 1 = gray, 3 = RGB, 4 = RGBA
  uint32_t stride;        // bytes per row, always width * channels
  const uint8_t* pixels;  // row-major, top-down, no padding
} apparch_image;

// One decoder implementation. `self` is the instance returned by the plugin
// feature factory; stateless decoders may ignore it.
typedef struct apparch_image_decoder {
  // Must equal APPARCH_IMAGE_DECODER_ABI_VERSION.
  uint32_t abi_version;
  // sizeof(apparch_image_decoder) in the plugin's build. A newer plugin may be
  // larger than the host's copy; the host only reads the fields it knows.
  uint32_t struct_size;
  // Short id used for lookups, e.g. "bmp".
  const char* name;
  // Non-zero when the buffer looks like a format this decoder handles.
  int (*can_decode)(const uint8_t* data, size_t size);
  // Fills `out` and returns 0 on success. On failure `out` is left empty and a
  // non-zero code is returned; error_text() maps it to a message.
  int (*decode)(void* self, const uint8_t* data, size_t size, apparch_image* out);
  // Frees the buffer stored in out->pixels and clears it.
  void (*release)(void* self, apparch_image* out);
  // Optional. Human readable text for a code returned by decode().
  const char* (*error_text)(int code);
} apparch_image_decoder;

#ifdef __cplusplus
}  // extern "C"
#endif
