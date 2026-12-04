#pragma once

// Stable C ABI shared by the host and every plugin.
//
// Only plain C types appear here: a plugin may be built by a different compiler,
// C++ standard library or build system than the host. Any C++ type in this
// header would make plugins version-locked to the host toolchain.

#include <stdint.h>

// Bump whenever a field is removed, reordered or given a new meaning. Adding
// fields at the end only requires bumping `struct_size` in the descriptor.
#define APPARCH_PLUGIN_ABI_VERSION 1u

// Name of the single entry point every plugin must export. Its signature is
// `const apparch_plugin_descriptor* apparch_plugin_entry(void)` and it must be
// declared `extern "C"` and APPARCH_PLUGIN_EXPORT.
#define APPARCH_PLUGIN_ENTRY_SYMBOL "apparch_plugin_entry"

// Marks the entry point as visible outside the plugin library. Required on
// Windows, harmless elsewhere.
#if defined(_WIN32)
#define APPARCH_PLUGIN_EXPORT __declspec(dllexport)
#elif defined(__GNUC__) || defined(__clang__)
#define APPARCH_PLUGIN_EXPORT __attribute__((visibility("default")))
#else
#define APPARCH_PLUGIN_EXPORT
#endif

#ifdef __cplusplus
extern "C" {
#endif

// One capability exported by a plugin. `create` returns an opaque instance that
// the host must hand back to `destroy`; both run inside the plugin, so the host
// never allocates or frees plugin objects itself.
typedef struct apparch_plugin_feature {
  const char* name;
  void* (*create)(void);
  void (*destroy)(void* instance);
} apparch_plugin_feature;

typedef struct apparch_plugin_descriptor {
  // Must equal APPARCH_PLUGIN_ABI_VERSION.
  uint32_t abi_version;
  // sizeof(apparch_plugin_descriptor) in the plugin's build. A newer plugin may
  // be larger than the host's copy; the host only reads the fields it knows.
  uint32_t struct_size;
  // Unique plugin id, e.g. "sqlite".
  const char* name;
  // Human readable version, e.g. "1.2.0".
  const char* version;
  // Optional, may be NULL.
  const char* description;
  // Optional lifecycle hooks. `on_load` returning non-zero aborts loading.
  int (*on_load)(void);
  void (*on_unload)(void);
  // Feature table; may be NULL when feature_count is 0.
  const apparch_plugin_feature* features;
  uint32_t feature_count;
} apparch_plugin_descriptor;

typedef const apparch_plugin_descriptor* (*apparch_plugin_entry_fn)(void);

#ifdef __cplusplus
}  // extern "C"
#endif
