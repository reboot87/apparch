// Minimal plugin used by the unit tests.
//
// It includes only the C ABI header and links nothing from the project, which
// proves the load path really is C-only: a library built without any knowledge
// of the host can still be loaded and called. Real plugins may additionally use
// header-only foundation helpers or link apparch_foundation (see FOUNDATION.md).
// Building this same source with APPARCH_TEST_PLUGIN_BAD_ABI produces a plugin
// the host must reject.

#include "foundation/system/plugin_abi.h"

namespace {

struct Counter {
  int value = 0;
};

void* create_counter() { return new Counter(); }

void destroy_counter(void* instance) { delete static_cast<Counter*>(instance); }

int g_lifecycle_calls = 0;

int on_load() {
  ++g_lifecycle_calls;
  return 0;
}

void on_unload() { --g_lifecycle_calls; }

const apparch_plugin_feature kFeatures[] = {
    {"counter", &create_counter, &destroy_counter},
};

apparch_plugin_descriptor make_descriptor() {
  apparch_plugin_descriptor descriptor = {};
#if defined(APPARCH_TEST_PLUGIN_BAD_ABI)
  descriptor.abi_version = APPARCH_PLUGIN_ABI_VERSION + 1000U;
#else
  descriptor.abi_version = APPARCH_PLUGIN_ABI_VERSION;
#endif
  descriptor.struct_size =
      static_cast<uint32_t>(sizeof(apparch_plugin_descriptor));
  descriptor.name = "test";
  descriptor.version = "1.0.0";
  descriptor.description = "unit-test plugin";
  descriptor.on_load = &on_load;
  descriptor.on_unload = &on_unload;
  descriptor.features = kFeatures;
  descriptor.feature_count =
      static_cast<uint32_t>(sizeof(kFeatures) / sizeof(kFeatures[0]));
  return descriptor;
}

}  // namespace

extern "C" APPARCH_PLUGIN_EXPORT const apparch_plugin_descriptor*
apparch_plugin_entry(void) {
  static const apparch_plugin_descriptor kDescriptor = make_descriptor();
  return &kDescriptor;
}
