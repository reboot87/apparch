#pragma once

#include <cstddef>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"
#include "foundation/system/plugin_abi.h"

namespace apparch::foundation {

// Metadata read from a loaded plugin descriptor.
struct PluginInfo {
  std::string name;
  std::string version;
  std::string description;
  std::filesystem::path path;
  std::vector<std::string> features;
};

// One loaded plugin library. Move-only; the library is unloaded on destruction
// or unload(). Every instance created through create() must be destroyed before
// the plugin is unloaded, because its code lives inside the library.
class Plugin {
 public:
  Plugin() noexcept = default;
  ~Plugin();

  Plugin(Plugin&& other) noexcept;
  Plugin& operator=(Plugin&& other) noexcept;
  Plugin(const Plugin&) = delete;
  Plugin& operator=(const Plugin&) = delete;

  // Loads a library, validates the C ABI descriptor and runs on_load.
  static Result<Plugin> load(const std::filesystem::path& library_path);

  bool loaded() const noexcept;
  explicit operator bool() const noexcept { return loaded(); }
  const PluginInfo& info() const noexcept;
  const apparch_plugin_descriptor* descriptor() const noexcept;

  bool has_feature(std::string_view feature) const noexcept;
  // Creates an instance of a feature. nullptr when the feature is missing or
  // its factory returned null. Release it with destroy().
  void* create(std::string_view feature) const;
  void destroy(std::string_view feature, void* instance) const noexcept;

  // Runs on_unload (when set) and releases the library. Idempotent.
  void unload() noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Owns every plugin loaded from a directory. Scanning accepts only libraries
// matching the platform naming convention; invalid ones are skipped and their
// reason is kept in errors() so the caller can log or display it.
class PluginHost {
 public:
  PluginHost() = default;
  ~PluginHost();

  PluginHost(PluginHost&& other) noexcept;
  PluginHost& operator=(PluginHost&& other) noexcept;
  PluginHost(const PluginHost&) = delete;
  PluginHost& operator=(const PluginHost&) = delete;

  // Loads a single plugin. Fails on ABI mismatch, duplicate name or load error.
  Result<void> load(const std::filesystem::path& library_path);

  // Loads every plugin library in `directory` (non-recursive), in sorted order.
  // Returns how many loaded; failures are appended to errors(). Additive: a
  // second scan on the same directory reports duplicate names instead of
  // reloading.
  std::size_t scan(const std::filesystem::path& directory);

  // Unloads in reverse load order, so plugins loaded later are released first.
  void unload_all() noexcept;

  std::size_t size() const noexcept { return plugins_.size(); }
  bool empty() const noexcept { return plugins_.empty(); }
  const std::vector<Plugin>& plugins() const noexcept { return plugins_; }
  const std::vector<std::string>& errors() const noexcept { return errors_; }

  const Plugin* find(std::string_view name) const noexcept;
  const Plugin* find_feature(std::string_view feature) const noexcept;

  // Creates an instance from the first plugin providing `feature`.
  void* create(std::string_view feature) const;
  // All feature names across loaded plugins, deduplicated and sorted.
  std::vector<std::string> feature_names() const;

 private:
  std::vector<Plugin> plugins_;
  std::vector<std::string> errors_;
};

}  // namespace apparch::foundation
