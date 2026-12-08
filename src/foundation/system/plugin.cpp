#include "foundation/system/plugin.hpp"

#include "foundation/system/error_text.hpp"

#include <algorithm>
#include <cstdint>
#include <system_error>
#include <utility>

#include "foundation/system/shared_library.hpp"

namespace apparch::foundation {

struct Plugin::Impl {
  SharedLibrary library;
  const apparch_plugin_descriptor* descriptor = nullptr;
  PluginInfo info;
};

namespace {

const apparch_plugin_feature* find_feature(
    const apparch_plugin_descriptor* descriptor, std::string_view name) {
  if (descriptor == nullptr || descriptor->features == nullptr) {
    return nullptr;
  }
  for (std::uint32_t i = 0; i < descriptor->feature_count; ++i) {
    const apparch_plugin_feature& feature = descriptor->features[i];
    if (feature.name != nullptr && name == feature.name) {
      return &feature;
    }
  }
  return nullptr;
}

}  // namespace

FeatureHandle::FeatureHandle(const Plugin* owner, std::string feature,
                             void* instance)
    : owner_(owner), feature_(std::move(feature)), instance_(instance) {}

FeatureHandle::~FeatureHandle() { reset(); }

FeatureHandle::FeatureHandle(FeatureHandle&& other) noexcept
    : owner_(other.owner_),
      feature_(std::move(other.feature_)),
      instance_(other.instance_) {
  other.owner_ = nullptr;
  other.instance_ = nullptr;
}

FeatureHandle& FeatureHandle::operator=(FeatureHandle&& other) noexcept {
  if (this != &other) {
    reset();
    owner_ = other.owner_;
    feature_ = std::move(other.feature_);
    instance_ = other.instance_;
    other.owner_ = nullptr;
    other.instance_ = nullptr;
  }
  return *this;
}

void FeatureHandle::reset() noexcept {
  if (instance_ != nullptr && owner_ != nullptr) {
    owner_->destroy(feature_, instance_);
  }
  instance_ = nullptr;
  owner_ = nullptr;
  feature_.clear();
}

Plugin::~Plugin() { unload(); }

Plugin::Plugin(Plugin&& other) noexcept : impl_(std::move(other.impl_)) {}

Plugin& Plugin::operator=(Plugin&& other) noexcept {
  if (this != &other) {
    unload();
    impl_ = std::move(other.impl_);
  }
  return *this;
}

Result<Plugin> Plugin::load(const std::filesystem::path& library_path) {
  auto library = SharedLibrary::open(library_path);
  if (!library) {
    return Result<Plugin>(library.error());
  }

  auto entry =
      library.value().symbol<apparch_plugin_entry_fn>(APPARCH_PLUGIN_ENTRY_SYMBOL);
  if (!entry) {
    return Result<Plugin>(Error{foundation::ErrorCode::kFormat, std::string(__func__) + ": " + "'" + library_path.u8string() +
                                "' is not an apparch plugin: " +
                                entry.error().message});
  }

  const apparch_plugin_descriptor* descriptor = entry.value()();
  if (descriptor == nullptr) {
    return Result<Plugin>(Error{foundation::ErrorCode::kFormat, std::string(__func__) + ": " + "plugin '" + library_path.u8string() +
                                "' returned a null descriptor"});
  }
  if (descriptor->abi_version != APPARCH_PLUGIN_ABI_VERSION) {
    return Result<Plugin>(
        Error{foundation::ErrorCode::kFormat, std::string(__func__) + ": " + "plugin '" + library_path.u8string() + "' requires ABI " +
              std::to_string(descriptor->abi_version) +
              " but this host provides " +
              std::to_string(APPARCH_PLUGIN_ABI_VERSION)});
  }
  if (descriptor->struct_size < sizeof(apparch_plugin_descriptor)) {
    return Result<Plugin>(
        Error{foundation::ErrorCode::kFormat, std::string(__func__) + ": " + "plugin '" + library_path.u8string() +
              "' descriptor is smaller than the host's (" +
              std::to_string(descriptor->struct_size) + " < " +
              std::to_string(sizeof(apparch_plugin_descriptor)) + ")"});
  }
  if (descriptor->name == nullptr) {
    return Result<Plugin>(
        Error{foundation::ErrorCode::kFormat, std::string(__func__) + ": " + "plugin '" + library_path.u8string() + "' has no name"});
  }
  if (descriptor->feature_count > 0U && descriptor->features == nullptr) {
    return Result<Plugin>(Error{foundation::ErrorCode::kFormat, std::string(__func__) + ": " + "plugin '" + std::string(descriptor->name) +
                                "' declares features without a feature table"});
  }
  if (descriptor->on_load != nullptr) {
    const int code = descriptor->on_load();
    if (code != 0) {
      return Result<Plugin>(Error{foundation::ErrorCode::kExternal, std::string(__func__) + ": " + "plugin '" + std::string(descriptor->name) +
                                  "' on_load failed with code " +
                                  std::to_string(code)});
    }
  }

  auto impl = std::make_unique<Impl>();
  impl->library = std::move(library.value());
  impl->descriptor = descriptor;
  impl->info.path = library_path;
  impl->info.name = descriptor->name;
  impl->info.version = descriptor->version != nullptr ? descriptor->version : "";
  impl->info.description =
      descriptor->description != nullptr ? descriptor->description : "";
  impl->info.features.reserve(descriptor->feature_count);
  for (std::uint32_t i = 0; i < descriptor->feature_count; ++i) {
    const apparch_plugin_feature& feature = descriptor->features[i];
    if (feature.name != nullptr) {
      impl->info.features.emplace_back(feature.name);
    }
  }

  Plugin plugin;
  plugin.impl_ = std::move(impl);
  return Result<Plugin>(std::move(plugin));
}

bool Plugin::loaded() const noexcept { return impl_ != nullptr; }

std::optional<PluginInfo> Plugin::info() const noexcept {
  if (impl_ == nullptr) {
    return std::nullopt;
  }
  return impl_->info;
}

const apparch_plugin_descriptor* Plugin::descriptor() const noexcept {
  return impl_ != nullptr ? impl_->descriptor : nullptr;
}

bool Plugin::has_feature(std::string_view feature) const noexcept {
  return find_feature(descriptor(), feature) != nullptr;
}

Result<void*> Plugin::create(std::string_view feature) const {
  const apparch_plugin_feature* entry = find_feature(descriptor(), feature);
  if (entry == nullptr || entry->create == nullptr) {
    return Result<void*>(Error{
        ErrorCode::kNotFound,
        std::string(__func__) + ": feature '" + std::string(feature) +
            "' is not available"});
  }
  void* instance = entry->create();
  if (instance == nullptr) {
    return Result<void*>(Error{
        ErrorCode::kExternal,
        std::string(__func__) + ": factory for '" + std::string(feature) +
            "' returned null"});
  }
  return Result<void*>(instance);
}

Result<FeatureHandle> Plugin::create_handle(std::string_view feature) const {
  const Result<void*> instance = create(feature);
  if (!instance) {
    return Result<FeatureHandle>(instance.error());
  }
  return Result<FeatureHandle>(
      FeatureHandle(this, std::string(feature), instance.value()));
}

void Plugin::destroy(std::string_view feature, void* instance) const noexcept {
  if (instance == nullptr) {
    return;
  }
  const apparch_plugin_feature* entry = find_feature(descriptor(), feature);
  if (entry != nullptr && entry->destroy != nullptr) {
    entry->destroy(instance);
  }
}

void Plugin::unload() noexcept {
  if (impl_ == nullptr) {
    return;
  }
  if (impl_->descriptor != nullptr && impl_->descriptor->on_unload != nullptr) {
    impl_->descriptor->on_unload();
  }
  impl_->descriptor = nullptr;
  impl_->library.close();
  impl_.reset();
}

PluginHost::~PluginHost() { unload_all(); }

PluginHost::PluginHost(PluginHost&& other) noexcept
    : plugins_(std::move(other.plugins_)) {
  other.plugins_.clear();
}

PluginHost& PluginHost::operator=(PluginHost&& other) noexcept {
  if (this != &other) {
    unload_all();
    plugins_ = std::move(other.plugins_);
    other.plugins_.clear();
  }
  return *this;
}

Result<void> PluginHost::load(const std::filesystem::path& library_path) {
  auto plugin = Plugin::load(library_path);
  if (!plugin) {
    return Result<void>(plugin.error());
  }
  const std::optional<PluginInfo> info = plugin.value().info();
  if (!info) {
    return Result<void>(Error{
        ErrorCode::kInvalidState,
        std::string(__func__) + ": loaded plugin has no descriptor"});
  }
  const std::string name = info.value().name;
  if (find(name) != nullptr) {
    return Result<void>(Error{foundation::ErrorCode::kAlreadyExists, std::string(__func__) + ": " + "duplicate plugin name '" + name + "' from " +
                              library_path.u8string()});
  }
  plugins_.push_back(std::move(plugin.value()));
  return Result<void>();
}

Result<ScanReport> PluginHost::scan(const std::filesystem::path& directory) {
  ScanReport report;

  std::error_code ec;
  std::filesystem::directory_iterator iterator(directory, ec);
  if (ec) {
    return Result<ScanReport>(platform_error(
        ErrorCode::kIo,
        std::string(__func__) + ": cannot scan '" + directory.u8string() + "'",
        ec));
  }

  std::vector<std::filesystem::path> candidates;
  for (const auto& entry : iterator) {
    std::error_code type_ec;
    if (!entry.is_regular_file(type_ec)) {
      continue;
    }
    const std::filesystem::path path = entry.path();
    if (!is_shared_library_path(path)) {
      continue;
    }
    candidates.push_back(path);
  }
  std::sort(candidates.begin(), candidates.end());

  for (const std::filesystem::path& path : candidates) {
    auto result = load(path);
    if (result) {
      ++report.loaded;
    } else {
      report.errors.push_back(result.error().message);
    }
  }
  return Result<ScanReport>(std::move(report));
}

void PluginHost::unload_all() noexcept {
  while (!plugins_.empty()) {
    plugins_.back().unload();
    plugins_.pop_back();
  }
}

const Plugin* PluginHost::find(std::string_view name) const noexcept {
  for (const Plugin& plugin : plugins_) {
    const std::optional<PluginInfo> info = plugin.info();
    if (info && info.value().name == name) {
      return &plugin;
    }
  }
  return nullptr;
}

const Plugin* PluginHost::find_feature(std::string_view feature) const noexcept {
  for (const Plugin& plugin : plugins_) {
    if (plugin.has_feature(feature)) {
      return &plugin;
    }
  }
  return nullptr;
}

Result<void*> PluginHost::create(std::string_view feature) const {
  const Plugin* owner = find_feature(feature);
  if (owner == nullptr) {
    return Result<void*>(Error{
        ErrorCode::kNotFound,
        std::string(__func__) + ": no plugin provides '" +
            std::string(feature) + "'"});
  }
  return owner->create(feature);
}

Result<FeatureHandle> PluginHost::create_handle(std::string_view feature) const {
  const Plugin* owner = find_feature(feature);
  if (owner == nullptr) {
    return Result<FeatureHandle>(Error{
        ErrorCode::kNotFound,
        std::string(__func__) + ": no plugin provides '" +
            std::string(feature) + "'"});
  }
  return owner->create_handle(feature);
}

std::vector<std::string> PluginHost::feature_names() const {
  std::vector<std::string> names;
  for (const Plugin& plugin : plugins_) {
    const std::optional<PluginInfo> info = plugin.info();
    if (info) {
      names.insert(names.end(), info.value().features.begin(),
                   info.value().features.end());
    }
  }
  std::sort(names.begin(), names.end());
  names.erase(std::unique(names.begin(), names.end()), names.end());
  return names;
}

}  // namespace apparch::foundation
