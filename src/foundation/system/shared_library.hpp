#pragma once

#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <type_traits>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

// Platform naming convention for shared libraries:
//   name("sqlite") -> "sqlite.dll" (Windows), "libsqlite.so" (Linux),
//                    "libsqlite.dylib" (macOS)
std::string shared_library_name(std::string_view base);
std::string_view shared_library_extension() noexcept;

// True when `path` looks like a loadable library on this platform. Used to
// filter directory scans: Windows ".dll", Linux ".so", macOS both ".so"
// (CMake MODULE libraries) and ".dylib" (SHARED libraries).
bool is_shared_library_path(const std::filesystem::path& path);

// RAII wrapper around dlopen/LoadLibrary. Move-only; the library is unloaded on
// destruction. The platform handle stays opaque so this header never pulls in
// windows.h or dlfcn.h.
class SharedLibrary {
 public:
  SharedLibrary() noexcept = default;
  ~SharedLibrary();

  SharedLibrary(SharedLibrary&& other) noexcept;
  SharedLibrary& operator=(SharedLibrary&& other) noexcept;
  SharedLibrary(const SharedLibrary&) = delete;
  SharedLibrary& operator=(const SharedLibrary&) = delete;

  // Opens by path. A bare filename without a directory is resolved with the
  // platform search rules (PATH on Windows, LD_LIBRARY_PATH on Linux).
  static Result<SharedLibrary> open(const std::filesystem::path& path);

  // Opens `dir / shared_library_name(name)`.
  static Result<SharedLibrary> open(const std::filesystem::path& dir,
                                    std::string_view name);

  bool is_open() const noexcept { return handle_ != nullptr; }
  explicit operator bool() const noexcept { return is_open(); }
  const std::filesystem::path& path() const noexcept { return path_; }

  // Resolves a symbol by name. Returns an error carrying the platform message
  // (dlerror / GetLastError) when the symbol is missing.
  Result<void*> raw_symbol(std::string_view name) const;
  bool has_symbol(std::string_view name) const;

  // Typed lookup, e.g. `symbol<int (*)(int)>("add")`. Function pointers are
  // copied bit-wise because reinterpret_cast between data and function pointers
  // is not portable and trips MSVC's /W4 diagnostics.
  template <typename Fn>
  Result<Fn> symbol(std::string_view name) const {
    static_assert(std::is_pointer<Fn>::value,
                  "SharedLibrary::symbol<T>: T must be a pointer type");
    auto raw = raw_symbol(name);
    if (!raw) return Result<Fn>(raw.error());
    static_assert(sizeof(Fn) == sizeof(void*),
                  "function pointers must match data pointer size");
    Fn fn = nullptr;
    std::memcpy(&fn, &raw.value(), sizeof(fn));
    return Result<Fn>(fn);
  }

  void close() noexcept;

 private:
  void* handle_ = nullptr;
  std::filesystem::path path_;
};

}  // namespace apparch::foundation
