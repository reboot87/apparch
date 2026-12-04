#include "foundation/system/shared_library.hpp"

#include <utility>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace apparch::foundation {
namespace {

#if defined(_WIN32)

std::string last_error_message() {
  const DWORD code = ::GetLastError();
  std::string message = "win32 error " + std::to_string(static_cast<unsigned long>(code));
  wchar_t* buffer = nullptr;
  const DWORD length = ::FormatMessageW(
      FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
          FORMAT_MESSAGE_IGNORE_INSERTS,
      nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
      reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
  if (length != 0U && buffer != nullptr) {
    const int utf8_length = ::WideCharToMultiByte(
        CP_UTF8, 0, buffer, static_cast<int>(length), nullptr, 0, nullptr,
        nullptr);
    if (utf8_length > 0) {
      std::string utf8(static_cast<std::size_t>(utf8_length), '\0');
      ::WideCharToMultiByte(CP_UTF8, 0, buffer, static_cast<int>(length),
                            &utf8[0], utf8_length, nullptr, nullptr);
      while (!utf8.empty() && (utf8.back() == '\n' || utf8.back() == '\r' ||
                               utf8.back() == ' ')) {
        utf8.pop_back();
      }
      message = std::move(utf8);
    }
    ::LocalFree(buffer);
  }
  return message;
}

#else

std::string last_error_message() {
  const char* error = ::dlerror();
  return error != nullptr ? std::string(error)
                          : std::string("unknown dynamic loader error");
}

#endif

}  // namespace

std::string_view shared_library_extension() noexcept {
#if defined(_WIN32)
  return ".dll";
#elif defined(__APPLE__)
  return ".dylib";
#else
  return ".so";
#endif
}

std::string shared_library_name(std::string_view base) {
  std::string name;
#if defined(_WIN32)
  name.reserve(base.size() + 4U);
#else
  name.reserve(base.size() + 7U);
  name.append("lib");
#endif
  name.append(base);
  name.append(shared_library_extension());
  return name;
}

bool is_shared_library_path(const std::filesystem::path& path) {
  const std::string extension = path.extension().string();
#if defined(_WIN32)
  return extension == ".dll";
#elif defined(__APPLE__)
  return extension == ".so" || extension == ".dylib";
#else
  return extension == ".so";
#endif
}

SharedLibrary::~SharedLibrary() { close(); }

SharedLibrary::SharedLibrary(SharedLibrary&& other) noexcept
    : handle_(other.handle_), path_(std::move(other.path_)) {
  other.handle_ = nullptr;
  other.path_.clear();
}

SharedLibrary& SharedLibrary::operator=(SharedLibrary&& other) noexcept {
  if (this != &other) {
    close();
    handle_ = other.handle_;
    path_ = std::move(other.path_);
    other.handle_ = nullptr;
    other.path_.clear();
  }
  return *this;
}

Result<SharedLibrary> SharedLibrary::open(const std::filesystem::path& path) {
  if (path.empty()) {
    return Result<SharedLibrary>(Error{"cannot open library: empty path"});
  }
#if defined(_WIN32)
  HMODULE handle = ::LoadLibraryW(path.wstring().c_str());
  if (handle == nullptr) {
    return Result<SharedLibrary>(
        Error{"cannot load '" + path.string() + "': " + last_error_message()});
  }
  SharedLibrary library;
  library.handle_ = handle;
  library.path_ = path;
  return Result<SharedLibrary>(std::move(library));
#else
  // RTLD_NOW resolves every symbol up front, so a plugin with a missing
  // dependency fails here instead of on the first call. RTLD_LOCAL keeps
  // plugins from shadowing each other's symbols.
  void* handle = ::dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (handle == nullptr) {
    return Result<SharedLibrary>(
        Error{"cannot load '" + path.string() + "': " + last_error_message()});
  }
  SharedLibrary library;
  library.handle_ = handle;
  library.path_ = path;
  return Result<SharedLibrary>(std::move(library));
#endif
}

Result<SharedLibrary> SharedLibrary::open(const std::filesystem::path& dir,
                                          std::string_view name) {
  return open(dir / shared_library_name(name));
}

Result<void*> SharedLibrary::raw_symbol(std::string_view name) const {
  if (handle_ == nullptr) {
    return Result<void*>(Error{"library is not open"});
  }
  const std::string key(name);
#if defined(_WIN32)
  FARPROC address =
      ::GetProcAddress(static_cast<HMODULE>(handle_), key.c_str());
  if (address == nullptr) {
    return Result<void*>(Error{"symbol '" + key + "' not found in " +
                               path_.string() + ": " + last_error_message()});
  }
  void* raw = nullptr;
  static_assert(sizeof(raw) == sizeof(address),
                "unexpected function pointer size");
  std::memcpy(&raw, &address, sizeof(raw));
  return Result<void*>(raw);
#else
  ::dlerror();  // clear a stale error before the lookup
  void* address = ::dlsym(handle_, key.c_str());
  if (address == nullptr) {
    return Result<void*>(Error{"symbol '" + key + "' not found in " +
                               path_.string() + ": " + last_error_message()});
  }
  return Result<void*>(address);
#endif
}

bool SharedLibrary::has_symbol(std::string_view name) const {
  return raw_symbol(name).ok();
}

void SharedLibrary::close() noexcept {
  if (handle_ == nullptr) {
    return;
  }
#if defined(_WIN32)
  ::FreeLibrary(static_cast<HMODULE>(handle_));
#else
  ::dlclose(handle_);
#endif
  handle_ = nullptr;
  path_.clear();
}

}  // namespace apparch::foundation
