#include "platform/secret_store.hpp"

#include <cstdint>
#include <string>
#include <string_view>

#include "foundation/core/result.hpp"
#include "foundation/text/base64.hpp"

#if defined(_WIN32)
#include <windows.h>
#include <wincrypt.h>

#include "foundation/system/error_text.hpp"
#endif

namespace apparch::platform {
namespace {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

#if defined(_WIN32)
constexpr wchar_t kSecretDescription[] = L"apparch net console secret";
#endif

}  // namespace

bool secret_store_available() noexcept {
#if defined(_WIN32)
  return true;
#else
  return false;
#endif
}

Result<std::string> protect_secret(std::string_view plaintext) {
#if defined(_WIN32)
  DATA_BLOB input{};
  input.cbData = static_cast<DWORD>(plaintext.size());
  input.pbData =
      reinterpret_cast<BYTE*>(const_cast<char*>(plaintext.data()));

  DATA_BLOB output{};
  if (::CryptProtectData(&input, kSecretDescription, nullptr, nullptr, nullptr,
                         CRYPTPROTECT_UI_FORBIDDEN, &output) == FALSE) {
    return foundation::platform_error(
        ErrorCode::kExternal,
        "protect_secret: CryptProtectData failed",
        foundation::last_system_error());
  }

  std::string encoded = foundation::base64_encode(
      reinterpret_cast<const std::uint8_t*>(output.pbData), output.cbData);
  ::LocalFree(output.pbData);
  return encoded;
#else
  (void)plaintext;
  return Error(ErrorCode::kUnsupported,
               "protect_secret: no OS secret store on this platform");
#endif
}

Result<std::string> unprotect_secret(std::string_view protected_value) {
#if defined(_WIN32)
  std::string blob;
  if (!foundation::base64_decode(protected_value, blob)) {
    return Error(ErrorCode::kFormat,
                 "unprotect_secret: protected value is not valid base64");
  }

  DATA_BLOB input{};
  input.cbData = static_cast<DWORD>(blob.size());
  input.pbData = reinterpret_cast<BYTE*>(blob.data());

  DATA_BLOB output{};
  if (::CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr,
                           CRYPTPROTECT_UI_FORBIDDEN, &output) == FALSE) {
    return foundation::platform_error(
        ErrorCode::kExternal,
        "unprotect_secret: CryptUnprotectData failed",
        foundation::last_system_error());
  }

  std::string plaintext(reinterpret_cast<const char*>(output.pbData),
                        output.cbData);
  ::LocalFree(output.pbData);
  return plaintext;
#else
  (void)protected_value;
  return Error(ErrorCode::kUnsupported,
               "unprotect_secret: no OS secret store on this platform");
#endif
}

}  // namespace apparch::platform
