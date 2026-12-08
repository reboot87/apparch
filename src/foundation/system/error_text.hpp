#pragma once

#include <string>
#include <system_error>

#include "foundation/core/result.hpp"

namespace apparch::foundation {

// UTF-8 text for a platform error code.
//
// Do not use std::error_code::message() for OS codes: on Windows it goes
// through the ANSI codepage, so a Chinese system produces GBK bytes that are
// invalid UTF-8 and turn into mojibake once they reach a log, a window or the
// crash report. This function converts through FormatMessageW instead. Codes
// from other categories (a third-party library defining its own category) are
// assumed to be produced by us and are returned unchanged.
std::string system_error_text(const std::error_code& code);

// The error the platform reported last: GetLastError() on Windows, errno on
// POSIX. Empty when there is no code to report (0 / EOK).
std::error_code last_system_error() noexcept;

// Builds an Error whose message carries the platform's own answer in UTF-8:
// "<context>: <platform text> (code=<platform number>)". The Error itself only
// has the unified uint code, so no platform type leaks across the boundary.
//
//   return platform_error(ErrorCode::kIo,
//                         "SharedLibrary::open: cannot load '" + path.u8string() + "'",
//                         last_system_error());
Error platform_error(ErrorCode code, std::string context,
                     const std::error_code& native);

}  // namespace apparch::foundation
