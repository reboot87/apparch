#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

namespace apparch::foundation {

std::int64_t unix_millis();
std::string iso8601(std::int64_t millis);

// File timestamp rendered in local time as "YYYY-MM-DD HH:MM", which is what a
// file listing shows. C++17 has no clock_cast, so the file clock is converted
// through the difference of the two clocks' now().
std::optional<std::string> format_local_time(
    std::filesystem::file_time_type time);

}  // namespace apparch::foundation
