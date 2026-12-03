#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace apparch::foundation {

std::string trim(std::string_view input);
std::string to_lower(std::string_view input);
std::vector<std::string> split(std::string_view input, char delimiter);

// Fixed-width padding used by aligned text reports. Existing text is never
// truncated; fill is appended on the requested side.
std::string pad_left(std::string_view input, std::size_t width,
                     char fill = ' ');
std::string pad_right(std::string_view input, std::size_t width,
                      char fill = ' ');

}  // namespace apparch::foundation
