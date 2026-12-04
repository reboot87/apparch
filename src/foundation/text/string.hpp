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

bool contains(std::string_view input, std::string_view needle) noexcept;
bool starts_with(std::string_view input, std::string_view prefix) noexcept;
bool ends_with(std::string_view input, std::string_view suffix) noexcept;
std::string join(const std::vector<std::string>& parts,
                 std::string_view separator);
std::string replace(std::string_view input, std::string_view from,
                    std::string_view to);

bool utf8_valid(std::string_view input) noexcept;
std::size_t utf8_length(std::string_view input) noexcept;

std::string url_encode(std::string_view input);
std::string url_decode(std::string_view input);

// Additional case / whitespace helpers.
std::string to_upper(std::string_view input);
std::string ltrim(std::string_view input);
std::string rtrim(std::string_view input);
std::size_t replace_all(std::string& input, std::string_view from,
                        std::string_view to);

}  // namespace apparch::foundation
