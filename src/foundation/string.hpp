#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace apparch::foundation {

std::string trim(std::string_view input);
std::string to_lower(std::string_view input);
std::vector<std::string> split(std::string_view input, char delimiter);

}  // namespace apparch::foundation
