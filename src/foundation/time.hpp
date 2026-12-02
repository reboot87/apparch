#pragma once

#include <cstdint>
#include <string>

namespace apparch::foundation {

std::int64_t unix_millis();
std::string iso8601(std::int64_t millis);

}  // namespace apparch::foundation
