#pragma once

#include <string>

namespace apparch::foundation {

// RFC 4122 version 4 UUID, lowercase hex with dashes.
std::string new_uuid();

}  // namespace apparch::foundation
