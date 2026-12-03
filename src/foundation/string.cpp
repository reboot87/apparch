#include "string.hpp"

#include <cctype>

namespace apparch::foundation {

std::string trim(std::string_view input) {
  std::size_t first = 0;
  while (first < input.size() &&
         std::isspace(static_cast<unsigned char>(input[first])) != 0) {
    ++first;
  }
  std::size_t last = input.size();
  while (last > first &&
         std::isspace(static_cast<unsigned char>(input[last - 1])) != 0) {
    --last;
  }
  return std::string(input.substr(first, last - first));
}

std::string to_lower(std::string_view input) {
  std::string result(input);
  for (char& c : result) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return result;
}

std::string pad_left(std::string_view input, std::size_t width, char fill) {
  std::string out;
  if (input.size() < width) {
    out.assign(width - input.size(), fill);
  }
  out.append(input.data(), input.size());
  return out;
}

std::string pad_right(std::string_view input, std::size_t width, char fill) {
  std::string out(input);
  if (input.size() < width) {
    out.append(width - input.size(), fill);
  }
  return out;
}

std::vector<std::string> split(std::string_view input, char delimiter) {
  std::vector<std::string> parts;
  std::size_t start = 0;
  for (std::size_t i = 0; i <= input.size(); ++i) {
    if (i == input.size() || input[i] == delimiter) {
      parts.emplace_back(input.substr(start, i - start));
      start = i + 1;
    }
  }
  return parts;
}

}  // namespace apparch::foundation
