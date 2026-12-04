#include "foundation/text/format.hpp"

#include "foundation/text/format_arg.hpp"

#include <initializer_list>
#include <string>
#include <string_view>

#if defined(APPARCH_FORMAT_BACKEND) && APPARCH_FORMAT_BACKEND == 1
// dynamic_format_arg_store's full definition lives in fmt/args.h; fmt/format.h
// only forward-declares it, which makes the stack object an incomplete type.
#include <fmt/args.h>
#include <fmt/format.h>
#else
#include "foundation/text/detail/format_builtin.hpp"
#include <sstream>
#endif

namespace apparch::foundation {
namespace detail {

#if !(defined(APPARCH_FORMAT_BACKEND) && APPARCH_FORMAT_BACKEND == 1)
std::string render_format_arg(std::string_view spec, const FormatArg& argument) {
  switch (argument.kind()) {
    case FormatArg::Kind::kInt:
      return render_value(spec, argument.as_int());
    case FormatArg::Kind::kUInt:
      return render_value(spec, argument.as_uint());
    case FormatArg::Kind::kDouble:
      return render_value(spec, argument.as_double());
    case FormatArg::Kind::kString:
      return render_value(spec, argument.as_string());
    case FormatArg::Kind::kBool:
      return render_value(spec, argument.as_bool());
  }
  return {};
}

void append_format_arg(std::ostringstream& out, std::string_view pattern,
                       std::size_t& cursor, const FormatArg& argument) {
  const std::size_t open = pattern.find('{', cursor);
  if (open == std::string_view::npos) {
    return;
  }
  const std::size_t close = pattern.find('}', open + 1U);
  if (close == std::string_view::npos) {
    return;
  }
  out << pattern.substr(cursor, open - cursor);
  out << render_format_arg(pattern.substr(open + 1U, close - open - 1U),
                           argument);
  cursor = close + 1U;
}
#endif

}  // namespace detail

std::string format(std::string_view pattern,
                   std::initializer_list<FormatArg> arguments) {
#if defined(APPARCH_FORMAT_BACKEND) && APPARCH_FORMAT_BACKEND == 1
  fmt::dynamic_format_arg_store<fmt::format_context> store;
  for (const FormatArg& argument : arguments) {
    switch (argument.kind()) {
      case FormatArg::Kind::kInt:
        store.push_back(argument.as_int());
        break;
      case FormatArg::Kind::kUInt:
        store.push_back(argument.as_uint());
        break;
      case FormatArg::Kind::kDouble:
        store.push_back(argument.as_double());
        break;
      case FormatArg::Kind::kString:
        store.push_back(std::string(argument.as_string()));
        break;
      case FormatArg::Kind::kBool:
        store.push_back(argument.as_bool());
        break;
    }
  }
  return fmt::vformat(fmt::string_view(pattern.data(), pattern.size()), store);
#else
  std::ostringstream out;
  std::size_t cursor = 0U;
  for (const FormatArg& argument : arguments) {
    detail::append_format_arg(out, pattern, cursor, argument);
  }
  out << pattern.substr(cursor);
  return out.str();
#endif
}

}  // namespace apparch::foundation
