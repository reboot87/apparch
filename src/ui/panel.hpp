#pragma once

#include <string_view>

namespace apparch::ui {

class Panel {
 public:
  virtual ~Panel() = default;
  virtual std::string_view title() const = 0;
  virtual void render() = 0;
};

}  // namespace apparch::ui
