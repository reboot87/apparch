#pragma once

#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "domain/note.hpp"
#include "foundation/diagnostics/log.hpp"
#include "foundation/core/result.hpp"

namespace apparch::application {

class Workspace {
 public:
  Workspace(std::shared_ptr<domain::NoteRepository> notes,
            foundation::LoggerPtr logger);

  foundation::Result<domain::Note> add_note(std::string_view title,
                                            std::string_view body);
  foundation::Result<std::vector<domain::Note>> list_notes() const;

 private:
  std::shared_ptr<domain::NoteRepository> notes_;
  foundation::LoggerPtr logger_;
};

}  // namespace apparch::application
