#include "workspace.hpp"

#include "foundation/core/assert.hpp"
#include "foundation/system/id.hpp"

namespace apparch::application {

Workspace::Workspace(std::shared_ptr<domain::NoteRepository> notes,
                     foundation::LoggerPtr logger)
    : notes_(std::move(notes)), logger_(std::move(logger)) {
  APPARCH_ASSERT_MSG(notes_ != nullptr, "Workspace requires a note repository");
  APPARCH_ASSERT_MSG(logger_ != nullptr, "Workspace requires a logger");
}

foundation::Result<domain::Note> Workspace::add_note(std::string_view title,
                                                     std::string_view body) {
  if (title.empty()) {
    logger_->warn("add_note rejected: empty title");
    return foundation::Error{foundation::ErrorCode::kInvalidArgument, std::string(__func__) + ": " + "note title must not be empty"};
  }
  domain::Note note{foundation::new_uuid(), std::string(title), std::string(body)};
  APPARCH_ASSERT_MSG(!note.id.empty(), "uuid generator returned empty id");
  if (!notes_->save(note)) {
    logger_->error("add_note failed to save note");
    return foundation::Error{foundation::ErrorCode::kIo, std::string(__func__) + ": " + "failed to save note"};
  }
  return note;
}

foundation::Result<std::vector<domain::Note>> Workspace::list_notes() const {
  return notes_->list();
}

}  // namespace apparch::application
