#include "kv_note_repository.hpp"

#include "foundation/core/assert.hpp"
#include "foundation/text/string.hpp"

namespace apparch::application {

KvNoteRepository::KvNoteRepository(std::shared_ptr<platform::KvStore> store,
                                   foundation::LoggerPtr logger)
    : store_(std::move(store)), logger_(std::move(logger)) {
  APPARCH_ASSERT_MSG(store_ != nullptr, "KvNoteRepository requires a store");
  APPARCH_ASSERT_MSG(logger_ != nullptr, "KvNoteRepository requires a logger");
}

bool KvNoteRepository::save(const domain::Note& note) {
  const auto result = store_->put("note." + note.id, serialize(note));
  if (!result.ok() || !result.value()) {
    logger_->error("kv put failed for note");
    return false;
  }
  return true;
}

std::vector<domain::Note> KvNoteRepository::list() const {
  std::vector<domain::Note> notes;
  auto result = store_->all();
  if (!result.ok()) {
    logger_->warn("kv all() failed");
    return notes;
  }
  for (const platform::KvEntry& entry : result.value()) {
    if (entry.key.rfind("note.", 0U) == 0U) {
      notes.push_back(deserialize(entry.key, entry.value));
    }
  }
  return notes;
}

std::string KvNoteRepository::serialize(const domain::Note& note) {
  return note.title + '\n' + note.body;
}

domain::Note KvNoteRepository::deserialize(std::string_view key,
                                           std::string_view value) {
  const std::size_t split_at = value.find('\n');
  domain::Note note;
  note.id = std::string(key.substr(5U));
  if (split_at == std::string_view::npos) {
    note.title = std::string(value);
  } else {
    note.title = std::string(value.substr(0U, split_at));
    note.body = std::string(value.substr(split_at + 1U));
  }
  return note;
}

}  // namespace apparch::application
