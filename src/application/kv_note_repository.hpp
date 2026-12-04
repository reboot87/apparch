#pragma once

#include <memory>
#include <string>

#include "domain/note.hpp"
#include "foundation/diagnostics/log.hpp"
#include "platform/kv_store.hpp"

namespace apparch::application {

class KvNoteRepository final : public domain::NoteRepository {
 public:
  KvNoteRepository(std::shared_ptr<platform::KvStore> store,
                   foundation::LoggerPtr logger);

  bool save(const domain::Note& note) override;
  std::vector<domain::Note> list() const override;

 private:
  static std::string serialize(const domain::Note& note);
  static domain::Note deserialize(std::string_view key, std::string_view value);

  std::shared_ptr<platform::KvStore> store_;
  foundation::LoggerPtr logger_;
};

}  // namespace apparch::application
