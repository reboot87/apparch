#pragma once

#include <string>
#include <vector>

namespace apparch::domain {

struct Note {
  std::string id;
  std::string title;
  std::string body;
};

class NoteRepository {
 public:
  virtual ~NoteRepository() = default;
  virtual bool save(const Note& note) = 0;
  virtual std::vector<Note> list() const = 0;
};

}  // namespace apparch::domain
