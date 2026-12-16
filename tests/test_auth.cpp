// Identity, roles, permissions, sessions and audit tests. Kept in a separate
// translation unit so the large socket suite stays compilable on constrained
// agents.
#include "application/auth.hpp"

#include "foundation/diagnostics/test.hpp"
#include "foundation/system/config.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

namespace {

std::filesystem::path temp_auth_file(const char* suffix) {
  const auto stamp =
      std::chrono::steady_clock::now().time_since_epoch().count();
  return std::filesystem::temp_directory_path() /
         ("apparch_auth_test_" + std::to_string(stamp) + suffix);
}

}  // namespace

APPARCH_TEST_CASE("pbkdf2 hashes match known vectors and reject wrong input") {
  using apparch::application::verify_password;
  // PBKDF2-HMAC-SHA256("password", "salt", 1/2, 32 bytes).
  const std::string one =
      "pbkdf2-sha256$1$73616c74$"
      "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b";
  const std::string two =
      "pbkdf2-sha256$2$73616c74$"
      "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43";
  APPARCH_CHECK(verify_password("password", one));
  APPARCH_CHECK(verify_password("password", two));
  APPARCH_CHECK(!verify_password("wrong", one));
  APPARCH_CHECK(!verify_password("password", "not-a-hash"));
  APPARCH_CHECK(!verify_password("password", "pbkdf2-sha256$x$73616c74$00"));
}

APPARCH_TEST_CASE("password hashing uses a fresh salt each time") {
  using apparch::application::hash_password;
  using apparch::application::verify_password;
  auto first = hash_password("same password", 1000);
  auto second = hash_password("same password", 1000);
  APPARCH_CHECK(first.ok());
  APPARCH_CHECK(second.ok());
  if (!first.ok() || !second.ok()) return;
  APPARCH_CHECK(first.value() != second.value());
  APPARCH_CHECK(verify_password("same password", first.value()));
  APPARCH_CHECK(verify_password("same password", second.value()));
  APPARCH_CHECK(!verify_password("other password", first.value()));
  APPARCH_CHECK(first.value().find("pbkdf2-sha256$1000$") == 0U);
}

APPARCH_TEST_CASE("roles map to additive permission sets") {
  using namespace apparch::application;
  APPARCH_CHECK(role_permissions("viewer").contains(Permission::kView));
  APPARCH_CHECK(!role_permissions("viewer").contains(Permission::kConfigure));
  APPARCH_CHECK(role_permissions("operator").contains(Permission::kSend));
  APPARCH_CHECK(role_permissions("operator").contains(Permission::kTransfer));
  APPARCH_CHECK(!role_permissions("operator").contains(Permission::kAdmin));
  APPARCH_CHECK(role_permissions("admin").contains(Permission::kAll));
  APPARCH_CHECK(role_permissions("view, send").contains(Permission::kView));
  APPARCH_CHECK(role_permissions("view, send").contains(Permission::kSend));
  APPARCH_CHECK(!role_permissions("view, send").contains(Permission::kAdmin));
  // A misspelled role grants nothing rather than failing open.
  APPARCH_CHECK(role_permissions("administrator").empty());
  APPARCH_CHECK_EQ(permissions_to_string(permissions_from_string("send, view")),
                   std::string("view, send"));
  APPARCH_CHECK_EQ(builtin_roles().size(), std::size_t{3});
}

APPARCH_TEST_CASE("auth store persists users without plaintext passwords") {
  using namespace apparch::application;
  const auto path = temp_auth_file(".ini");
  {
    AuthStoreConfig config;
    config.users_path = path;
    config.pbkdf2_iterations = 1000;
    AuthStore store(config);
    APPARCH_CHECK(store.empty());
    APPARCH_CHECK(store.add_user("admin", "s3cret", "admin").ok());
    APPARCH_CHECK(store.add_user("viewer", "read", "viewer").ok());
    APPARCH_CHECK(!store.add_user("bad name!", "x", "viewer").ok());
    APPARCH_CHECK(!store.add_user("admin", "again", "admin").ok());
    APPARCH_CHECK(store.verify("admin", "s3cret"));
    APPARCH_CHECK(!store.verify("admin", "wrong"));
    APPARCH_CHECK(store.permissions("admin").contains(Permission::kAdmin));
    APPARCH_CHECK(store.permissions("viewer").contains(Permission::kView));
    APPARCH_CHECK(!store.permissions("viewer").contains(Permission::kSend));
    APPARCH_CHECK(store.save().ok());
  }
  std::ifstream input(path);
  const std::string content((std::istreambuf_iterator<char>(input)),
                            std::istreambuf_iterator<char>());
  input.close();  // Windows cannot replace or remove an open file.
  APPARCH_CHECK(content.find("s3cret") == std::string::npos);
  APPARCH_CHECK(content.find("pbkdf2-sha256$1000$") != std::string::npos);
  {
    AuthStoreConfig config;
    config.users_path = path;
    config.pbkdf2_iterations = 1000;
    AuthStore store(config);
    APPARCH_CHECK(store.load().ok());
    APPARCH_CHECK_EQ(store.users().size(), std::size_t{2});
    APPARCH_CHECK(store.verify("admin", "s3cret"));
    APPARCH_CHECK(store.set_role("viewer", "operator").ok());
    APPARCH_CHECK(store.permissions("viewer").contains(Permission::kSend));
    APPARCH_CHECK(store.set_enabled("viewer", false).ok());
    APPARCH_CHECK(!store.permissions("viewer").contains(Permission::kSend));
    APPARCH_CHECK(!store.verify("viewer", "read"));
    APPARCH_CHECK(store.set_password("admin", "newpass").ok());
    APPARCH_CHECK(!store.verify("admin", "s3cret"));
    APPARCH_CHECK(store.verify("admin", "newpass"));
    APPARCH_CHECK(store.remove_user("viewer").ok());
    APPARCH_CHECK_EQ(store.users().size(), std::size_t{1});
    APPARCH_CHECK(store.save().ok());
  }
  std::filesystem::remove(path);
}

APPARCH_TEST_CASE("a missing user file is an empty store") {
  using namespace apparch::application;
  const auto path = temp_auth_file("_missing.ini");
  std::filesystem::remove(path);
  AuthStoreConfig config;
  config.users_path = path;
  AuthStore store(config);
  APPARCH_CHECK(store.load().ok());
  APPARCH_CHECK(store.empty());
  APPARCH_CHECK(!store.verify("nobody", "wrong"));
}

APPARCH_TEST_CASE("sessions expire and can be revoked") {
  using namespace apparch::application;
  SessionManager sessions(3600);
  auto alice = sessions.create("alice");
  auto bob = sessions.create("bob");
  APPARCH_CHECK(alice.ok());
  APPARCH_CHECK(bob.ok());
  if (!alice.ok() || !bob.ok()) return;
  APPARCH_CHECK(alice.value() != bob.value());
  APPARCH_CHECK_EQ(sessions.authenticate(alice.value()).value_or(""),
                   std::string("alice"));
  APPARCH_CHECK_EQ(sessions.size(), std::size_t{2});
  APPARCH_CHECK(sessions.revoke(alice.value()));
  APPARCH_CHECK(!sessions.authenticate(alice.value()));
  APPARCH_CHECK(!sessions.revoke(alice.value()));
  APPARCH_CHECK_EQ(sessions.size(), std::size_t{1});

  SessionManager immediate(0);
  auto carol = immediate.create("carol");
  APPARCH_CHECK(carol.ok());
  if (carol.ok()) {
    APPARCH_CHECK(!immediate.authenticate(carol.value()));
    APPARCH_CHECK_EQ(immediate.size(), std::size_t{0});
  }
}

APPARCH_TEST_CASE("sessions round-trip through export and import") {
  using namespace apparch::application;
  SessionManager source(3600);
  auto alice = source.create("alice");
  auto bob = source.create("bob");
  APPARCH_CHECK(alice.ok());
  APPARCH_CHECK(bob.ok());
  if (!alice.ok() || !bob.ok()) return;

  const std::vector<PersistedSession> exported = source.export_sessions();
  APPARCH_CHECK_EQ(exported.size(), std::size_t{2});

  SessionManager restored(3600);
  restored.import_sessions(exported);
  APPARCH_CHECK_EQ(restored.authenticate(alice.value()).value_or(""),
                   std::string("alice"));
  APPARCH_CHECK_EQ(restored.authenticate(bob.value()).value_or(""),
                   std::string("bob"));
  APPARCH_CHECK_EQ(restored.size(), std::size_t{2});

  // Re-import is idempotent, and expired entries are dropped.
  restored.import_sessions(exported);
  APPARCH_CHECK_EQ(restored.size(), std::size_t{2});
  std::vector<PersistedSession> stale = exported;
  stale[0].expires_at_ms = 1;
  stale.push_back(PersistedSession{"", "ghost", 9999999999999LL});
  SessionManager filtered(3600);
  filtered.import_sessions(stale);
  APPARCH_CHECK_EQ(filtered.size(), std::size_t{1});
}

APPARCH_TEST_CASE("audit log keeps a bounded oldest-to-newest ring") {
  using namespace apparch::application;
  AuditLog log(3);
  log.record("alice", "action", "send_text", true);
  log.record("bob", "action", "stop", false, "forbidden");
  auto entries = log.entries();
  APPARCH_CHECK_EQ(entries.size(), std::size_t{2});
  APPARCH_CHECK_EQ(entries[0].user, std::string("alice"));
  APPARCH_CHECK(entries[0].allowed);
  APPARCH_CHECK(!entries[1].allowed);
  APPARCH_CHECK(entries[1].time_ms > 0);
  log.record("carol", "config", "save", true);
  log.record("dave", "action", "listen_tcp", true);
  entries = log.entries();
  APPARCH_CHECK_EQ(entries.size(), std::size_t{3});
  APPARCH_CHECK_EQ(entries[0].user, std::string("bob"));
  entries = log.entries(1);
  APPARCH_CHECK_EQ(entries.size(), std::size_t{1});
  APPARCH_CHECK_EQ(entries[0].user, std::string("dave"));
  log.clear();
  APPARCH_CHECK(log.entries().empty());
}
