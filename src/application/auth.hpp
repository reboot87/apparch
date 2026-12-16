#pragma once

// User identity, roles, permissions, sessions and audit for the network
// console. This module owns the security decisions; the web UI only asks it
// "who is this token and may they do X" and records what happened.
//
// No third-party types appear in this header. Password hashes use
// PBKDF2-HMAC-SHA256 from foundation, and user files never contain plaintext.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/bit_flags.hpp"
#include "foundation/core/result.hpp"
#include "foundation/diagnostics/log.hpp"

namespace apparch::application {

// Fine-grained capabilities. Permissions are additive: an admin role is the
// union of every bit. Denied by default, so an empty/unknown role has no power.
enum class Permission : std::uint32_t {
  kNone = 0,
  kView = 1U << 0,       // read /api/view and /api/events
  kConfigure = 1U << 1,  // read/write /api/config
  kConnect = 1U << 2,    // listen, bind, connect, stop
  kSend = 1U << 3,       // text and datagram sends
  kTransfer = 1U << 4,   // file transfers and download directory
  kPeer = 1U << 5,       // drop peers
  kHttp = 1U << 6,       // outgoing HTTP requests
  kAudit = 1U << 7,      // read the audit log
  kAdmin = 1U << 8,      // manage users via /api/users
  kAll = kView | kConfigure | kConnect | kSend | kTransfer | kPeer | kHttp |
         kAudit | kAdmin,
};
APPARCH_BIT_FLAGS(Permission)

using PermissionFlags = foundation::Flags<Permission>;

// Built-in roles map to fixed permission sets. An unrecognised role is parsed
// as a comma-separated permission list; anything unknown in that list is
// ignored, and an empty result grants nothing.
foundation::Flags<Permission> role_permissions(std::string_view role);
std::vector<std::string> builtin_roles();
foundation::Flags<Permission> permissions_from_string(std::string_view text);
std::string permissions_to_string(foundation::Flags<Permission> permissions);

// Encoded form: pbkdf2-sha256$<iterations>$<salt-hex>$<digest-hex>. A fresh
// random salt is generated per call, so identical passwords hash differently.
constexpr int kDefaultPbkdf2Iterations = 100000;
constexpr std::size_t kSessionTokenBytes = 32;
constexpr std::int64_t kDefaultSessionTtlSeconds = 8 * 60 * 60;

foundation::Result<std::string> hash_password(
    std::string_view password, int iterations = kDefaultPbkdf2Iterations);
bool verify_password(std::string_view password, std::string_view encoded);

struct AuthUser {
  std::string name;
  std::string role = "viewer";
  bool enabled = true;
  std::string password_hash;
};

struct AuthStoreConfig {
  std::filesystem::path users_path;
  int pbkdf2_iterations = kDefaultPbkdf2Iterations;
  foundation::LoggerPtr logger;
};

// Thread-safe user directory backed by a flat ini file. Reads and writes are
// guarded internally so a web request can authenticate while another one
// changes a role.
class AuthStore final {
 public:
  explicit AuthStore(AuthStoreConfig config = {});
  ~AuthStore();

  AuthStore(const AuthStore&) = delete;
  AuthStore& operator=(const AuthStore&) = delete;

  // A missing file is an empty store, not an error.
  foundation::Result<void> load();
  // Atomic write of all users. Never persists a clear-text password.
  foundation::Result<void> save() const;

  foundation::Result<void> add_user(std::string name,
                                     std::string_view password,
                                     std::string role);
  foundation::Result<void> remove_user(std::string_view name);
  foundation::Result<void> set_role(std::string_view name, std::string role);
  foundation::Result<void> set_enabled(std::string_view name, bool enabled);
  foundation::Result<void> set_password(std::string_view name,
                                         std::string_view password);

  std::optional<AuthUser> find(std::string_view name) const;
  std::vector<AuthUser> users() const;
  bool verify(std::string_view name, std::string_view password) const;
  foundation::Flags<Permission> permissions(std::string_view name) const;
  bool empty() const;

  static bool valid_name(std::string_view name);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// One live session in a portable form. Tokens are still secret; the caller is
// responsible for protecting them before writing to disk (see the web console,
// which uses platform::protect_secret).
struct PersistedSession {
  std::string token;
  std::string user;
  std::int64_t expires_at_ms = 0;
};

// Opaque login sessions. Tokens come from secure_random_hex. By default the
// manager is memory-only; export_sessions/import_sessions let a caller persist
// them across restarts, provided the tokens are protected on disk.
class SessionManager final {
 public:
  explicit SessionManager(std::int64_t ttl_seconds =
                              kDefaultSessionTtlSeconds);
  ~SessionManager();

  SessionManager(const SessionManager&) = delete;
  SessionManager& operator=(const SessionManager&) = delete;

  foundation::Result<std::string> create(std::string user);
  // Returns the logged-in user while the token is live, nullopt otherwise.
  // Expired sessions are dropped on lookup, so memory does not grow forever.
  std::optional<std::string> authenticate(std::string_view token) const;
  bool revoke(std::string_view token);
  std::size_t size() const;
  void set_ttl_seconds(std::int64_t seconds);
  std::int64_t ttl_seconds() const;

  // Snapshot of every session that is still live, with its absolute expiry.
  // The caller must protect tokens before persisting them.
  std::vector<PersistedSession> export_sessions() const;
  // Restores sessions, skipping expired or duplicate tokens. Existing tokens
  // are left untouched, so repeated imports are harmless.
  void import_sessions(const std::vector<PersistedSession>& sessions);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

struct AuditEntry {
  std::int64_t time_ms = 0;
  std::string user;
  std::string action;
  std::string target;
  bool allowed = false;
  std::string detail;
};

// Bounded in-memory audit trail. Each entry also goes to the injected logger,
// so a process-wide sink captures it even if the ring wraps around.
class AuditLog final {
 public:
  explicit AuditLog(std::size_t capacity = 200,
                    foundation::LoggerPtr logger = nullptr);
  ~AuditLog();

  AuditLog(const AuditLog&) = delete;
  AuditLog& operator=(const AuditLog&) = delete;

  void record(std::string user, std::string action, std::string target,
              bool allowed, std::string detail = {});
  // Oldest first. `limit == 0` returns the whole ring.
  std::vector<AuditEntry> entries(std::size_t limit = 0) const;
  void clear();
  std::size_t capacity() const noexcept { return capacity_; }

 private:
  std::size_t capacity_;
  foundation::LoggerPtr logger_;
  mutable std::mutex mutex_;
  std::vector<AuditEntry> entries_;
};

}  // namespace apparch::application
