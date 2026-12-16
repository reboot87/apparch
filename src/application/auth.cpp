#include "application/auth.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <iterator>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/system/config.hpp"
#include "foundation/system/random.hpp"
#include "foundation/system/time.hpp"
#include "foundation/text/checksum.hpp"
#include "foundation/text/hex.hpp"
#include "foundation/text/string.hpp"

namespace apparch::application {
namespace {

constexpr std::string_view kHashPrefix = "pbkdf2-sha256$";
constexpr std::size_t kSaltBytes = 16;
constexpr std::size_t kDigestBytes = 32;
constexpr int kMaxPbkdf2Iterations = 10 * 1000 * 1000;

foundation::Error invalid(std::string_view function, std::string text) {
  return foundation::Error(foundation::ErrorCode::kInvalidArgument,
                           std::string(function) + ": " + std::move(text));
}

foundation::Error with_context(std::string_view function,
                               foundation::Error error) {
  error.message = std::string(function) + ": " + std::move(error.message);
  return error;
}

foundation::Error not_found(std::string_view function, std::string text) {
  return foundation::Error(foundation::ErrorCode::kNotFound,
                           std::string(function) + ": " + std::move(text));
}

std::optional<int> parse_positive_int(std::string_view text) {
  if (text.empty()) return std::nullopt;
  for (const char ch : text) {
    if (ch < '0' || ch > '9') return std::nullopt;
  }
  // Keep the buffer alive until `end` is inspected: a temporary std::string
  // would be destroyed before `*end` is read (stack-use-after-scope).
  const std::string buffer(text);
  char* end = nullptr;
  const long value = std::strtol(buffer.c_str(), &end, 10);
  if (end == nullptr || *end != '\0' || value <= 0 ||
      value > kMaxPbkdf2Iterations) {
    return std::nullopt;
  }
  return static_cast<int>(value);
}

int nibble(char ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

std::optional<std::vector<std::uint8_t>> hex_decode(std::string_view text) {
  if (text.size() % 2U != 0U) return std::nullopt;
  std::vector<std::uint8_t> out;
  out.reserve(text.size() / 2U);
  for (std::size_t i = 0; i < text.size(); i += 2U) {
    const int high = nibble(text[i]);
    const int low = nibble(text[i + 1U]);
    if (high < 0 || low < 0) return std::nullopt;
    out.push_back(static_cast<std::uint8_t>((high << 4) | low));
  }
  return out;
}

// PBKDF2 with HMAC-SHA-256; one block is enough because the derived key is
// exactly one SHA-256 digest (32 bytes).
std::array<std::uint8_t, kDigestBytes> pbkdf2_block(std::string_view password,
                                                    std::string_view salt,
                                                    int iterations) {
  std::string first;
  first.reserve(salt.size() + 4U);
  first.append(salt);
  first.push_back('\0');
  first.push_back('\0');
  first.push_back('\0');
  first.push_back('\1');

  foundation::Sha256Digest u = foundation::hmac_sha256(password, first);
  std::array<std::uint8_t, kDigestBytes> derived = u.bytes;
  for (int round = 1; round < iterations; ++round) {
    const std::string_view previous(
        reinterpret_cast<const char*>(u.bytes.data()), u.bytes.size());
    u = foundation::hmac_sha256(password, previous);
    for (std::size_t i = 0; i < derived.size(); ++i) derived[i] ^= u.bytes[i];
  }
  return derived;
}

struct PermissionName {
  const char* name;
  Permission permission;
};

constexpr PermissionName kPermissionNames[] = {
    {"view", Permission::kView},
    {"configure", Permission::kConfigure},
    {"connect", Permission::kConnect},
    {"send", Permission::kSend},
    {"transfer", Permission::kTransfer},
    {"peer", Permission::kPeer},
    {"http", Permission::kHttp},
    {"audit", Permission::kAudit},
    {"admin", Permission::kAdmin},
};

std::vector<std::string> split_list(std::string_view text, char separator) {
  std::vector<std::string> parts;
  std::size_t start = 0;
  while (start <= text.size()) {
    const std::size_t end = text.find(separator, start);
    const std::size_t stop = end == std::string_view::npos ? text.size() : end;
    std::string part = foundation::trim(text.substr(start, stop - start));
    if (!part.empty()) parts.push_back(std::move(part));
    if (end == std::string_view::npos) break;
    start = end + 1U;
  }
  return parts;
}

}  // namespace

foundation::Flags<Permission> permissions_from_string(std::string_view text) {
  foundation::Flags<Permission> result;
  for (const std::string& part : split_list(text, ',')) {
    if (part == "all") {
      result |= Permission::kAll;
      continue;
    }
    if (part == "none") continue;
    for (const PermissionName& entry : kPermissionNames) {
      if (part == entry.name) {
        result |= entry.permission;
        break;
      }
    }
  }
  return result;
}

std::string permissions_to_string(foundation::Flags<Permission> permissions) {
  std::string out;
  for (const PermissionName& entry : kPermissionNames) {
    if (!permissions.contains(entry.permission)) continue;
    if (!out.empty()) out += ", ";
    out += entry.name;
  }
  return out;
}

std::vector<std::string> builtin_roles() { return {"viewer", "operator", "admin"}; }

foundation::Flags<Permission> role_permissions(std::string_view role) {
  const std::string normalized = foundation::trim(role);
  if (normalized == "viewer") return Permission::kView;
  if (normalized == "operator") {
    return Permission::kView | Permission::kConnect | Permission::kSend |
           Permission::kTransfer | Permission::kPeer | Permission::kHttp;
  }
  if (normalized == "admin") return Permission::kAll;
  // A custom role is a comma-separated permission list; unknown names are
  // ignored by permissions_from_string, so a typo cannot grant access.
  return permissions_from_string(normalized);
}

foundation::Result<std::string> hash_password(std::string_view password,
                                               int iterations) {
  if (iterations < 1 || iterations > kMaxPbkdf2Iterations) {
    return invalid(__func__, "PBKDF2 迭代次数超出范围");
  }
  foundation::Result<std::vector<std::uint8_t>> salt =
      foundation::secure_random_bytes(kSaltBytes);
  if (!salt) return foundation::Result<std::string>(salt.error());
  const std::vector<std::uint8_t>& bytes = salt.value();
  const std::string_view salt_view(reinterpret_cast<const char*>(bytes.data()),
                                   bytes.size());
  const auto digest = pbkdf2_block(password, salt_view, iterations);
  std::string encoded(kHashPrefix);
  encoded += std::to_string(iterations);
  encoded += '$';
  encoded += foundation::hex_bytes(bytes.data(), bytes.size());
  encoded += '$';
  encoded += foundation::hex_bytes(digest.data(), digest.size());
  return encoded;
}

bool verify_password(std::string_view password, std::string_view encoded) {
  if (encoded.rfind(kHashPrefix, 0U) != 0U) return false;
  const std::string_view rest = encoded.substr(kHashPrefix.size());
  const std::size_t first = rest.find('$');
  if (first == std::string_view::npos) return false;
  const std::size_t second = rest.find('$', first + 1U);
  if (second == std::string_view::npos) return false;
  const auto iterations = parse_positive_int(rest.substr(0U, first));
  if (!iterations) return false;
  const auto salt = hex_decode(rest.substr(first + 1U, second - first - 1U));
  const std::string_view digest_hex = rest.substr(second + 1U);
  const auto digest = hex_decode(digest_hex);
  // Salts produced here are 16 bytes, but accept other lengths when verifying
  // a hash supplied by a caller (test vectors, migrated user files). Only an
  // empty or absurdly long value is malformed.
  if (!salt || salt->empty() || salt->size() > 128U) return false;
  if (!digest || digest->size() != kDigestBytes) return false;

  const std::string_view salt_view(
      reinterpret_cast<const char*>(salt->data()), salt->size());
  const auto expected = pbkdf2_block(password, salt_view, *iterations);
  char expected_hex[kDigestBytes * 2U];
  std::size_t position = 0;
  constexpr char kDigits[] = "0123456789abcdef";
  for (const std::uint8_t byte : expected) {
    expected_hex[position++] = kDigits[byte >> 4U];
    expected_hex[position++] = kDigits[byte & 0xFU];
  }
  // Compare lower-case forms so a hand-edited upper-case hash still works.
  std::string presented_lower;
  presented_lower.reserve(digest_hex.size());
  for (const char ch : digest_hex) {
    presented_lower.push_back(static_cast<char>(
        std::tolower(static_cast<unsigned char>(ch))));
  }
  return foundation::constant_time_equal(
      std::string_view(expected_hex, sizeof(expected_hex)), presented_lower);
}

bool AuthStore::valid_name(std::string_view name) {
  if (name.empty() || name.size() > 64U) return false;
  if (name.front() == '-' || name.back() == '-') return false;
  for (const char ch : name) {
    const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                    (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
                    ch == '.';
    if (!ok) return false;
  }
  return true;
}

struct AuthStore::Impl {
  explicit Impl(AuthStoreConfig value) : config(std::move(value)) {}

  AuthStoreConfig config;
  mutable std::mutex mutex;
  std::vector<AuthUser> users;

  std::size_t index_of(std::string_view name) const {
    for (std::size_t i = 0; i < users.size(); ++i) {
      if (users[i].name == name) return i;
    }
    return users.size();
  }
};

AuthStore::AuthStore(AuthStoreConfig config)
    : impl_(std::make_unique<Impl>(std::move(config))) {}

AuthStore::~AuthStore() = default;

foundation::Result<void> AuthStore::load() {
  if (impl_->config.users_path.empty()) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->users.clear();
    return {};
  }
  foundation::Result<foundation::Config> loaded =
      foundation::Config::load(impl_->config.users_path);
  if (!loaded) {
    if (loaded.error().is(foundation::ErrorCode::kNotFound)) {
      std::lock_guard<std::mutex> lock(impl_->mutex);
      impl_->users.clear();
      return {};
    }
    return foundation::Result<void>(
        with_context("AuthStore::load", loaded.error()));
  }
  const foundation::Config& config = loaded.value();
  std::vector<AuthUser> parsed;
  for (const std::string& name : split_list(config.get("users", ""), ',')) {
    if (!valid_name(name)) continue;
    AuthUser user;
    user.name = name;
    user.role = config.get("user." + name + ".role", "viewer");
    const auto enabled = config.get_bool("user." + name + ".enabled");
    user.enabled = enabled ? enabled.value() : true;
    user.password_hash = config.get("user." + name + ".hash", "");
    if (user.password_hash.empty()) continue;
    parsed.push_back(std::move(user));
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->users = std::move(parsed);
  return {};
}

foundation::Result<void> AuthStore::save() const {
  if (impl_->config.users_path.empty()) return {};
  foundation::Config config;
  config.set("schema", "apparch-users-v1");
  std::lock_guard<std::mutex> lock(impl_->mutex);
  std::string names;
  for (const AuthUser& user : impl_->users) {
    if (!names.empty()) names += ',';
    names += user.name;
    config.set("user." + user.name + ".role", user.role);
    config.set("user." + user.name + ".enabled", user.enabled ? "1" : "0");
    config.set("user." + user.name + ".hash", user.password_hash);
  }
  config.set("users", names);
  const foundation::Result<void> saved = config.save(impl_->config.users_path);
  if (!saved) {
    return foundation::Result<void>(
        with_context("AuthStore::save", saved.error()));
  }
  return {};
}

foundation::Result<void> AuthStore::add_user(std::string name,
                                              std::string_view password,
                                              std::string role) {
  if (!valid_name(name)) {
    return foundation::Result<void>(invalid(__func__, "用户名不合法: " + name));
  }
  if (password.empty()) {
    return foundation::Result<void>(invalid(__func__, "密码不能为空"));
  }
  foundation::Result<std::string> hash =
      hash_password(password, impl_->config.pbkdf2_iterations);
  if (!hash) return foundation::Result<void>(hash.error());
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (impl_->index_of(name) != impl_->users.size()) {
    return foundation::Result<void>(invalid(__func__, "用户已存在: " + name));
  }
  AuthUser user;
  user.name = std::move(name);
  user.role = std::move(role);
  user.password_hash = std::move(hash).take();
  impl_->users.push_back(std::move(user));
  return {};
}

foundation::Result<void> AuthStore::remove_user(std::string_view name) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const std::size_t index = impl_->index_of(name);
  if (index == impl_->users.size()) {
    return foundation::Result<void>(
        not_found(__func__, "用户不存在: " + std::string(name)));
  }
  impl_->users.erase(impl_->users.begin() + static_cast<std::ptrdiff_t>(index));
  return {};
}

foundation::Result<void> AuthStore::set_role(std::string_view name,
                                              std::string role) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const std::size_t index = impl_->index_of(name);
  if (index == impl_->users.size()) {
    return foundation::Result<void>(
        not_found(__func__, "用户不存在: " + std::string(name)));
  }
  impl_->users[index].role = std::move(role);
  return {};
}

foundation::Result<void> AuthStore::set_enabled(std::string_view name,
                                                 bool enabled) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const std::size_t index = impl_->index_of(name);
  if (index == impl_->users.size()) {
    return foundation::Result<void>(
        not_found(__func__, "用户不存在: " + std::string(name)));
  }
  impl_->users[index].enabled = enabled;
  return {};
}

foundation::Result<void> AuthStore::set_password(std::string_view name,
                                                  std::string_view password) {
  if (password.empty()) {
    return foundation::Result<void>(invalid(__func__, "密码不能为空"));
  }
  foundation::Result<std::string> hash =
      hash_password(password, impl_->config.pbkdf2_iterations);
  if (!hash) return foundation::Result<void>(hash.error());
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const std::size_t index = impl_->index_of(name);
  if (index == impl_->users.size()) {
    return foundation::Result<void>(
        not_found(__func__, "用户不存在: " + std::string(name)));
  }
  impl_->users[index].password_hash = std::move(hash).take();
  return {};
}

std::optional<AuthUser> AuthStore::find(std::string_view name) const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const std::size_t index = impl_->index_of(name);
  if (index == impl_->users.size()) return std::nullopt;
  return impl_->users[index];
}

std::vector<AuthUser> AuthStore::users() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->users;
}

bool AuthStore::verify(std::string_view name, std::string_view password) const {
  const auto user = find(name);
  return user && user->enabled &&
         verify_password(password, user->password_hash);
}

foundation::Flags<Permission> AuthStore::permissions(
    std::string_view name) const {
  const auto user = find(name);
  if (!user || !user->enabled) return {};
  return role_permissions(user->role);
}

bool AuthStore::empty() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->users.empty();
}

struct SessionManager::Impl {
  struct Session {
    std::string user;
    std::int64_t expires_ms = 0;
  };
  explicit Impl(std::int64_t ttl) : ttl_seconds(ttl) {}

  std::int64_t ttl_seconds;
  mutable std::mutex mutex;
  std::map<std::string, Session> sessions;

  void purge() {
    const std::int64_t now = foundation::unix_millis();
    for (auto it = sessions.begin(); it != sessions.end();) {
      it = it->second.expires_ms <= now ? sessions.erase(it) : std::next(it);
    }
  }
};

SessionManager::SessionManager(std::int64_t ttl_seconds)
    : impl_(std::make_unique<Impl>(ttl_seconds)) {}

SessionManager::~SessionManager() = default;

foundation::Result<std::string> SessionManager::create(std::string user) {
  foundation::Result<std::string> token =
      foundation::secure_random_hex(kSessionTokenBytes);
  if (!token) {
    return foundation::Result<std::string>(
        with_context("SessionManager::create", token.error()));
  }
  std::string value = std::move(token).take();
  const std::int64_t now = foundation::unix_millis();
  Impl::Session session;
  session.user = std::move(user);
  session.expires_ms = now + impl_->ttl_seconds * 1000;
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->purge();
  impl_->sessions[value] = std::move(session);
  return value;
}

std::optional<std::string> SessionManager::authenticate(
    std::string_view token) const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const auto it = impl_->sessions.find(std::string(token));
  if (it == impl_->sessions.end()) return std::nullopt;
  if (it->second.expires_ms <= foundation::unix_millis()) {
    impl_->sessions.erase(it);
    return std::nullopt;
  }
  return it->second.user;
}

bool SessionManager::revoke(std::string_view token) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->sessions.erase(std::string(token)) != 0U;
}

std::size_t SessionManager::size() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->purge();
  return impl_->sessions.size();
}

void SessionManager::set_ttl_seconds(std::int64_t seconds) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->ttl_seconds = seconds;
}

std::int64_t SessionManager::ttl_seconds() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->ttl_seconds;
}

std::vector<PersistedSession> SessionManager::export_sessions() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->purge();
  std::vector<PersistedSession> out;
  out.reserve(impl_->sessions.size());
  for (const auto& entry : impl_->sessions) {
    out.push_back(
        PersistedSession{entry.first, entry.second.user, entry.second.expires_ms});
  }
  return out;
}

void SessionManager::import_sessions(
    const std::vector<PersistedSession>& sessions) {
  const std::int64_t now = foundation::unix_millis();
  std::lock_guard<std::mutex> lock(impl_->mutex);
  for (const PersistedSession& session : sessions) {
    if (session.token.empty() || session.user.empty() ||
        session.expires_at_ms <= now) {
      continue;
    }
    auto inserted = impl_->sessions.emplace(
        session.token, Impl::Session{session.user, session.expires_at_ms});
    if (!inserted.second && inserted.first->second.expires_ms <
                                session.expires_at_ms) {
      inserted.first->second = Impl::Session{session.user,
                                             session.expires_at_ms};
    }
  }
}

AuditLog::AuditLog(std::size_t capacity, foundation::LoggerPtr logger)
    : capacity_(capacity == 0U ? 1U : capacity), logger_(std::move(logger)) {}

AuditLog::~AuditLog() = default;

void AuditLog::record(std::string user, std::string action, std::string target,
                      bool allowed, std::string detail) {
  AuditEntry entry;
  entry.time_ms = foundation::unix_millis();
  entry.user = user;
  entry.action = action;
  entry.target = target;
  entry.allowed = allowed;
  entry.detail = detail;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    entries_.push_back(std::move(entry));
    while (entries_.size() > capacity_) {
      entries_.erase(entries_.begin());
    }
  }
  if (logger_) {
    std::string line = "审计：用户 " + user + " " + action + " " + target +
                       (allowed ? " 允许" : " 拒绝");
    if (!detail.empty()) line += "（" + detail + "）";
    if (allowed) {
      logger_->info(line);
    } else {
      logger_->warn(line);
    }
  }
}

std::vector<AuditEntry> AuditLog::entries(std::size_t limit) const {
  std::lock_guard<std::mutex> lock(mutex_);
  if (limit == 0U || limit >= entries_.size()) return entries_;
  return std::vector<AuditEntry>(entries_.end() - static_cast<std::ptrdiff_t>(limit),
                                 entries_.end());
}

void AuditLog::clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  entries_.clear();
}

}  // namespace apparch::application
