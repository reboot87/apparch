#include "application/net_console.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "domain/net/backoff.hpp"
#include "domain/net/fragment.hpp"
#include "domain/net/frame.hpp"
#include "domain/net/heartbeat.hpp"
#include "foundation/diagnostics/log_format.hpp"
#include "foundation/system/file.hpp"
#include "foundation/system/path.hpp"
#include "foundation/system/random.hpp"
#include "foundation/text/checksum.hpp"
#include "platform/http.hpp"
#include "platform/socket.hpp"
#include "platform/tls.hpp"

namespace apparch::application {
namespace {

using Clock = std::chrono::steady_clock;

// Monotonic milliseconds: only for timers and timeouts.
std::int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             Clock::now().time_since_epoch())
      .count();
}

// Wall-clock milliseconds: stamped into messages so two machines agree.
std::int64_t wall_ms() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(system_clock::now().time_since_epoch())
      .count();
}

// "HH:MM:SS.mmm" in local time. The log is a scrollback the user reads while
// testing, so local time is the only useful choice.
std::string clock_text() {
  using namespace std::chrono;
  const auto now = system_clock::now();
  const std::time_t seconds = system_clock::to_time_t(now);
  const auto millis = static_cast<int>(
      duration_cast<milliseconds>(now.time_since_epoch()).count() % 1000);
  std::tm local{};
#if defined(_WIN32)
  localtime_s(&local, &seconds);
#else
  localtime_r(&seconds, &local);
#endif
  char buffer[16];
  std::snprintf(buffer, sizeof(buffer), "%02d:%02d:%02d.%03d", local.tm_hour,
                local.tm_min, local.tm_sec, millis);
  return buffer;
}

// Log lines are single-line by construction: a chat message may carry newlines
// and a raw datagram may carry anything at all.
std::string one_line(std::string text) {
  for (char& c : text) {
    if (c == '\r' || c == '\n' || c == '\t') c = ' ';
  }
  return text;
}

constexpr std::size_t kMaxLogLines = 300;
constexpr int kConnectTimeoutMs = 3000;
// The console is always listening on at least one channel, so a peer that does
// not ask for one lands here.
constexpr const char* kDefaultChannel = "lobby";

std::string trim_copy(const std::string& text) {
  std::size_t begin = 0;
  std::size_t end = text.size();
  while (begin < end &&
         (text[begin] == ' ' || text[begin] == '\t' || text[begin] == '\r' ||
          text[begin] == '\n')) {
    ++begin;
  }
  while (end > begin && (text[end - 1] == ' ' || text[end - 1] == '\t' ||
                         text[end - 1] == '\r' || text[end - 1] == '\n')) {
    --end;
  }
  return text.substr(begin, end - begin);
}

std::string local_endpoint_text(const std::string& host, std::uint16_t port) {
  if (host.empty()) return ":" + std::to_string(port);
  return platform::describe_endpoint({host, port});
}

// A peer controls the offered name, so only its base name is used and control
// characters never reach the filesystem. A plain ".." becomes a safe fallback
// rather than a parent-directory reference.
std::string safe_file_name(std::string name) {
  for (char& c : name) {
    if (c == '\\') c = '/';
    if (static_cast<unsigned char>(c) < 0x20) c = '_';
  }
  const std::size_t slash = name.rfind('/');
  if (slash != std::string::npos) name.erase(0, slash + 1);
  if (name.empty() || name == "." || name == "..") return "download.bin";
  return name;
}

std::atomic<std::uint64_t> g_next_transfer_id{1};

std::string new_transfer_id() {
  return std::to_string(static_cast<std::uint64_t>(now_ms())) + "-" +
         std::to_string(g_next_transfer_id.fetch_add(1));
}
// One datagram must fit in a typical Ethernet MTU. The UDP transport does no
// fragmentation or reassembly, so a larger message is rejected up front with a
// clear error instead of being dropped silently by the network.
// Defaults moved to NetConsoleConfig in application/net_console.hpp.
// Requests are independent; one slow host must not queue every other UI
// action behind it. Three workers is enough for a diagnostic console.
constexpr int kHttpWorkers = 3;

// A queued command. std::function is not usable here because the commands own
// the listener/socket they hand to the I/O thread, and a unique_ptr makes the
// closure move-only. This is the smallest type erasure that keeps that.
class Task {
 public:
  Task() = default;

  template <typename F,
            typename = std::enable_if_t<
                !std::is_same_v<std::decay_t<F>, Task>>>
  Task(F&& callable)
      : impl_(std::make_unique<Model<std::decay_t<F>>>(std::forward<F>(callable))) {}

  Task(Task&&) noexcept = default;
  Task& operator=(Task&&) noexcept = default;
  Task(const Task&) = delete;
  Task& operator=(const Task&) = delete;

  void operator()() {
    if (impl_) impl_->call();
  }

  explicit operator bool() const noexcept { return impl_ != nullptr; }

 private:
  struct Base {
    virtual ~Base() = default;
    virtual void call() = 0;
  };

  template <typename F>
  struct Model final : Base {
    explicit Model(F callable) : fn(std::move(callable)) {}
    void call() override { fn(); }
    F fn;
  };

  std::unique_ptr<Base> impl_;
};

}  // namespace

const char* to_string(TransportKind kind) noexcept {
  switch (kind) {
    case TransportKind::kNone:       return "none";
    case TransportKind::kTcpServer:  return "tcp-server";
    case TransportKind::kTcpClient:  return "tcp-client";
    case TransportKind::kUdp:        return "udp";
    case TransportKind::kPipeServer: return "pipe-server";
    case TransportKind::kPipeClient: return "pipe-client";
  }
  return "none";
}

// ---------------------------------------------------------------------------
// Impl
//
// Ownership split, and it is the whole concurrency story:
//   * The I/O thread owns every socket, the peer list and the counters. It is
//     the only thread that mutates them.
//   * The HTTP thread owns nothing but its own job queue.
//   * The UI thread only queues commands and copies `cached_view`.
// `cached_view` is rebuilt by the I/O thread under `mutex`, so a UI read never
// touches a socket-owned field.
// ---------------------------------------------------------------------------

struct NetConsole::Impl {
  struct Peer {
    std::unique_ptr<platform::ByteChannel> channel;
    domain::FrameDecoder decoder;
    domain::HeartbeatMonitor heartbeat;
    std::string address;  // "127.0.0.1:5000" or "pipe:demo"
    std::string name;     // from kHello, empty until handshaked
    std::string room;     // channel this peer joined, set by kHello/kWelcome
    // Outbound frames wait here when the peer is not writable. The I/O thread
    // never blocks on a slow consumer: it only flushes on a writability event.
    std::deque<std::vector<std::uint8_t>> outbound;
    std::size_t outbound_offset = 0;
    std::size_t outbound_bytes = 0;
    platform::IoReactor::Token token = 0;
    bool watching_write = false;
    std::uint64_t frames_in = 0;
    std::uint64_t frames_out = 0;
    bool handshaked = false;
    bool dead = false;
    // Token authentication state, all owned by the I/O thread.
    std::string server_challenge;
    std::string client_challenge;
    int auth_failures = 0;
    std::int64_t auth_lock_until_ms = 0;
  };

  struct HttpJob {
    std::string method;
    std::string url;
    std::string body;
  };

  struct FileTransfer {
    std::string id;
    std::string name;
    std::string peer;  // internal key: peer address + "/" + id
    std::uint64_t size = 0;
    std::uint64_t done = 0;
    std::string sha256;
    std::string state;
    bool outbound = false;
    std::string bytes;  // outbound payload only
    // Inbound transfers stream to a `.part` file and hash incrementally.
    std::ofstream output;
    foundation::Sha256Stream hash;
    std::filesystem::path temp_path;
    std::filesystem::path final_path;
  };

  struct FileJob {
    std::string path;
    std::string name;
    std::size_t peer_index = NetConsole::kAllPeers;
  };

  struct UdpPending {
    platform::Endpoint endpoint;
    std::vector<std::string> datagrams;
    std::int64_t next_send_ms = 0;
    int attempts = 1;
  };

  foundation::LoggerPtr logger;
  // I/O-thread owned; configure() queues updates so no lock is needed here.
  NetConsoleConfig config;

  // --- shared -------------------------------------------------------------
  mutable std::mutex mutex;
  std::condition_variable wakeup;
  bool stop_flag = false;
  std::vector<Task> commands;
  ViewHandler handler;
  NetView cached_view;
  bool dirty = true;
  std::int64_t last_publish_ms = 0;
  std::string last_error;
  std::string display_name = "console";
  // Channels this console joined. Always non-empty; guarded by `mutex`
  // because the view thread can replace the list at any time.
  std::vector<std::string> display_channels{"lobby"};
  // Shared secret. Guarded by `mutex` because the view thread can update it
  // while the I/O thread is composing handshakes.
  std::string access_token;
  // Guarded by `mutex`: the view thread can change it while a transfer lands.
  std::string download_directory = "incoming";
  std::atomic<TransportKind> kind{TransportKind::kNone};

  // --- I/O thread owned ---------------------------------------------------
  std::thread io_thread;
  std::unique_ptr<platform::TcpListener> tcp_listener;
  std::unique_ptr<platform::PipeServer> pipe_server;
  std::unique_ptr<platform::UdpSocket> udp_socket;
  // Only one outbound connect is in flight. It is driven by the reactor, so a
  // black-holed host never blocks the thread serving existing peers.
  std::unique_ptr<platform::AsyncTcpConnect> pending_connect;
  platform::IoReactor::Token pending_connect_token = 0;
  bool connecting = false;
  std::int64_t last_connect_poll_ms = 0;
  int accept_failures = 0;
  std::int64_t next_accept_ms = 0;
  std::vector<std::unique_ptr<Peer>> peers;
  std::unique_ptr<platform::IoReactor> reactor = [] {
    auto created = platform::IoReactor::create();
    return created ? std::move(created).take() : nullptr;
  }();
  platform::IoReactor::Token listener_token = 0;
  platform::IoReactor::Token udp_token = 0;
  domain::Backoff backoff;
  std::mt19937 rng{std::random_device{}()};
  std::int64_t next_attempt_ms = 0;
  bool client_mode = false;
  bool pipe_client_mode = false;
  bool reconnecting = false;
  std::string target_host;
  std::uint16_t target_port = 0;
  std::string target_pipe;
  // Per-listener local addresses, so a combined console can show each one.
  // `local_text` is the aggregated value for views that show a single address;
  // it is the TCP listener when there is one, else pipe, else UDP.
  std::string tcp_local_text;
  std::string pipe_local_text;
  std::string udp_local_text;
  std::string local_text;
  std::uint64_t bytes_in = 0;
  std::uint64_t bytes_out = 0;
  std::uint64_t frames_in = 0;
  std::uint64_t frames_out = 0;
  bool has_udp_peer = false;
  // Replay cache for the current UDP proof window. Bounded by the number of
  // datagrams observed in `udp_replay_window_ms`.
  std::deque<std::pair<std::int64_t, std::string>> udp_seen_proofs;
  platform::Endpoint udp_peer{};
  // Reassembles protocol messages split across several datagrams.
  domain::FragmentReassembler udp_reassembler;
  // Stop-and-wait ARQ state. Pending entries own the exact datagrams that were
  // sent, so a retry is byte-identical and joins the same fragment group.
  std::map<std::uint64_t, UdpPending> udp_pending;
  std::uint64_t next_udp_id = 1;
  std::uint64_t udp_retransmits = 0;
  // Recently delivered reliable ids, bounded by the replay window.
  std::deque<std::pair<std::int64_t, std::uint64_t>> udp_seen_ids;
  std::deque<NetLogLine> log_lines;
  std::uint64_t next_log_seq = 1;
  std::vector<std::unique_ptr<FileTransfer>> transfers;

  // --- HTTP thread owned --------------------------------------------------
  std::vector<std::thread> http_threads;
  std::mutex http_mutex;  // guards http_jobs only
  std::condition_variable http_cv;
  std::deque<HttpJob> http_jobs;
  bool http_stop = false;
  // The two fields below are read by the I/O thread while building the view and
  // written by the HTTP thread. They get their own lock, and no code ever holds
  // it together with `mutex`, so there is no lock ordering to get wrong.
  mutable std::mutex http_state_mutex;
  int http_inflight = 0;
  std::string http_status_text;

  // --- file worker --------------------------------------------------------
  // Reading and hashing a large file must not stall the I/O thread. The
  // worker only produces bytes; all protocol state stays on the I/O thread.
  std::thread file_thread;
  std::mutex file_mutex;
  std::condition_variable file_cv;
  std::deque<FileJob> file_jobs;
  bool file_stop = false;

  explicit Impl(foundation::LoggerPtr log) : logger(std::move(log)) {
    auto base = foundation::executable_dir();
    if (base) download_directory = (base.value() / "incoming").string();
  }

  // ---- shared helpers ----------------------------------------------------

  void log_line(LogKind line_kind, std::string text) {
    {
      std::lock_guard<std::mutex> lock(mutex);
      NetLogLine line;
      line.seq = next_log_seq++;
      line.time_text = clock_text();
      line.kind = line_kind;
      line.text = text;
      log_lines.push_back(std::move(line));
      while (log_lines.size() > kMaxLogLines) log_lines.pop_front();
      dirty = true;
    }
    if (logger) {
      logger->info(APPARCH_HERE, "net {}: {}", to_string(kind.load()), text);
    }
  }

  void set_error(std::string text) {
    std::lock_guard<std::mutex> lock(mutex);
    last_error = std::move(text);
    dirty = true;
  }

  void post(Task command) {
    {
      std::lock_guard<std::mutex> lock(mutex);
      commands.push_back(std::move(command));
      dirty = true;
    }
    wakeup.notify_one();
  }

  // ---- view --------------------------------------------------------------

  // Called on the I/O thread only. `publish()` already holds `mutex` when it
  // builds the view, and `std::mutex` is not recursive, so this function must
  // never lock it again; every field it reads is I/O-thread state.
  NetView build_view() const {
    NetView view;
    view.transport = kind.load();
    view.name = display_name;
    view.channels = display_channels;
    view.channel_text = join_channels(view.channels);
    view.local_text = !tcp_local_text.empty()   ? tcp_local_text
                      : !pipe_local_text.empty() ? pipe_local_text
                                                 : udp_local_text;
    view.bytes_in = bytes_in;
    view.bytes_out = bytes_out;
    view.frames_in = frames_in;
    view.frames_out = frames_out;
    view.udp_pending = udp_pending.size();
    view.udp_retransmits = udp_retransmits;
    view.error = last_error;
    {
      std::lock_guard<std::mutex> http_lock(http_state_mutex);
      view.http_busy = http_inflight > 0;
      view.http_status_text = http_status_text;
    }
    view.listening = (tcp_listener != nullptr) || (pipe_server != nullptr) ||
                     (udp_socket != nullptr);
    view.reconnecting = reconnecting;

    for (const auto& peer : peers) {
      NetPeerInfo info;
      info.peer = peer->name.empty() ? peer->address
                                     : peer->name + "@" + peer->address;
      info.name = peer->name;
      info.channel = peer->room;
      info.frames_in = peer->frames_in;
      info.frames_out = peer->frames_out;
      info.handshaked = peer->handshaked;
      view.peers.push_back(std::move(info));
    }
    for (const auto& transfer : transfers) {
      NetTransferInfo info;
      info.id = transfer->id;
      info.name = transfer->name;
      info.peer = transfer->peer.substr(0, transfer->peer.rfind('/'));
      info.size = transfer->size;
      info.done = transfer->done;
      info.outbound = transfer->outbound;
      info.state = transfer->state;
      view.transfers.push_back(std::move(info));
    }
    view.connected = !peers.empty();

    if (!peers.empty()) {
      const std::int64_t rtt = peers.front()->heartbeat.last_rtt_ms();
      view.rtt_text = rtt >= 0 ? (std::to_string(rtt) + " ms") : "--";
    } else {
      view.rtt_text = "--";
    }

    switch (view.transport) {
      case TransportKind::kNone:
        view.status_text = "未连接";
        break;
      case TransportKind::kTcpServer:
      case TransportKind::kPipeServer:
      case TransportKind::kUdp: {
        // Server transports can run together, so the status line lists every
        // listener that is currently up instead of one.
        std::string text;
        if (tcp_listener) text += "监听中 " + tcp_local_text;
        if (pipe_server) {
          if (!text.empty()) text += " · ";
          text += "管道服务 " + pipe_local_text;
        }
        if (udp_socket) {
          if (!text.empty()) text += " · ";
          text += "UDP " + udp_local_text;
          if (!udp_pending.empty()) {
            text += " 待确认 " + std::to_string(udp_pending.size());
          }
        }
        view.status_text = text.empty() ? "已停止" : text;
        break;
      }
      case TransportKind::kTcpClient:
        if (!peers.empty()) {
          view.status_text = "已连接 " + peers.front()->address;
        } else if (reconnecting) {
          view.status_text =
              "重连中 第 " + std::to_string(backoff.attempts()) + " 次";
        } else {
          view.status_text =
              "连接中 " + target_host + ":" + std::to_string(target_port);
        }
        break;
      case TransportKind::kPipeClient:
        if (!peers.empty()) {
          view.status_text = "已连接 " + peers.front()->address;
        } else if (reconnecting) {
          view.status_text =
              "重连中 第 " + std::to_string(backoff.attempts()) + " 次";
        } else {
          view.status_text = "连接中 pipe:" + target_pipe;
        }
        break;
    }

    if ((view.transport == TransportKind::kTcpServer ||
         view.transport == TransportKind::kPipeServer ||
         view.transport == TransportKind::kUdp) &&
        !peers.empty()) {
      std::string members;
      int shown = 0;
      for (const auto& peer : peers) {
        if (!peer->handshaked) continue;
        if (!members.empty()) members += ", ";
        members += peer->name;
        if (++shown == 5) {
          if (peers.size() > 5) members += ", ...";
          break;
        }
      }
      if (!members.empty()) view.status_text += "  成员 " + members;
    }

    view.log.assign(log_lines.begin(), log_lines.end());
    return view;
  }

  NetView snapshot() const {
    std::lock_guard<std::mutex> lock(mutex);
    return cached_view;
  }

  // I/O thread only. Rebuilds `cached_view` when something changed and hands a
  // copy to the view handler outside the lock, so the handler may call back
  // into the console without deadlocking.
  void publish(bool force = false) {
    NetView copy;
    ViewHandler callback;
    {
      std::lock_guard<std::mutex> lock(mutex);
      if (!dirty) return;
      const std::int64_t now = now_ms();
      if (!force && now - last_publish_ms < 60) return;
      last_publish_ms = now;
      dirty = false;
      cached_view = build_view();
      copy = cached_view;
      callback = handler;
    }
    if (callback) callback(copy);
  }

  // ---- peer management (I/O thread) --------------------------------------

  domain::HeartbeatPolicy heartbeat_policy() const {
    domain::HeartbeatPolicy policy;
    policy.interval_ms = config.heartbeat_interval_ms;
    policy.missed_limit = config.heartbeat_missed_limit;
    return policy;
  }

  std::string configured_token() const {
    std::lock_guard<std::mutex> lock(mutex);
    return access_token;
  }

  // ---- channels -----------------------------------------------------------
  // Guarded by `mutex`. The list is normalised on write (trimmed, no empty
  // entries, no duplicates) and never empty.

  static std::string join_channels(const std::vector<std::string>& channels) {
    std::string text;
    for (const std::string& channel : channels) {
      if (!text.empty()) text += ", ";
      text += channel;
    }
    return text;
  }

  std::vector<std::string> channels() const {
    std::lock_guard<std::mutex> lock(mutex);
    return display_channels;
  }

  // First channel, used where the protocol carries exactly one: the hello a
  // client sends and the hello a server records for a peer.
  std::string primary_channel() const {
    std::lock_guard<std::mutex> lock(mutex);
    return display_channels.front();
  }

  std::string channel_text() const {
    std::lock_guard<std::mutex> lock(mutex);
    return join_channels(display_channels);
  }

  // A peer counts as a member of the local channels when its room matches any
  // of them. Servers keep one room per peer, so a client joining several
  // channels is represented by one room; matching is what keeps both sides
  // consistent.
  static bool room_matches(const std::vector<std::string>& channels,
                           const std::string& room) {
    return std::any_of(channels.begin(), channels.end(),
                       [&room](const std::string& channel) {
                         return channel == room;
                       });
  }

  bool peer_in_local_channels(const Peer& peer) const {
    if (peer.room.empty()) return true;
    const std::vector<std::string> local = channels();
    return room_matches(local, peer.room);
  }

  domain::Message make_message(domain::MessageKind message_kind) const {
    domain::Message message;
    message.kind = message_kind;
    message.name = display_name;
    message.channel = primary_channel();
    message.stamp_ms = wall_ms();
    // The shared secret is never sent verbatim. Handshake messages carry
    // random challenges plus HMAC responses instead; see handle_message().
    return message;
  }

  std::string auth_mac(std::string_view context, std::string_view first,
                       std::string_view second = {}) const {
    const std::string token = configured_token();
    std::string material(context);
    material += first;
    material += '|';
    material += second;
    return foundation::hmac_sha256_hex(token, material);
  }

  std::string udp_proof(std::int64_t stamp_ms,
                        const std::string& text) const {
    return auth_mac("udp|", std::to_string(stamp_ms), text);
  }

  bool send_udp_datagrams(const platform::Endpoint& endpoint,
                          const std::vector<std::string>& datagrams) {
    bool any = false;
    for (const std::string& datagram : datagrams) {
      auto sent = udp_socket->send_to(endpoint, datagram.data(), datagram.size());
      if (!sent) {
        log_line(LogKind::kError, "UDP 发送失败：" + sent.error().message);
        break;
      }
      bytes_out += sent.value();
      ++frames_out;
      any = true;
    }
    return any;
  }

  // Sends one protocol message, splitting it across datagrams when needed.
  bool send_udp_message(const platform::Endpoint& endpoint,
                        const std::string& wire) {
    const auto datagrams =
        domain::fragment_datagram(wire, config.max_datagram_bytes);
    if (datagrams.empty()) {
      log_line(LogKind::kError, "UDP 消息无法在 " +
                                    std::to_string(config.max_datagram_bytes) +
                                    " B 上限内分片");
      return false;
    }
    return send_udp_datagrams(endpoint, datagrams);
  }

  // Assigns an id, sends the first copy and remembers the datagrams for ARQ.
  bool send_udp_reliable(const platform::Endpoint& endpoint,
                         domain::Message message) {
    if (!config.udp_reliable) {
      return send_udp_message(endpoint, domain::encode_message(message));
    }
    message.message_id = next_udp_id++;
    if (next_udp_id == 0) next_udp_id = 1;
    const std::string wire = domain::encode_message(message);
    auto datagrams = domain::fragment_datagram(wire, config.max_datagram_bytes);
    if (datagrams.empty()) {
      log_line(LogKind::kError, "UDP 消息无法在 " +
                                    std::to_string(config.max_datagram_bytes) +
                                    " B 上限内分片");
      return false;
    }
    if (!send_udp_datagrams(endpoint, datagrams)) return false;
    UdpPending pending;
    pending.endpoint = endpoint;
    pending.datagrams = std::move(datagrams);
    pending.next_send_ms = now_ms() + config.udp_retransmit_ms;
    udp_pending.emplace(message.message_id, std::move(pending));
    dirty = true;
    return true;
  }

  void send_udp_ack(const platform::Endpoint& endpoint, std::uint64_t id) {
    domain::Message ack = make_message(domain::MessageKind::kUdpAck);
    ack.message_id = id;
    if (config.udp_require_token) {
      if (configured_token().empty()) return;
      ack.stamp_ms = wall_ms();
      ack.response = udp_proof(ack.stamp_ms, ack.text);
    }
    (void)send_udp_message(endpoint, domain::encode_message(ack));
  }

  bool udp_seen(std::uint64_t id, std::int64_t now) {
    const std::int64_t cutoff = now - config.udp_replay_window_ms;
    while (!udp_seen_ids.empty() && udp_seen_ids.front().first < cutoff) {
      udp_seen_ids.pop_front();
    }
    for (const auto& seen : udp_seen_ids) {
      if (seen.second == id) return true;
    }
    udp_seen_ids.emplace_back(now, id);
    if (udp_seen_ids.size() > 1024U) udp_seen_ids.pop_front();
    return false;
  }

  void retry_udp(std::int64_t now) {
    if (!config.udp_reliable) return;
    for (auto it = udp_pending.begin(); it != udp_pending.end();) {
      UdpPending& pending = it->second;
      if (now < pending.next_send_ms) {
        ++it;
        continue;
      }
      if (pending.attempts >= std::max(1, config.udp_max_attempts)) {
        log_line(LogKind::kError,
                 "UDP 消息 " + std::to_string(it->first) + " 超过最大重传次数");
        it = udp_pending.erase(it);
        dirty = true;
        continue;
      }
      ++pending.attempts;
      ++udp_retransmits;
      if (!send_udp_datagrams(pending.endpoint, pending.datagrams)) {
        it = udp_pending.erase(it);
        dirty = true;
        continue;
      }
      log_line(LogKind::kInfo,
               "UDP 重传 " + std::to_string(it->first) + " 第 " +
                   std::to_string(pending.attempts) + " 次");
      pending.next_send_ms = now + config.udp_retransmit_ms;
      dirty = true;
      ++it;
    }
  }

  bool auth_locked(Peer& peer, std::int64_t now) const {
    return peer.auth_lock_until_ms > now;
  }

  bool record_auth_failure(Peer& peer, const std::string& reason,
                           std::int64_t now) {
    log_line(LogKind::kError, one_line(peer.address) + " " + reason);
    ++peer.auth_failures;
    if (peer.auth_failures >= std::max(1, config.auth_failures_limit)) {
      peer.auth_lock_until_ms = now + config.auth_lock_ms;
      peer.auth_failures = 0;
      peer.dead = true;
      log_line(LogKind::kError, one_line(peer.address) +
                                    " 认证失败次数过多，暂时拒绝");
      return false;
    }
    return true;
  }

  // Sends as much as the socket accepts right now. When the peer is slow the
  // remainder stays queued and writability is watched until it drains.
  bool flush_peer(Peer& peer) {
    while (!peer.outbound.empty()) {
      const std::vector<std::uint8_t>& front = peer.outbound.front();
      const std::uint8_t* bytes = front.data() + peer.outbound_offset;
      const std::size_t remaining = front.size() - peer.outbound_offset;
      const platform::IoResult result = peer.channel->try_send(bytes, remaining);
      if (result.status == platform::IoStatus::kOk && result.bytes > 0) {
        bytes_out += result.bytes;
        peer.outbound_offset += result.bytes;
        peer.outbound_bytes -= result.bytes;
        if (peer.outbound_offset == front.size()) {
          peer.outbound.pop_front();
          peer.outbound_offset = 0;
          ++peer.frames_out;
          ++frames_out;
        }
        continue;
      }
      if (result.status == platform::IoStatus::kTimeout) {
        if (!peer.watching_write && reactor && peer.token != 0) {
          reactor->watch_write(peer.token, true);
          peer.watching_write = true;
        }
        return true;  // queued, not failed
      }
      log_line(LogKind::kError, "发送失败：" + peer.address);
      return false;
    }
    if (peer.watching_write && reactor && peer.token != 0) {
      reactor->watch_write(peer.token, false);
      peer.watching_write = false;
    }
    return true;
  }

  bool send_message(Peer& peer, const domain::Message& message) {
    if (!peer.channel || peer.channel->closed()) return false;
    domain::FrameLimits limits;
    limits.max_frame_size = config.max_frame_bytes;
    auto framed = domain::try_encode_frame(domain::encode_message(message), limits);
    if (!framed) {
      log_line(LogKind::kError, "消息过大，无法发送：" +
                                    framed.error().message);
      return false;
    }
    if (peer.outbound_bytes + framed.value().size() >
        config.max_outbound_bytes) {
      log_line(LogKind::kError,
               peer.address + " 出站队列超过 " +
                   std::to_string(config.max_outbound_bytes) + " B，断开连接");
      peer.dead = true;
      return false;
    }
    peer.outbound_bytes += framed.value().size();
    peer.outbound.push_back(std::move(framed).take());
    return flush_peer(peer);
  }

  void add_peer(std::unique_ptr<platform::ByteChannel> channel) {
    if (!channel) return;
    if (config.require_tls) {
      platform::TlsOptions options;
      options.verify_peer = config.tls_verify_peer;
      options.server_name = config.tls_server_name.empty()
                                ? target_host
                                : config.tls_server_name;
      options.ca_file = config.tls_ca_file;
      options.cert_file = config.tls_cert_file;
      options.key_file = config.tls_key_file;
      options.certificate_pfx_file = config.tls_pfx_file;
      options.pfx_password = config.tls_pfx_password;
      options.pinned_certificate_sha256 =
          config.tls_pinned_certificate_sha256;
      options.pinned_public_key_sha256 = config.tls_pinned_public_key_sha256;
      options.crl_file = config.tls_crl_file;
      options.revocation_policy = config.tls_revocation_policy;
      auto wrapped =
          (client_mode || pipe_client_mode)
              ? platform::tls_wrap_client(std::move(channel), options)
              : platform::tls_wrap_server(std::move(channel), options);
      if (!wrapped) {
        log_line(LogKind::kError, "TLS 握手失败：" + wrapped.error().message);
        set_error(wrapped.error().message);
        return;
      }
      channel = std::move(wrapped).take();
    }
    if (peers.size() >= config.max_peers) {
      log_line(LogKind::kError,
               "拒绝连接：已达 " + std::to_string(config.max_peers) + " 个上限");
      channel->close();
      return;
    }
    auto peer = std::make_unique<Peer>();
    peer->address = channel->peer_text();
    peer->channel = std::move(channel);
    domain::FrameLimits limits;
    limits.max_frame_size = config.max_frame_bytes;
    peer->decoder = domain::FrameDecoder(limits);
    peer->heartbeat = domain::HeartbeatMonitor(heartbeat_policy());
    peer->heartbeat.start(now_ms());
    if (reactor) {
      auto watched = reactor->watch(*peer->channel);
      if (watched) {
        peer->token = watched.value();
      } else {
        log_line(LogKind::kError, "无法监听 " + peer->address + "：" +
                                      watched.error().message);
      }
    }
    log_line(LogKind::kInfo, "已连接 " + peer->address);

    Peer& reference = *peer;
    peers.push_back(std::move(peer));
    // Only the dialling side starts the handshake. A server waits for the
    // client's hello and answers with welcome; otherwise both sides greet and
    // each welcome overwrites the name the other just accepted.
    if (client_mode || pipe_client_mode) {
      send_message(reference, make_message(domain::MessageKind::kHello));
    }
  }

  void schedule_reconnect(std::int64_t now) {
    const double unit = std::uniform_real_distribution<double>(0.0, 1.0)(rng);
    const std::int64_t delay = backoff.next_delay_ms(unit);
    backoff.record_failure();
    next_attempt_ms = now + delay;
    reconnecting = true;
    log_line(LogKind::kInfo,
             "将在 " + std::to_string(delay) + " ms 后重试（第 " +
                 std::to_string(backoff.attempts()) + " 次）");
  }

  void connect_failed(const std::string& text, std::int64_t now) {
    log_line(LogKind::kError, "连接失败：" + text);
    set_error(text);
    schedule_reconnect(now);
    if (backoff.exhausted()) {
      log_line(LogKind::kError, "已达最大重试次数，放弃");
      client_mode = false;
      reconnecting = false;
      dirty = true;
    }
  }

  void clear_pending_connect() {
    if (reactor && pending_connect_token != 0) {
      reactor->unwatch(pending_connect_token);
    }
    pending_connect_token = 0;
    if (pending_connect) pending_connect->close();
    pending_connect.reset();
    connecting = false;
  }

  void handle_connect_step(std::int64_t now) {
    if (!pending_connect) return;
    platform::ConnectAttempt attempt = pending_connect->step();
    if (attempt.progress == platform::ConnectProgress::kPending) return;

    const bool connected =
        attempt.progress == platform::ConnectProgress::kConnected &&
        attempt.connection != nullptr;
    std::unique_ptr<platform::TcpConnection> connection;
    if (connected) connection = std::move(attempt.connection);
    clear_pending_connect();
    if (connected) {
      backoff.reset();
      add_peer(std::move(connection));
    } else {
      connect_failed(attempt.error, now);
    }
  }

  // Starts one connect attempt. DNS resolution still happens here, but the
  // wait for a slow or unreachable peer is entirely reactor-driven.
  void start_connect(std::int64_t now) {
    reconnecting = false;
    last_connect_poll_ms = now;

    if (pipe_client_mode) {
      // Zero timeout: CreateFile either finds a waiting instance or fails
      // immediately, and the existing backoff drives the retry. Waiting here
      // would pin the I/O thread.
      auto pipe = platform::pipe_connect(target_pipe, 0);
      if (!pipe) {
        connect_failed(pipe.error().message, now);
        return;
      }
      backoff.reset();
      add_peer(std::move(pipe).take());
      return;
    }

    auto created = platform::AsyncTcpConnect::create();
    if (!created) {
      connect_failed(created.error().message, now);
      return;
    }
    auto connector = std::move(created).take();
    auto started = connector->start({target_host, target_port},
                                    kConnectTimeoutMs);
    if (!started) {
      connect_failed(started.error().message, now);
      return;
    }
    pending_connect = std::move(connector);
    connecting = true;

    // A localhost connect can finish before the reactor ever sees it.
    platform::ConnectAttempt immediate = pending_connect->step();
    if (immediate.progress == platform::ConnectProgress::kConnected &&
        immediate.connection != nullptr) {
      auto connection = std::move(immediate.connection);
      clear_pending_connect();
      backoff.reset();
      add_peer(std::move(connection));
      return;
    }
    if (immediate.progress == platform::ConnectProgress::kFailed) {
      const std::string error = immediate.error;
      clear_pending_connect();
      connect_failed(error, now);
      return;
    }
    // While DNS is still resolving there is no descriptor to watch; the
    // periodic tick poll keeps the state machine moving until connect starts.
    if (reactor && pending_connect->io_descriptor().kind != 0) {
      auto watched = reactor->watch(*pending_connect);
      if (watched) {
        pending_connect_token = watched.value();
      } else {
        const std::string error = watched.error().message;
        clear_pending_connect();
        connect_failed(error, now);
      }
    }
  }

  // ---- message handling --------------------------------------------------

  bool name_taken(const std::string& name, const std::string& channel,
                  const Peer* self) const {
    for (const auto& peer : peers) {
      if (peer.get() == self) continue;
      if (peer->room == channel && peer->name == name) return true;
    }
    return false;
  }

  // Two clients may both call themselves "alice". Keep the first name and give
  // later arrivals a stable suffix instead of silently merging them.
  std::string unique_name(const std::string& desired,
                          const std::string& channel, const Peer* self) const {
    const std::string base = desired.empty() ? "peer" : desired;
    std::string candidate = base;
    int suffix = 1;
    while (name_taken(candidate, channel, self)) {
      candidate = base + "-" + std::to_string(++suffix);
    }
    return candidate;
  }

  void broadcast_to_channel(const Peer& sender,
                            const domain::Message& message) {
    for (auto& peer : peers) {
      if (peer.get() == &sender) continue;
      if (!peer->handshaked || peer->room != sender.room) continue;
      send_message(*peer, message);
    }
  }

  void broadcast_notice(const Peer& sender, const std::string& text) {
    domain::Message notice = make_message(domain::MessageKind::kNotice);
    notice.name = display_name;
    notice.channel = sender.room;
    notice.system = true;
    notice.text = text;
    broadcast_to_channel(sender, notice);
  }

  void complete_server_handshake(Peer& peer) {
    peer.handshaked = true;
    log_line(LogKind::kInbound,
             one_line(peer.name) + " 加入 #" + peer.room);
    broadcast_notice(peer, peer.name + " 加入 #" + peer.room);
  }

  void relay_chat(Peer& sender, const domain::Message& incoming) {
    domain::Message outgoing = incoming;
    // Never trust the name a peer puts in a chat header: the handshake is the
    // only place a name is accepted.
    outgoing.name = sender.name.empty() ? sender.address : sender.name;
    outgoing.channel = sender.room;
    outgoing.system = false;
    broadcast_to_channel(sender, outgoing);
  }

  // ---- binary transfer (I/O thread) -------------------------------------

  static std::string transfer_key(const Peer& peer, const std::string& id) {
    return peer.address + "/" + id;
  }

  FileTransfer* find_transfer(const std::string& key) {
    for (auto& transfer : transfers) {
      if (transfer->peer == key) return transfer.get();
    }
    return nullptr;
  }

  static void discard_transfer(FileTransfer& transfer) {
    if (!transfer.outbound && !transfer.temp_path.empty()) {
      transfer.output.close();
      std::error_code ignored;
      std::filesystem::remove(transfer.temp_path, ignored);
    }
  }

  void erase_transfer(const std::string& key) {
    for (auto it = transfers.begin(); it != transfers.end(); ++it) {
      if ((*it)->peer == key) {
        discard_transfer(**it);
        transfers.erase(it);
        dirty = true;
        return;
      }
    }
  }

  void send_file_ack(Peer& peer, const domain::Message& request,
                     std::uint64_t offset, std::string_view outcome) {
    domain::Message ack = make_message(domain::MessageKind::kFileAck);
    ack.file_id = request.file_id;
    ack.file_size = request.file_size;
    ack.file_offset = offset;
    ack.text.assign(outcome.begin(), outcome.end());
    send_message(peer, ack);
  }

  void send_file_chunk(Peer& peer, FileTransfer& transfer,
                       std::uint64_t offset) {
    if (offset >= transfer.size) {
      transfer.done = transfer.size;
      transfer.state = "完成";
      dirty = true;
      log_line(LogKind::kOutbound, "文件发送完成 " + transfer.name);
      return;
    }
    const std::size_t remaining =
        static_cast<std::size_t>(transfer.size - offset);
    const std::size_t length = std::min(config.file_chunk_bytes, remaining);
    if (length == 0 || length + 256 > config.max_frame_bytes) {
      transfer.state = "失败";
      dirty = true;
      log_line(LogKind::kError, "文件分块大小超过帧上限：" + transfer.name);
      return;
    }
    domain::Message chunk = make_message(domain::MessageKind::kFileChunk);
    chunk.file_id = transfer.id;
    chunk.file_size = transfer.size;
    chunk.file_offset = offset;
    chunk.text.assign(transfer.bytes, static_cast<std::size_t>(offset), length);
    if (!send_message(peer, chunk)) {
      transfer.state = "失败";
      dirty = true;
      return;
    }
    transfer.done = offset + length;
    dirty = true;
  }

  void begin_outbound_transfer(std::size_t peer_index, std::string id,
                               std::string name, std::string bytes,
                               std::string sha256) {
    if (bytes.size() > config.max_file_bytes) {
      log_line(LogKind::kError, "文件 " + name + " 超过 " +
                                    std::to_string(config.max_file_bytes) +
                                    " B 上限");
      return;
    }
    bool any = false;
    const std::string digest = sha256;
    for (std::size_t index = 0; index < peers.size(); ++index) {
      if (peer_index != NetConsole::kAllPeers && index != peer_index) continue;
      auto& peer = peers[index];
      if (!peer->handshaked) continue;
      if (!peer_in_local_channels(*peer)) continue;
      const std::string key = transfer_key(*peer, id);
      erase_transfer(key);

      auto transfer = std::make_unique<FileTransfer>();
      transfer->id = id;
      transfer->name = safe_file_name(name);
      transfer->peer = key;
      transfer->size = bytes.size();
      transfer->sha256 = digest;
      transfer->state = "等待接收";
      transfer->outbound = true;
      transfer->bytes = bytes;

      domain::Message offer = make_message(domain::MessageKind::kFileOffer);
      offer.file_id = id;
      offer.file_name = transfer->name;
      offer.file_size = transfer->size;
      offer.file_sha256 = transfer->sha256;
      offer.text = "binary";
      if (!send_message(*peer, offer)) continue;
      transfer->state = "发送中";
      transfers.push_back(std::move(transfer));
      any = true;
    }
    if (!any) {
      log_line(LogKind::kError, "没有可发送文件的对端");
      return;
    }
    log_line(LogKind::kOutbound, "文件已发出 " + name + " (" + id + ")");
    dirty = true;
  }

  void handle_file_offer(Peer& peer, const domain::Message& message) {
    if (message.file_id.empty() || message.file_sha256.size() != 64) {
      log_line(LogKind::kError, "文件元信息不完整，忽略");
      send_file_ack(peer, message, 0, "bad-offer");
      return;
    }
    if (message.file_size > config.max_file_bytes) {
      log_line(LogKind::kError,
               "拒绝文件 " + safe_file_name(message.file_name) + "：" +
                   std::to_string(message.file_size) + " B 超过上限");
      send_file_ack(peer, message, 0, "too-large");
      return;
    }
    const std::string key = transfer_key(peer, message.file_id);
    if (find_transfer(key) != nullptr) {
      send_file_ack(peer, message, 0, "duplicate");
      return;
    }
    auto transfer = std::make_unique<FileTransfer>();
    transfer->id = message.file_id;
    transfer->name = safe_file_name(message.file_name);
    transfer->peer = key;
    transfer->size = message.file_size;
    transfer->sha256 = message.file_sha256;
    transfer->state = "接收中";

    std::filesystem::path directory;
    {
      std::lock_guard<std::mutex> lock(mutex);
      directory = download_directory;
    }
    std::error_code ignored;
    std::filesystem::create_directories(directory, ignored);
    transfer->final_path = directory / transfer->name;
    transfer->temp_path = transfer->final_path;
    transfer->temp_path += ".part";

    // A previous interrupted transfer leaves a .part file behind. Reuse its
    // verified prefix instead of asking the sender to resend everything.
    std::uint64_t resume_offset = 0;
    const foundation::Result<std::uintmax_t> existing =
        foundation::file_size(transfer->temp_path);
    if (existing.ok() && existing.value() > 0U &&
        existing.value() < transfer->size) {
      std::ifstream prefix(transfer->temp_path, std::ios::binary);
      std::string buffer(8192U, '\0');
      bool readable = true;
      while (readable && prefix) {
        prefix.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize got = prefix.gcount();
        if (got > 0) {
          transfer->hash.update(
              std::string_view(buffer.data(), static_cast<std::size_t>(got)));
        }
        readable = prefix.good() || prefix.eof() || got > 0;
      }
      if (readable && prefix.eof()) {
        resume_offset = static_cast<std::uint64_t>(existing.value());
        transfer->output.open(transfer->temp_path, std::ios::binary |
                                                       std::ios::out |
                                                       std::ios::app);
      }
    }
    if (resume_offset == 0U) {
      transfer->hash = foundation::Sha256Stream{};
      transfer->output.open(transfer->temp_path, std::ios::binary |
                                                     std::ios::out |
                                                     std::ios::trunc);
    }
    if (!transfer->output.is_open()) {
      log_line(LogKind::kError,
               "无法创建临时文件：" + transfer->temp_path.string());
      send_file_ack(peer, message, 0, "write-failed");
      return;
    }
    transfer->done = resume_offset;

    FileTransfer& created = *transfers.emplace_back(std::move(transfer));
    log_line(LogKind::kInbound, "接收文件 " + created.name + " (" +
                                    message.file_id + ")");
    if (resume_offset > 0U) {
      log_line(LogKind::kInbound,
               "从 " + std::to_string(resume_offset) + " B 续传 " +
                   created.name);
    }
    send_file_ack(peer, message, resume_offset,
                  resume_offset > 0U ? "resume" : "ok");
    dirty = true;
  }

  void handle_file_chunk(Peer& peer, const domain::Message& message) {
    FileTransfer* transfer = find_transfer(transfer_key(peer, message.file_id));
    if (transfer == nullptr || transfer->outbound) {
      log_line(LogKind::kError, "收到无对应邀请的文件分块，忽略");
      send_file_ack(peer, message, 0, "no-offer");
      return;
    }
    if (message.file_offset != transfer->done ||
        message.text.size() > config.file_chunk_bytes ||
        message.file_offset + message.text.size() > transfer->size) {
      log_line(LogKind::kError, "文件分块偏移或长度错误：" + transfer->name);
      send_file_ack(peer, message, transfer->done, "bad-chunk");
      return;
    }
    transfer->output.write(message.text.data(),
                           static_cast<std::streamsize>(message.text.size()));
    transfer->output.flush();
    if (!transfer->output) {
      transfer->state = "失败";
      log_line(LogKind::kError, "文件写入失败：" + transfer->temp_path.string());
      send_file_ack(peer, message, transfer->done, "write-failed");
      erase_transfer(transfer->peer);
      return;
    }
    transfer->hash.update(message.text);
    transfer->done = message.file_offset + message.text.size();
    dirty = true;
    if (transfer->done < transfer->size) {
      send_file_ack(peer, message, transfer->done, "ok");
      return;
    }

    transfer->output.close();
    const std::string digest = transfer->hash.finish().hex();
    if (digest != transfer->sha256) {
      transfer->state = "失败";
      log_line(LogKind::kError, "文件校验失败：" + transfer->name);
      send_file_ack(peer, message, transfer->done, "sha256-mismatch");
      erase_transfer(transfer->peer);
      return;
    }
    std::error_code error;
    std::filesystem::remove(transfer->final_path, error);
    std::filesystem::rename(transfer->temp_path, transfer->final_path, error);
    if (error) {
      transfer->state = "失败";
      log_line(LogKind::kError,
               "文件落盘失败：" + error.message());
      send_file_ack(peer, message, transfer->done, "write-failed");
      erase_transfer(transfer->peer);
      return;
    }
    transfer->temp_path.clear();
    transfer->state = "完成";
    log_line(LogKind::kInbound,
             "文件接收完成 " + transfer->name + " -> " +
                 transfer->final_path.string());
    send_file_ack(peer, message, transfer->done, "ok");
  }

  void handle_file_ack(Peer& peer, const domain::Message& message) {
    FileTransfer* transfer = find_transfer(transfer_key(peer, message.file_id));
    if (transfer == nullptr || !transfer->outbound) return;
    const bool resuming = message.text == "resume";
    const bool accepted =
        resuming
            ? (transfer->done == 0U && message.file_offset > 0U &&
               message.file_offset < transfer->size)
            : (message.text == "ok" && message.file_offset == transfer->done);
    if (!accepted) {
      transfer->state = "失败";
      dirty = true;
      log_line(LogKind::kError, "文件传输被拒绝：" + transfer->name +
                                    " (" + message.text + ")");
      return;
    }
    transfer->done = message.file_offset;
    if (resuming) {
      log_line(LogKind::kOutbound, "对端从第 " +
                                      std::to_string(transfer->done) +
                                      " B 续传 " + transfer->name);
    }
    if (transfer->done >= transfer->size) {
      transfer->done = transfer->size;
      transfer->state = "完成";
      dirty = true;
      log_line(LogKind::kOutbound, "文件发送完成 " + transfer->name);
      return;
    }
    send_file_chunk(peer, *transfer, message.file_offset);
  }

  void handle_file_cancel(Peer& peer, const domain::Message& message) {
    const std::string key = transfer_key(peer, message.file_id);
    if (find_transfer(key) == nullptr) return;
    erase_transfer(key);
    log_line(LogKind::kInfo, "对端取消文件传输 " + message.file_id);
  }

  void handle_message(Peer& peer, const std::string& payload) {
    auto decoded = domain::decode_message(payload);
    if (!decoded) {
      log_line(LogKind::kError, "协议错误：" + decoded.error().message);
      return;
    }
    const domain::Message& message = decoded.value();
    const std::string who = peer.name.empty() ? peer.address : peer.name;

    // Nothing except the handshake and keepalive is accepted before hello;
    // otherwise a peer could inject chat into a channel it never joined.
    if (!peer.handshaked && message.kind != domain::MessageKind::kHello &&
        message.kind != domain::MessageKind::kWelcome &&
        message.kind != domain::MessageKind::kAuth &&
        message.kind != domain::MessageKind::kAuthOk &&
        message.kind != domain::MessageKind::kPing &&
        message.kind != domain::MessageKind::kPong) {
      log_line(LogKind::kError, one_line(who) + " 未握手，消息已丢弃");
      return;
    }

    switch (message.kind) {
      case domain::MessageKind::kHello: {
        if (client_mode || auth_locked(peer, now_ms())) {
          peer.dead = true;
          break;
        }
        peer.room = message.channel.empty() ? primary_channel()
                                            : message.channel;
        peer.name = unique_name(message.name.empty() ? peer.address
                                                     : message.name,
                                peer.room, &peer);

        domain::Message welcome = make_message(domain::MessageKind::kWelcome);
        // The welcome carries the name and channel the server actually
        // accepted, which may differ from what the client asked for.
        welcome.name = peer.name;
        welcome.channel = peer.room;
        welcome.text = "欢迎，" + peer.name;

        const std::string token = configured_token();
        if (!token.empty()) {
          auto nonce = foundation::secure_random_hex(16U);
          if (!nonce) {
            log_line(LogKind::kError,
                     "无法生成认证挑战：" + nonce.error().message);
            peer.dead = true;
            break;
          }
          peer.server_challenge = std::move(nonce).take();
          welcome.challenge = peer.server_challenge;
          welcome.response = auth_mac("server|", peer.server_challenge);
        }
        send_message(peer, welcome);
        if (token.empty()) {
          complete_server_handshake(peer);
        } else {
          log_line(LogKind::kInfo,
                   one_line(peer.address) + " 等待 HMAC 认证响应");
        }
        break;
      }
      case domain::MessageKind::kWelcome: {
        if (!client_mode) {
          log_line(LogKind::kError, one_line(who) + " 不是服务端，忽略 welcome");
          peer.dead = true;
          break;
        }
        if (!message.name.empty()) peer.name = message.name;
        if (!message.channel.empty()) peer.room = message.channel;
        const std::string token = configured_token();
        if (token.empty()) {
          peer.handshaked = true;
          display_name = peer.name.empty() ? display_name : peer.name;
          log_line(LogKind::kInbound, "服务器接受 name=" + peer.name +
                                          " channel=" + peer.room);
          break;
        }
        if (auth_locked(peer, now_ms()) ||
            !foundation::constant_time_equal(
                message.response, auth_mac("server|", message.challenge))) {
          record_auth_failure(peer, "服务器认证响应无效，断开连接", now_ms());
          break;
        }
        auto nonce = foundation::secure_random_hex(16U);
        if (!nonce) {
          log_line(LogKind::kError,
                   "无法生成客户端挑战：" + nonce.error().message);
          peer.dead = true;
          break;
        }
        peer.server_challenge = message.challenge;
        peer.client_challenge = std::move(nonce).take();
        domain::Message auth = make_message(domain::MessageKind::kAuth);
        auth.challenge = peer.client_challenge;
        auth.response = auth_mac("client|", peer.server_challenge,
                                 peer.client_challenge);
        send_message(peer, auth);
        break;
      }
      case domain::MessageKind::kAuth: {
        const std::string token = configured_token();
        if (client_mode || token.empty() || auth_locked(peer, now_ms())) {
          peer.dead = true;
          break;
        }
        if (!foundation::constant_time_equal(
                message.response,
                auth_mac("client|", peer.server_challenge,
                         message.challenge))) {
          record_auth_failure(peer, "客户端认证响应无效", now_ms());
          break;
        }
        peer.client_challenge = message.challenge;
        domain::Message auth_ok = make_message(domain::MessageKind::kAuthOk);
        auth_ok.response = auth_mac("server-final|", peer.client_challenge);
        send_message(peer, auth_ok);
        complete_server_handshake(peer);
        break;
      }
      case domain::MessageKind::kAuthOk: {
        const std::string token = configured_token();
        if (!client_mode || token.empty() || auth_locked(peer, now_ms())) {
          peer.dead = true;
          break;
        }
        if (!foundation::constant_time_equal(
                message.response,
                auth_mac("server-final|", peer.client_challenge))) {
          record_auth_failure(peer, "服务器最终认证响应无效，断开连接",
                              now_ms());
          break;
        }
        peer.handshaked = true;
        display_name = peer.name.empty() ? display_name : peer.name;
        log_line(LogKind::kInbound, "服务器接受 name=" + peer.name +
                                        " channel=" + peer.room);
        break;
      }
      case domain::MessageKind::kPing: {
        domain::Message pong;
        pong.kind = domain::MessageKind::kPong;
        pong.stamp_ms = message.stamp_ms;
        send_message(peer, pong);
        break;
      }
      case domain::MessageKind::kPong:
        log_line(LogKind::kInbound, "pong rtt=" +
                                        std::to_string(
                                            peer.heartbeat.last_rtt_ms()) +
                                        " ms");
        break;
      case domain::MessageKind::kChat: {
        // On a server link the header name is untrusted and `who` is the
        // handshake name. On a client link the message comes from the server,
        // which relays the original sender's name in the header.
        const std::string sender =
            client_mode && !message.name.empty() ? message.name : who;
        log_line(LogKind::kInbound,
                 one_line(sender) + ": " + one_line(message.text));
        relay_chat(peer, message);
        break;
      }
      case domain::MessageKind::kNotice: {
        // A system flag is only trustworthy when it comes from the server we
        // dialled. On a server link a client could set sys=1 itself, so the
        // line is downgraded to an ordinary message from that peer.
        const bool trusted = message.system && client_mode;
        log_line(LogKind::kInbound,
                 trusted ? "[系统] " + one_line(message.text)
                         : one_line(who) + ": " + one_line(message.text));
        break;
      }
      case domain::MessageKind::kBye:
        log_line(LogKind::kInfo, who + " 已离开");
        peer.dead = true;
        break;
      case domain::MessageKind::kFileOffer:
        handle_file_offer(peer, message);
        break;
      case domain::MessageKind::kFileChunk:
        handle_file_chunk(peer, message);
        break;
      case domain::MessageKind::kFileAck:
        handle_file_ack(peer, message);
        break;
      case domain::MessageKind::kFileCancel:
        handle_file_cancel(peer, message);
        break;
      case domain::MessageKind::kUdpAck:
        // Reliability acknowledgements belong to the UDP transport only.
        break;
      case domain::MessageKind::kUnknown:
        log_line(LogKind::kError, "未知消息类型，已忽略：" +
                                      one_line(payload.substr(0, 48)));
        break;
    }
  }

  // Returns false when the peer must be dropped.
  bool drain_frames(Peer& peer) {
    for (;;) {
      std::string payload;
      const domain::DecodeStatus status = peer.decoder.next(&payload);
      if (status == domain::DecodeStatus::kNeedMore) return true;
      if (status == domain::DecodeStatus::kError) {
        log_line(LogKind::kError, "帧错误：" + peer.decoder.error_text());
        return false;
      }
      ++peer.frames_in;
      ++frames_in;
      handle_message(peer, payload);
      if (peer.dead) return false;
    }
  }

  void read_peer(Peer& peer) {
    std::vector<std::uint8_t> buffer(config.receive_chunk);
    // The first read may wait for the timer tick; the remaining rounds drain
    // whatever is already queued so a burst is not spread over many ticks.
    for (int round = 0; round < 4; ++round) {
      const platform::IoResult result =
          peer.channel->receive(buffer.data(), buffer.size(), 0);
      if (result.status == platform::IoStatus::kTimeout) return;
      if (result.status == platform::IoStatus::kClosed) {
        peer.dead = true;
        return;
      }
      if (result.bytes == 0) return;
      bytes_in += result.bytes;
      peer.heartbeat.on_inbound(now_ms());
      peer.decoder.feed(buffer.data(), result.bytes);
      if (!drain_frames(peer)) {
        peer.dead = true;
        return;
      }
    }
  }

  // ---- transport ticks ---------------------------------------------------

  std::int64_t accept_retry_ms() const {
    domain::BackoffPolicy policy;
    policy.initial_ms = 250;
    policy.max_ms = 5000;
    policy.jitter = 0;
    return domain::Backoff(policy).base_delay_ms(std::min(accept_failures, 20));
  }

  void accept_failed(const std::string& error) {
    ++accept_failures;
    next_accept_ms = now_ms() + accept_retry_ms();
    // Log the first failure and then once per backoff step, not every tick.
    if (accept_failures == 1 || accept_retry_ms() == 250 ||
        accept_failures % 8 == 0) {
      log_line(LogKind::kError, "接受连接失败：" + error);
    }
  }

  void accept_tcp() {
    platform::AcceptResult result = tcp_listener->accept(0);
    if (result.status == platform::AcceptStatus::kAccepted) {
      accept_failures = 0;
      next_accept_ms = 0;
      add_peer(std::move(result.connection));
    } else if (result.status == platform::AcceptStatus::kFailed) {
      accept_failed(result.error);
    }
  }

  void accept_pipe() {
    platform::AcceptResult result = pipe_server->accept(0);
    if (result.status == platform::AcceptStatus::kAccepted) {
      accept_failures = 0;
      next_accept_ms = 0;
      add_peer(std::move(result.connection));
    } else if (result.status == platform::AcceptStatus::kFailed) {
      accept_failed(result.error);
    }
  }

  void drain_udp() {
    udp_reassembler.prune(now_ms(), 10000);
    std::vector<std::uint8_t> buffer(config.receive_chunk);
    for (int round = 0; round < 8; ++round) {
      platform::Endpoint from;
      const platform::IoResult result =
          udp_socket->receive_from(buffer.data(), buffer.size(), 0, &from);
      if (result.status != platform::IoStatus::kOk || result.bytes == 0) return;

      bytes_in += result.bytes;
      ++frames_in;
      has_udp_peer = true;
      udp_peer = from;

      std::string payload(reinterpret_cast<const char*>(buffer.data()),
                          result.bytes);
      if (domain::is_fragment_datagram(payload)) {
        auto completed = udp_reassembler.add(payload);
        if (!completed) continue;  // wait for the remaining fragments
        log_line(LogKind::kInbound,
                 platform::describe_endpoint(from) + " UDP 分片重组 " +
                     std::to_string(completed->size()) + "B");
        payload = std::move(*completed);
      }
      auto decoded = domain::decode_message(payload);
      if (!decoded) {
        log_line(LogKind::kInbound,
                 platform::describe_endpoint(from) + " " +
                     std::to_string(result.bytes) + "B: " +
                     one_line(payload.substr(0, 160)));
        continue;
      }
      const domain::Message& message = decoded.value();
      const std::int64_t now = wall_ms();
      if (config.udp_require_token) {
        const std::string token = configured_token();
        const std::int64_t window = config.udp_replay_window_ms;
        const bool stale =
            message.stamp_ms == 0 ||
            (message.stamp_ms > now ? message.stamp_ms - now
                                    : now - message.stamp_ms) > window;
        const bool bad_mac =
            token.empty() ||
            !foundation::constant_time_equal(
                message.response, udp_proof(message.stamp_ms, message.text));
        while (!udp_seen_proofs.empty() &&
               udp_seen_proofs.front().first < now - window) {
          udp_seen_proofs.pop_front();
        }
        if (stale || bad_mac) {
          log_line(LogKind::kError, platform::describe_endpoint(from) +
                                        " UDP 令牌不匹配，忽略");
          continue;
        }
        if (message.kind != domain::MessageKind::kUdpAck) {
          const bool replay =
              std::any_of(udp_seen_proofs.begin(), udp_seen_proofs.end(),
                          [&message](const auto& seen) {
                            return seen.second == message.response;
                          });
          if (replay) {
            if (message.message_id != 0) {
              // A retransmission is idempotent: acknowledge it again so the
              // sender can stop retrying, but never deliver it twice.
              send_udp_ack(from, message.message_id);
            } else {
              log_line(LogKind::kError, platform::describe_endpoint(from) +
                                            " UDP 令牌不匹配，忽略");
            }
            continue;
          }
          udp_seen_proofs.emplace_back(now, message.response);
          if (udp_seen_proofs.size() > 1024U) udp_seen_proofs.pop_front();
        }
      }

      if (message.kind == domain::MessageKind::kUdpAck) {
        const auto pending = udp_pending.find(message.message_id);
        if (pending != udp_pending.end()) {
          udp_pending.erase(pending);
          dirty = true;
          log_line(LogKind::kInfo, platform::describe_endpoint(from) +
                                       " UDP 确认 " +
                                       std::to_string(message.message_id));
        }
        continue;
      }

      if (message.message_id != 0) {
        if (udp_seen(message.message_id, now_ms())) {
          send_udp_ack(from, message.message_id);
          continue;
        }
        send_udp_ack(from, message.message_id);
      }

      if (message.kind != domain::MessageKind::kUnknown) {
        log_line(LogKind::kInbound, platform::describe_endpoint(from) + " " +
                                        to_string(message.kind) + ": " +
                                        one_line(message.text));
      } else {
        log_line(LogKind::kInbound,
                 platform::describe_endpoint(from) + " " +
                     std::to_string(result.bytes) + "B: " +
                     one_line(payload.substr(0, 160)));
      }
    }
  }

  void reap_peers(std::int64_t now) {
    bool client_link_lost = false;
    for (auto it = peers.begin(); it != peers.end();) {
      Peer& peer = **it;
      bool dead = peer.dead || !peer.channel || peer.channel->closed();

      if (!dead) {
        const domain::HeartbeatAction action = peer.heartbeat.poll(now);
        if (action == domain::HeartbeatAction::kPeerDead) {
          log_line(LogKind::kError, peer.address + " 心跳超时");
          dead = true;
        } else if (action == domain::HeartbeatAction::kSendPing) {
          if (!send_message(peer, make_message(domain::MessageKind::kPing))) {
            dead = true;
          }
        }
      }

      if (dead) {
        // Covers both a clean bye and a dropped connection, so the rest of the
        // channel sees one departure notice either way.
        if (peer.handshaked && !peer.room.empty()) {
          broadcast_notice(peer, peer.name + " 离开 #" + peer.room);
        }
        if (reactor && peer.token != 0) {
          reactor->unwatch(peer.token);
          peer.token = 0;
        }
        if (peer.channel) peer.channel->close();
        log_line(LogKind::kInfo, "断开 " + peer.address);
        it = peers.erase(it);
        if (client_mode) client_link_lost = true;
      } else {
        ++it;
      }
    }
    if (client_link_lost && client_mode) schedule_reconnect(now);
  }

  bool idle() const {
    return tcp_listener == nullptr && pipe_server == nullptr &&
           udp_socket == nullptr && peers.empty() && !client_mode;
  }

  // Waits on every watchable descriptor at once. Named pipes are not
  // selectable on Windows, so they are accepted from tick() with a zero
  // timeout instead; the reactor still polls their channels for data.
  void pump(int timeout_ms) {
    if (!reactor) {
      if (tcp_listener) accept_tcp();
      if (udp_socket) drain_udp();
      for (auto& peer : peers) {
        if (peer->channel && !peer->channel->closed()) read_peer(*peer);
      }
      return;
    }

    std::vector<platform::IoReactor::Event> events;
    const int ready = reactor->wait(events, timeout_ms);
    if (ready < 0) {
      log_line(LogKind::kError, "I/O 等待失败：" + reactor->error_text());
      return;
    }
    for (const auto& event : events) {
      if (event.failed) {
        for (auto& peer : peers) {
          if (peer->token == event.token) peer->dead = true;
        }
        continue;
      }
      if (listener_token != 0 && event.token == listener_token) {
        if (event.readable && now_ms() >= next_accept_ms) accept_tcp();
        continue;
      }
      if (udp_token != 0 && event.token == udp_token) {
        if (event.readable) drain_udp();
        continue;
      }
      if (pending_connect_token != 0 && event.token == pending_connect_token) {
        if (event.writable || event.failed) handle_connect_step(now_ms());
        continue;
      }
      for (auto& peer : peers) {
        if (peer->token != event.token) continue;
        if (event.readable) read_peer(*peer);
        if (event.writable && !peer->dead) flush_peer(*peer);
        break;
      }
    }
  }

  void watch_listener() {
    if (!reactor || !tcp_listener) return;
    auto watched = reactor->watch(*tcp_listener);
    if (watched) {
      listener_token = watched.value();
    } else {
      log_line(LogKind::kError, "无法监听 TCP 端口：" +
                                    watched.error().message);
    }
  }

  void watch_udp() {
    if (!reactor || !udp_socket) return;
    auto watched = reactor->watch(*udp_socket);
    if (watched) {
      udp_token = watched.value();
    } else {
      log_line(LogKind::kError, "无法监听 UDP 端口：" +
                                    watched.error().message);
    }
  }

  void tick() {
    const std::int64_t now = now_ms();

    pump(0);
    if (pipe_server && now >= next_accept_ms) accept_pipe();

    // select() only reports a failed connect as writable on some platforms;
    // poll the state machine on a timer as well so every timeout is honoured.
    if (connecting && now - last_connect_poll_ms >= 20) {
      last_connect_poll_ms = now;
      handle_connect_step(now);
    }

    reap_peers(now);
    retry_udp(now);

    if (client_mode && peers.empty() && !connecting) {
      if (backoff.exhausted()) {
        client_mode = false;
        reconnecting = false;
        dirty = true;
      } else if (now >= next_attempt_ms) {
        start_connect(now);
      }
    }
  }

  // Recomputes the aggregated transport kind from whatever is still open.
  // Server transports may coexist; the client transports are exclusive, so a
  // live TCP listener plus a live pipe server reports kTcpServer, and a
  // listener-only console falls back to kUdp when only UDP is bound.
  void refresh_kind() {
    if (tcp_listener) {
      kind.store(TransportKind::kTcpServer);
    } else if (pipe_server) {
      kind.store(TransportKind::kPipeServer);
    } else if (udp_socket) {
      kind.store(TransportKind::kUdp);
    } else if (client_mode) {
      kind.store(pipe_client_mode ? TransportKind::kPipeClient
                                  : TransportKind::kTcpClient);
    } else {
      kind.store(TransportKind::kNone);
    }
  }

  // Drops every connected peer but leaves the listeners alone. Used when the
  // console stops, when it switches to a client transport, and when a client
  // link is replaced.
  void drop_connections() {
    clear_pending_connect();
    if (reactor) {
      for (auto& peer : peers) {
        if (peer->token != 0) reactor->unwatch(peer->token);
      }
    }
    for (auto& peer : peers) {
      if (peer->channel) peer->channel->close();
    }
    peers.clear();
    client_mode = false;
    pipe_client_mode = false;
    reconnecting = false;
    accept_failures = 0;
    next_accept_ms = 0;
    backoff.reset();
    next_attempt_ms = 0;
    has_udp_peer = false;
    udp_peer = platform::Endpoint{};
    udp_reassembler.clear();
    udp_pending.clear();
    udp_seen_ids.clear();
    udp_retransmits = 0;
    while (!transfers.empty()) erase_transfer(transfers.front()->peer);
  }

  void close_tcp_listener() {
    if (reactor && listener_token != 0) reactor->unwatch(listener_token);
    listener_token = 0;
    if (tcp_listener) {
      tcp_listener->close();
      tcp_listener.reset();
    }
    tcp_local_text.clear();
  }

  void close_pipe_server() {
    if (pipe_server) {
      pipe_server->close();
      pipe_server.reset();
    }
    pipe_local_text.clear();
  }

  void close_udp_socket() {
    if (reactor && udp_token != 0) reactor->unwatch(udp_token);
    udp_token = 0;
    if (udp_socket) {
      udp_socket->close();
      udp_socket.reset();
    }
    udp_local_text.clear();
    has_udp_peer = false;
    udp_peer = platform::Endpoint{};
    udp_reassembler.clear();
    udp_pending.clear();
    udp_seen_ids.clear();
    udp_retransmits = 0;
  }

  // Full stop: connections, listeners and client state. Channel selection
  // survives, because it describes the user's intent rather than a transport.
  void teardown() {
    drop_connections();
    close_tcp_listener();
    close_pipe_server();
    close_udp_socket();
    local_text.clear();
    dirty = true;
    kind.store(TransportKind::kNone);
  }

  // Stops one server transport, keeping the others up.
  void stop_server_transport(TransportKind target) {
    switch (target) {
      case TransportKind::kTcpServer:
        close_tcp_listener();
        break;
      case TransportKind::kPipeServer:
        close_pipe_server();
        break;
      case TransportKind::kUdp:
        close_udp_socket();
        break;
      default:
        return;
    }
    refresh_kind();
    if (kind.load() == TransportKind::kNone) {
      // Nothing left to talk to: drop the peers and the client state too.
      drop_connections();
    }
    dirty = true;
  }

  // Before starting any server transport, drop a live client link if there is
  // one: a client console has a single peer and cannot also listen. Server
  // transports otherwise coexist, so peers already connected through another
  // listener must survive. Keeping this rule in one place is what makes
  // listen_tcp / listen_pipe / bind_udp behave consistently.
  void prepare_server_transport() {
    if (client_mode || pipe_client_mode) drop_connections();
  }

  // Switches to a client transport. Listeners cannot serve a client link at
  // the same time, so they are closed; a client link is exclusive by design.
  void enter_client_mode(TransportKind target) {
    drop_connections();
    close_tcp_listener();
    close_pipe_server();
    close_udp_socket();
    client_mode = true;
    pipe_client_mode = target == TransportKind::kPipeClient;
    kind.store(target);
    dirty = true;
  }

  // Normalises the channel list: trimmed, no empties, no duplicates, and never
  // empty (falls back to the default lobby).
  void set_display_channels(std::vector<std::string> channels) {
    std::vector<std::string> normalised;
    for (std::string& channel : channels) {
      std::string trimmed = trim_copy(channel);
      if (trimmed.empty()) continue;
      if (std::find(normalised.begin(), normalised.end(), trimmed) !=
          normalised.end()) {
        continue;
      }
      normalised.push_back(std::move(trimmed));
    }
    if (normalised.empty()) normalised.push_back(kDefaultChannel);
    {
      std::lock_guard<std::mutex> lock(mutex);
      display_channels = std::move(normalised);
      dirty = true;
    }
    wakeup.notify_one();
  }

  void run() {
    for (;;) {
      std::vector<Task> batch;
      bool should_stop = false;
      {
        std::unique_lock<std::mutex> lock(mutex);
        // Even with live peers the loop sleeps between readiness checks: a
        // connected socket used to spin here and burn a full CPU core.
        if (!stop_flag && commands.empty()) {
          wakeup.wait_for(lock, std::chrono::milliseconds(20), [this] {
            return stop_flag || !commands.empty();
          });
        }
        should_stop = stop_flag;
        batch.swap(commands);
      }
      if (should_stop) break;

      for (auto& command : batch) {
        if (command) command();
      }
      tick();
      publish();
    }
    teardown();
    publish(true);
  }

  // ---- HTTP thread -------------------------------------------------------

  void run_http() {
    // Cookies and keep-alive connections belong to this worker, not to one
    // request; consecutive UI requests therefore behave like a session.
    platform::HttpSession http_session;
    for (;;) {
      HttpJob job;
      {
        std::unique_lock<std::mutex> lock(http_mutex);
        http_cv.wait(lock, [this] { return http_stop || !http_jobs.empty(); });
        if (http_stop && http_jobs.empty()) return;
        job = std::move(http_jobs.front());
        http_jobs.pop_front();
      }
      {
        std::lock_guard<std::mutex> lock(http_state_mutex);
        ++http_inflight;
        http_status_text = http_inflight > 1
                               ? "HTTP 进行中 " + std::to_string(http_inflight) +
                                     " 个请求"
                               : job.method + " " + job.url + " ...";
      }
      // The status line lives with the view, which the I/O thread publishes, so
      // this thread only marks it dirty and wakes that loop.
      {
        std::lock_guard<std::mutex> lock(mutex);
        dirty = true;
      }
      wakeup.notify_one();

      platform::HttpRequest request;
      request.method = job.method;
      request.url = job.url;
      request.body = job.body;
      request.timeout_millis = 10000;
      auto response = http_session.request(request);

      std::string outcome;
      if (!response) {
        outcome = "失败：" + response.error().message;
        log_line(LogKind::kError,
                 "HTTP " + job.method + " " + job.url + " " + outcome);
      } else {
        const platform::HttpResponse& value = response.value();
        outcome = std::to_string(value.status) + " " + value.reason + "  " +
                  std::to_string(value.body.size()) + " B";
        log_line(LogKind::kInfo, "HTTP " + job.method + " " + job.url + " -> " +
                                     outcome);
      }

      {
        std::lock_guard<std::mutex> lock(http_state_mutex);
        --http_inflight;
        http_status_text = outcome;
      }
      {
        std::lock_guard<std::mutex> lock(mutex);
        dirty = true;
      }
      wakeup.notify_one();
    }
  }

  void run_file_worker() {
    for (;;) {
      FileJob job;
      {
        std::unique_lock<std::mutex> lock(file_mutex);
        file_cv.wait(lock, [this] { return file_stop || !file_jobs.empty(); });
        if (file_stop && file_jobs.empty()) return;
        job = std::move(file_jobs.front());
        file_jobs.pop_front();
      }

      const auto size = foundation::file_size(job.path);
      if (size && size.value() > config.max_file_bytes) {
        log_line(LogKind::kError, "文件 " + job.name + " 超过 " +
                                      std::to_string(config.max_file_bytes) +
                                      " B 上限，未发送");
        continue;
      }
      auto bytes = foundation::read_file(job.path);
      if (!bytes) {
        log_line(LogKind::kError,
                 "读取文件失败：" + bytes.error().message);
        continue;
      }
      const std::string digest = foundation::sha256(bytes.value()).hex();
      const std::string id = new_transfer_id();
      // The I/O thread owns all transfer state; the worker only hands it a
      // complete payload and digest.
      const std::size_t peer_index = job.peer_index;
      const std::string name = job.name;
      post([this, id, peer_index, name, bytes = std::move(bytes).take(),
            digest]() mutable {
        begin_outbound_transfer(peer_index, id, name, std::move(bytes), digest);
      });
    }
  }
};

// ---------------------------------------------------------------------------
// NetConsole
// ---------------------------------------------------------------------------

NetConsole::NetConsole(foundation::LoggerPtr logger)
    : impl_(std::make_unique<Impl>(std::move(logger))) {
  impl_->log_line(LogKind::kInfo, platform::network_available()
                                      ? "网络栈就绪"
                                      : "网络栈不可用");
  impl_->cached_view = impl_->build_view();
  impl_->io_thread = std::thread([this] { impl_->run(); });
  for (int index = 0; index < kHttpWorkers; ++index) {
    impl_->http_threads.emplace_back([this] { impl_->run_http(); });
  }
  impl_->file_thread = std::thread([this] { impl_->run_file_worker(); });
}

NetConsole::~NetConsole() {
  {
    std::lock_guard<std::mutex> lock(impl_->file_mutex);
    impl_->file_stop = true;
  }
  impl_->file_cv.notify_all();
  if (impl_->file_thread.joinable()) impl_->file_thread.join();

  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->stop_flag = true;
  }
  impl_->wakeup.notify_all();
  if (impl_->io_thread.joinable()) impl_->io_thread.join();

  {
    std::lock_guard<std::mutex> lock(impl_->http_mutex);
    impl_->http_stop = true;
  }
  impl_->http_cv.notify_all();
  for (auto& thread : impl_->http_threads) {
    if (thread.joinable()) thread.join();
  }
}

foundation::Result<void> NetConsole::listen_tcp(std::uint16_t port) {
  return listen_tcp(std::string(), port);
}

foundation::Result<void> NetConsole::listen_tcp(std::string host,
                                                std::uint16_t port) {
  auto bound = platform::TcpListener::bind({host, port});
  if (!bound) return bound.error();

  std::unique_ptr<platform::TcpListener> listener = std::move(bound).take();
  const std::uint16_t actual = listener->port();
  Impl& impl = *impl_;
  impl.post([&impl, listener = std::move(listener), actual,
             host = std::move(host)]() mutable {
    // Server transports coexist: only the TCP listener is replaced here, and
    // peers on other listeners survive. A client link is the one exception.
    impl.prepare_server_transport();
    impl.close_tcp_listener();
    impl.tcp_listener = std::move(listener);
    impl.tcp_local_text = local_endpoint_text(host, actual);
    impl.watch_listener();
    impl.refresh_kind();
    impl.dirty = true;
    impl.log_line(LogKind::kInfo, "TCP 监听 " + impl.tcp_local_text);
  });
  return {};
}

foundation::Result<void> NetConsole::listen_pipe(std::string name) {
  if (name.empty()) {
    return foundation::Error(foundation::ErrorCode::kInvalidArgument,
                             "listen_pipe: 管道名为空");
  }
  auto bound = platform::PipeServer::listen(name);
  if (!bound) return bound.error();

  std::unique_ptr<platform::PipeServer> server = std::move(bound).take();
  Impl& impl = *impl_;
  impl.post([&impl, server = std::move(server), name]() mutable {
    impl.prepare_server_transport();
    impl.close_pipe_server();
    impl.pipe_server = std::move(server);
    impl.pipe_local_text = "pipe:" + name;
    impl.refresh_kind();
    impl.dirty = true;
    impl.log_line(LogKind::kInfo, "管道服务 " + impl.pipe_local_text);
  });
  return {};
}

foundation::Result<void> NetConsole::bind_udp(std::uint16_t port) {
  return bind_udp(std::string(), port);
}

foundation::Result<void> NetConsole::bind_udp(std::string host,
                                              std::uint16_t port) {
  auto bound = platform::UdpSocket::bind({host, port});
  if (!bound) return bound.error();

  std::unique_ptr<platform::UdpSocket> socket = std::move(bound).take();
  const std::uint16_t actual = socket->port();
  Impl& impl = *impl_;
  impl.post([&impl, socket = std::move(socket), actual,
             host = std::move(host)]() mutable {
    // Rebinding UDP replaces the socket but keeps any TCP/pipe listener and
    // its peers up; only a client link is dropped on the way to server mode.
    impl.prepare_server_transport();
    impl.close_udp_socket();
    impl.udp_socket = std::move(socket);
    impl.udp_local_text = local_endpoint_text(host, actual);
    impl.watch_udp();
    impl.refresh_kind();
    impl.dirty = true;
    impl.log_line(LogKind::kInfo, "UDP 绑定 " + impl.udp_local_text);
  });
  return {};
}

foundation::Result<void> NetConsole::connect_tcp(std::string host,
                                                 std::uint16_t port) {
  if (host.empty()) {
    return foundation::Error(foundation::ErrorCode::kInvalidArgument,
                             "connect_tcp: 主机为空");
  }
  if (port == 0) {
    return foundation::Error(foundation::ErrorCode::kInvalidArgument,
                             "connect_tcp: 端口为 0");
  }
  Impl& impl = *impl_;
  impl.post([&impl, host, port] {
    impl.enter_client_mode(TransportKind::kTcpClient);
    impl.target_host = host;
    impl.target_port = port;
    impl.backoff.reset();
    impl.next_attempt_ms = 0;
    impl.log_line(LogKind::kInfo,
                  "连接 " + host + ":" + std::to_string(port));
    impl.start_connect(now_ms());
  });
  return {};
}

foundation::Result<void> NetConsole::connect_pipe(std::string name) {
  if (name.empty()) {
    return foundation::Error(foundation::ErrorCode::kInvalidArgument,
                             "connect_pipe: 管道名为空");
  }
  Impl& impl = *impl_;
  impl.post([&impl, name] {
    impl.enter_client_mode(TransportKind::kPipeClient);
    impl.target_pipe = name;
    impl.backoff.reset();
    impl.next_attempt_ms = 0;
    impl.log_line(LogKind::kInfo, "连接 pipe:" + name);
    impl.start_connect(now_ms());
  });
  return {};
}

foundation::Result<void> NetConsole::send_datagram(std::string host,
                                                   std::uint16_t port,
                                                   std::string text) {
  if (host.empty() || port == 0) {
    return foundation::Error(foundation::ErrorCode::kInvalidArgument,
                             "send_datagram: 目标无效");
  }
  if (text.empty()) {
    return foundation::Error(foundation::ErrorCode::kInvalidArgument,
                             "send_datagram: 内容为空");
  }
  Impl& impl = *impl_;
  impl.post([&impl, host, port, text = std::move(text)]() mutable {
    if (!impl.udp_socket) {
      impl.log_line(LogKind::kError, "UDP 未绑定，无法发送");
      return;
    }
    domain::Message message = impl.make_message(domain::MessageKind::kChat);
    message.text = text;
    if (impl.config.udp_require_token) {
      if (impl.configured_token().empty()) {
        impl.log_line(LogKind::kError, "UDP 需要令牌，请先设置令牌");
        return;
      }
      message.stamp_ms = wall_ms();
      message.response = impl.udp_proof(message.stamp_ms, message.text);
    }
    if (!impl.send_udp_reliable(platform::Endpoint{host, port}, message)) {
      return;
    }
    impl.log_line(LogKind::kOutbound, "UDP -> " + host + ":" +
                                          std::to_string(port) + " " +
                                          one_line(text));
  });
  return {};
}

foundation::Result<void> NetConsole::send_text(std::string text) {
  return send_text_to(kAllPeers, std::move(text));
}

foundation::Result<void> NetConsole::send_text_to(std::size_t index,
                                                  std::string text) {
  if (text.empty()) {
    return foundation::Error(foundation::ErrorCode::kInvalidArgument,
                             "send_text: 内容为空");
  }
  Impl& impl = *impl_;
  impl.post([&impl, index, text = std::move(text)]() mutable {
    domain::Message message = impl.make_message(domain::MessageKind::kChat);
    message.text = text;
    message.channel = impl.primary_channel();

    bool any = false;
    for (std::size_t peer_index = 0; peer_index < impl.peers.size();
         ++peer_index) {
      if (index != kAllPeers && index != peer_index) continue;
      auto& peer = impl.peers[peer_index];
      if (!peer->handshaked) continue;
      if (!impl.peer_in_local_channels(*peer)) continue;
      if (impl.send_message(*peer, message)) any = true;
    }
    if (index == kAllPeers && impl.udp_socket && impl.has_udp_peer) {
      if (impl.config.udp_require_token) {
        if (impl.configured_token().empty()) {
          impl.log_line(LogKind::kError, "UDP 需要令牌，请先设置令牌");
          return;
        }
        message.stamp_ms = wall_ms();
        message.response = impl.udp_proof(message.stamp_ms, message.text);
      }
      if (impl.send_udp_reliable(impl.udp_peer, message)) any = true;
    }
    if (!any) {
      impl.log_line(LogKind::kError, "没有可发送的对端");
      return;
    }
    impl.log_line(LogKind::kOutbound, one_line(text));
  });
  return {};
}

foundation::Result<void> NetConsole::send_file(std::string path) {
  return send_file_to(kAllPeers, std::move(path));
}

foundation::Result<void> NetConsole::send_file_to(std::size_t index,
                                                  std::string path) {
  if (path.empty()) {
    return foundation::Error(foundation::ErrorCode::kInvalidArgument,
                             "send_file: 路径为空");
  }
  const std::filesystem::path file(path);
  const std::string name = file.filename().string();
  if (name.empty()) {
    return foundation::Error(foundation::ErrorCode::kInvalidArgument,
                             "send_file: 路径没有文件名");
  }
  Impl& impl = *impl_;
  {
    std::lock_guard<std::mutex> lock(impl.file_mutex);
    impl.file_jobs.push_back(
        Impl::FileJob{std::move(path), safe_file_name(name), index});
  }
  impl.file_cv.notify_one();
  return {};
}

void NetConsole::cancel_file(std::string transfer_id) {
  Impl& impl = *impl_;
  impl.post([&impl, transfer_id = std::move(transfer_id)]() mutable {
    for (auto& peer : impl.peers) {
      if (!peer->channel || peer->channel->closed()) continue;
      const std::string key = Impl::transfer_key(*peer, transfer_id);
      if (impl.find_transfer(key) == nullptr) continue;
      domain::Message cancel = impl.make_message(domain::MessageKind::kFileCancel);
      cancel.file_id = transfer_id;
      impl.send_message(*peer, cancel);
    }
    for (auto it = impl.transfers.begin(); it != impl.transfers.end();) {
      if ((*it)->id == transfer_id) {
        Impl::discard_transfer(**it);
        it = impl.transfers.erase(it);
      } else {
        ++it;
      }
    }
    impl.dirty = true;
    impl.log_line(LogKind::kInfo, "已取消文件传输 " + transfer_id);
  });
}

void NetConsole::set_download_directory(std::string directory) {
  Impl& impl = *impl_;
  {
    std::lock_guard<std::mutex> lock(impl.mutex);
    impl.download_directory = std::move(directory);
    impl.dirty = true;
  }
  impl.wakeup.notify_one();
}

void NetConsole::drop_peer(std::size_t index) {
  Impl& impl = *impl_;
  impl.post([&impl, index] {
    if (index >= impl.peers.size()) return;
    auto it = impl.peers.begin() + static_cast<std::ptrdiff_t>(index);
    if ((*it)->handshaked && !(*it)->room.empty()) {
      impl.broadcast_notice(**it, (*it)->name + " 离开 #" + (*it)->room);
    }
    if (impl.reactor && (*it)->token != 0) {
      impl.reactor->unwatch((*it)->token);
    }
    if ((*it)->channel) (*it)->channel->close();
    impl.log_line(LogKind::kInfo, "主动断开 " + (*it)->address);
    impl.peers.erase(it);
    // Dropping the peer of a client link is a deliberate stop, not a fault, so
    // do not let the reconnect timer undo it.
    if (impl.client_mode && impl.peers.empty()) {
      impl.client_mode = false;
      impl.reconnecting = false;
      impl.dirty = true;
    }
  });
}

void NetConsole::stop() {
  Impl& impl = *impl_;
  impl.post([&impl] {
    impl.teardown();
    impl.log_line(LogKind::kInfo, "已停止");
  });
}

void NetConsole::request_http(std::string method, std::string url,
                              std::string body) {
  Impl& impl = *impl_;
  {
    std::lock_guard<std::mutex> lock(impl.http_mutex);
    impl.http_jobs.push_back(
        Impl::HttpJob{std::move(method), std::move(url), std::move(body)});
  }
  impl.http_cv.notify_one();
}

void NetConsole::set_name(std::string name) {
  Impl& impl = *impl_;
  impl.post([&impl, name = std::move(name)]() mutable {
    impl.display_name = name;
    impl.dirty = true;
  });
}

void NetConsole::set_channel(std::string channel) {
  // A single channel is just the one-element case of the channel list.
  set_channels({std::move(channel)});
}

void NetConsole::set_channels(std::vector<std::string> channels) {
  impl_->set_display_channels(std::move(channels));
}

void NetConsole::stop_transport(TransportKind target) {
  Impl& impl = *impl_;
  impl.post([&impl, target] {
    const TransportKind before = impl.kind.load();
    impl.stop_server_transport(target);
    if (before != impl.kind.load()) {
      impl.log_line(LogKind::kInfo,
                    std::string("已停止 ") + to_string(target) + "，当前 " +
                        to_string(impl.kind.load()));
    }  });
}

void NetConsole::configure(NetConsoleConfig config) {
  Impl& impl = *impl_;
  impl.post([&impl, config = std::move(config)] {
    impl.config = config;
    impl.backoff = domain::Backoff(config.backoff);
  });
}

void NetConsole::set_token(std::string token) {
  Impl& impl = *impl_;
  {
    std::lock_guard<std::mutex> lock(impl.mutex);
    impl.access_token = std::move(token);
  }
}

void NetConsole::set_view_handler(ViewHandler handler) {
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->handler = std::move(handler);
    impl_->dirty = true;
  }
  impl_->wakeup.notify_one();
}

NetView NetConsole::view() const { return impl_->snapshot(); }

TransportKind NetConsole::transport() const noexcept {
  return impl_->kind.load();
}

bool NetConsole::running() const noexcept {
  return impl_->kind.load() != TransportKind::kNone;
}

}  // namespace apparch::application
