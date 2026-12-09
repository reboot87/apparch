#include "application/net_console.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <deque>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "domain/net/backoff.hpp"
#include "domain/net/frame.hpp"
#include "domain/net/heartbeat.hpp"
#include "foundation/diagnostics/log_format.hpp"
#include "platform/http.hpp"
#include "platform/socket.hpp"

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
constexpr std::size_t kMaxPeers = 8;
constexpr std::size_t kReceiveChunk = 8192;
constexpr int kIoTimeoutMs = 12;
constexpr int kConnectTimeoutMs = 3000;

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
    std::uint64_t frames_in = 0;
    std::uint64_t frames_out = 0;
    bool handshaked = false;
    bool dead = false;
  };

  struct HttpJob {
    std::string method;
    std::string url;
    std::string body;
  };

  foundation::LoggerPtr logger;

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
  std::string display_channel = "lobby";
  std::atomic<TransportKind> kind{TransportKind::kNone};

  // --- I/O thread owned ---------------------------------------------------
  std::thread io_thread;
  std::unique_ptr<platform::TcpListener> tcp_listener;
  std::unique_ptr<platform::PipeServer> pipe_server;
  std::unique_ptr<platform::UdpSocket> udp_socket;
  std::vector<std::unique_ptr<Peer>> peers;
  domain::Backoff backoff;
  std::mt19937 rng{std::random_device{}()};
  std::int64_t next_attempt_ms = 0;
  bool client_mode = false;
  bool pipe_client_mode = false;
  bool reconnecting = false;
  std::string target_host;
  std::uint16_t target_port = 0;
  std::string target_pipe;
  std::string local_text;
  std::uint64_t bytes_in = 0;
  std::uint64_t bytes_out = 0;
  std::uint64_t frames_in = 0;
  std::uint64_t frames_out = 0;
  bool has_udp_peer = false;
  platform::Endpoint udp_peer{};
  std::deque<NetLogLine> log_lines;
  std::uint64_t next_log_seq = 1;

  // --- HTTP thread owned --------------------------------------------------
  std::thread http_thread;
  std::mutex http_mutex;  // guards http_jobs only
  std::condition_variable http_cv;
  std::deque<HttpJob> http_jobs;
  bool http_stop = false;
  // The two fields below are read by the I/O thread while building the view and
  // written by the HTTP thread. They get their own lock, and no code ever holds
  // it together with `mutex`, so there is no lock ordering to get wrong.
  mutable std::mutex http_state_mutex;
  bool http_busy = false;
  std::string http_status_text;

  explicit Impl(foundation::LoggerPtr log) : logger(std::move(log)) {}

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
  // Called on the I/O thread only, with `mutex` held.

  NetView build_view() const {
    NetView view;
    view.transport = kind.load();
    view.name = display_name;
    view.channel = display_channel;
    view.local_text = local_text;
    view.bytes_in = bytes_in;
    view.bytes_out = bytes_out;
    view.frames_in = frames_in;
    view.frames_out = frames_out;
    view.error = last_error;
    {
      std::lock_guard<std::mutex> http_lock(http_state_mutex);
      view.http_busy = http_busy;
      view.http_status_text = http_status_text;
    }
    view.listening = (tcp_listener != nullptr) || (pipe_server != nullptr);
    view.reconnecting = reconnecting;

    for (const auto& peer : peers) {
      NetPeerInfo info;
      info.peer = peer->name.empty() ? peer->address
                                     : peer->name + "@" + peer->address;
      info.frames_in = peer->frames_in;
      info.frames_out = peer->frames_out;
      info.handshaked = peer->handshaked;
      view.peers.push_back(std::move(info));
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
        view.status_text = tcp_listener ? "监听中 " + local_text : "已停止";
        break;
      case TransportKind::kPipeServer:
        view.status_text = pipe_server ? "管道服务 " + local_text : "已停止";
        break;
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
      case TransportKind::kUdp:
        view.status_text = udp_socket ? "UDP 绑定 " + local_text : "已停止";
        break;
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
    policy.interval_ms = 1000;
    policy.missed_limit = 5;
    return policy;
  }

  domain::Message make_message(domain::MessageKind message_kind) const {
    domain::Message message;
    message.kind = message_kind;
    message.name = display_name;
    message.channel = display_channel;
    message.stamp_ms = wall_ms();
    return message;
  }

  bool send_message(Peer& peer, const domain::Message& message) {
    if (!peer.channel || peer.channel->closed()) return false;
    std::vector<std::uint8_t> framed;
    if (!domain::append_frame(framed, domain::encode_message(message))) {
      log_line(LogKind::kError, "消息过大，无法发送");
      return false;
    }
    auto sent = peer.channel->send(framed.data(), framed.size());
    if (!sent) {
      log_line(LogKind::kError, "发送失败：" + sent.error().message);
      return false;
    }
    bytes_out += sent.value();
    ++peer.frames_out;
    ++frames_out;
    return true;
  }

  void add_peer(std::unique_ptr<platform::ByteChannel> channel) {
    if (!channel) return;
    if (peers.size() >= kMaxPeers) {
      log_line(LogKind::kError,
               "拒绝连接：已达 " + std::to_string(kMaxPeers) + " 个上限");
      channel->close();
      return;
    }
    auto peer = std::make_unique<Peer>();
    peer->address = channel->peer_text();
    peer->channel = std::move(channel);
    peer->heartbeat = domain::HeartbeatMonitor(heartbeat_policy());
    peer->heartbeat.start(now_ms());
    log_line(LogKind::kInfo, "已连接 " + peer->address);

    Peer& reference = *peer;
    peers.push_back(std::move(peer));
    // Greet immediately so both sides log a name instead of a bare address.
    send_message(reference, make_message(domain::MessageKind::kHello));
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

  void attempt_connect(std::int64_t now) {
    reconnecting = false;

    foundation::Result<std::unique_ptr<platform::ByteChannel>> result =
        foundation::Error(foundation::ErrorCode::kInvalidState,
                          "attempt_connect: 没有目标");

    if (pipe_client_mode) {
      auto pipe = platform::pipe_connect(target_pipe, kConnectTimeoutMs);
      if (pipe) {
        result = std::unique_ptr<platform::ByteChannel>(std::move(pipe).take());
      } else {
        result = pipe.error();
      }
    } else {
      auto tcp = platform::tcp_connect({target_host, target_port},
                                       kConnectTimeoutMs);
      if (tcp) {
        result = std::unique_ptr<platform::ByteChannel>(std::move(tcp).take());
      } else {
        result = tcp.error();
      }
    }

    if (!result) {
      log_line(LogKind::kError, "连接失败：" + result.error().message);
      set_error(result.error().message);
      schedule_reconnect(now);
      if (backoff.exhausted()) {
        log_line(LogKind::kError, "已达最大重试次数，放弃");
        client_mode = false;
        reconnecting = false;
        dirty = true;
      }
      return;
    }

    backoff.reset();
    add_peer(std::move(result).take());
  }

  // ---- message handling --------------------------------------------------

  void handle_message(Peer& peer, const std::string& payload) {
    auto decoded = domain::decode_message(payload);
    if (!decoded) {
      log_line(LogKind::kError, "协议错误：" + decoded.error().message);
      return;
    }
    const domain::Message& message = decoded.value();
    const std::string who = peer.name.empty() ? peer.address : peer.name;

    switch (message.kind) {
      case domain::MessageKind::kHello: {
        peer.handshaked = true;
        if (!message.name.empty()) peer.name = message.name;
        log_line(LogKind::kInbound,
                 one_line(peer.name.empty() ? peer.address : peer.name) +
                     " 加入 #" +
                     (message.channel.empty() ? display_channel
                                              : message.channel));
        domain::Message welcome = make_message(domain::MessageKind::kWelcome);
        welcome.text = "欢迎，" + who;
        send_message(peer, welcome);
        break;
      }
      case domain::MessageKind::kWelcome:
        peer.handshaked = true;
        log_line(LogKind::kInbound, "服务器接受 name=" + message.name +
                                        " channel=" + message.channel);
        break;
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
      case domain::MessageKind::kChat:
        log_line(LogKind::kInbound,
                 one_line((message.name.empty() ? who : message.name) + ": " +
                          message.text));
        break;
      case domain::MessageKind::kNotice:
        log_line(LogKind::kInbound, one_line(message.text));
        break;
      case domain::MessageKind::kBye:
        log_line(LogKind::kInfo, who + " 已离开");
        peer.dead = true;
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
    std::uint8_t buffer[kReceiveChunk];
    // The first read may wait for the timer tick; the remaining rounds drain
    // whatever is already queued so a burst is not spread over many ticks.
    for (int round = 0; round < 4; ++round) {
      const platform::IoResult result = peer.channel->receive(
          buffer, sizeof(buffer), round == 0 ? kIoTimeoutMs : 0);
      if (result.status == platform::IoStatus::kTimeout) return;
      if (result.status == platform::IoStatus::kClosed) {
        peer.dead = true;
        return;
      }
      if (result.bytes == 0) return;
      bytes_in += result.bytes;
      peer.heartbeat.on_inbound(now_ms());
      peer.decoder.feed(buffer, result.bytes);
      if (!drain_frames(peer)) {
        peer.dead = true;
        return;
      }
    }
  }

  // ---- transport ticks ---------------------------------------------------

  void accept_tcp() {
    platform::AcceptResult result = tcp_listener->accept(kIoTimeoutMs);
    if (result.status == platform::AcceptStatus::kAccepted) {
      add_peer(std::move(result.connection));
    } else if (result.status == platform::AcceptStatus::kFailed) {
      log_line(LogKind::kError, "接受连接失败：" + result.error);
    }
  }

  void accept_pipe() {
    platform::AcceptResult result = pipe_server->accept(kIoTimeoutMs);
    if (result.status == platform::AcceptStatus::kAccepted) {
      add_peer(std::move(result.connection));
    } else if (result.status == platform::AcceptStatus::kFailed) {
      log_line(LogKind::kError, "管道接受失败：" + result.error);
    }
  }

  void drain_udp() {
    std::uint8_t buffer[kReceiveChunk];
    for (int round = 0; round < 8; ++round) {
      platform::Endpoint from;
      const platform::IoResult result = udp_socket->receive_from(
          buffer, sizeof(buffer), round == 0 ? kIoTimeoutMs : 0, &from);
      if (result.status != platform::IoStatus::kOk || result.bytes == 0) return;

      bytes_in += result.bytes;
      ++frames_in;
      has_udp_peer = true;
      udp_peer = from;

      const std::string payload(reinterpret_cast<const char*>(buffer),
                                result.bytes);
      auto decoded = domain::decode_message(payload);
      if (decoded && decoded.value().kind != domain::MessageKind::kUnknown) {
        const domain::Message& message = decoded.value();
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

  void tick() {
    const std::int64_t now = now_ms();

    if (tcp_listener) accept_tcp();
    if (pipe_server) accept_pipe();
    if (udp_socket) drain_udp();

    for (auto& peer : peers) {
      if (peer->channel && !peer->channel->closed()) read_peer(*peer);
    }

    reap_peers(now);

    if (client_mode && peers.empty()) {
      if (backoff.exhausted()) {
        client_mode = false;
        reconnecting = false;
        dirty = true;
      } else if (now >= next_attempt_ms) {
        attempt_connect(now);
      }
    }
  }

  void teardown() {
    for (auto& peer : peers) {
      if (peer->channel) peer->channel->close();
    }
    peers.clear();
    if (tcp_listener) {
      tcp_listener->close();
      tcp_listener.reset();
    }
    if (pipe_server) {
      pipe_server->close();
      pipe_server.reset();
    }
    if (udp_socket) {
      udp_socket->close();
      udp_socket.reset();
    }
    client_mode = false;
    pipe_client_mode = false;
    reconnecting = false;
    backoff.reset();
    next_attempt_ms = 0;
    local_text.clear();
    has_udp_peer = false;
    kind.store(TransportKind::kNone);
  }

  void run() {
    for (;;) {
      std::vector<Task> batch;
      bool should_stop = false;
      {
        std::unique_lock<std::mutex> lock(mutex);
        if (commands.empty() && idle()) {
          wakeup.wait_for(lock, std::chrono::milliseconds(100), [this] {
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
        http_busy = true;
        http_status_text = job.method + " " + job.url + " ...";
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
      auto response = platform::http_request(request);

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
        http_busy = false;
        http_status_text = outcome;
      }
      {
        std::lock_guard<std::mutex> lock(mutex);
        dirty = true;
      }
      wakeup.notify_one();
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
  impl_->http_thread = std::thread([this] { impl_->run_http(); });
}

NetConsole::~NetConsole() {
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
  if (impl_->http_thread.joinable()) impl_->http_thread.join();
}

foundation::Result<void> NetConsole::listen_tcp(std::uint16_t port) {
  auto bound = platform::TcpListener::bind({"", port});
  if (!bound) return bound.error();

  std::unique_ptr<platform::TcpListener> listener = std::move(bound).take();
  const std::uint16_t actual = listener->port();
  Impl& impl = *impl_;
  impl.post([&impl, listener = std::move(listener), actual]() mutable {
    impl.teardown();
    impl.kind.store(TransportKind::kTcpServer);
    impl.tcp_listener = std::move(listener);
    impl.local_text = ":" + std::to_string(actual);
    impl.log_line(LogKind::kInfo, "TCP 监听 " + impl.local_text);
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
    impl.teardown();
    impl.kind.store(TransportKind::kPipeServer);
    impl.pipe_server = std::move(server);
    impl.local_text = "pipe:" + name;
    impl.log_line(LogKind::kInfo, "管道服务 " + impl.local_text);
  });
  return {};
}

foundation::Result<void> NetConsole::bind_udp(std::uint16_t port) {
  auto bound = platform::UdpSocket::bind({"", port});
  if (!bound) return bound.error();

  std::unique_ptr<platform::UdpSocket> socket = std::move(bound).take();
  const std::uint16_t actual = socket->port();
  Impl& impl = *impl_;
  impl.post([&impl, socket = std::move(socket), actual]() mutable {
    impl.teardown();
    impl.kind.store(TransportKind::kUdp);
    impl.udp_socket = std::move(socket);
    impl.local_text = ":" + std::to_string(actual);
    impl.log_line(LogKind::kInfo, "UDP 绑定 " + impl.local_text);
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
    impl.teardown();
    impl.kind.store(TransportKind::kTcpClient);
    impl.client_mode = true;
    impl.pipe_client_mode = false;
    impl.target_host = host;
    impl.target_port = port;
    impl.backoff.reset();
    impl.next_attempt_ms = 0;
    impl.log_line(LogKind::kInfo,
                  "连接 " + host + ":" + std::to_string(port));
    impl.attempt_connect(now_ms());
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
    impl.teardown();
    impl.kind.store(TransportKind::kPipeClient);
    impl.client_mode = true;
    impl.pipe_client_mode = true;
    impl.target_pipe = name;
    impl.backoff.reset();
    impl.next_attempt_ms = 0;
    impl.log_line(LogKind::kInfo, "连接 pipe:" + name);
    impl.attempt_connect(now_ms());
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
    const std::string wire = domain::encode_message(message);
    auto sent = impl.udp_socket->send_to({host, port}, wire.data(), wire.size());
    if (!sent) {
      impl.log_line(LogKind::kError, "UDP 发送失败：" + sent.error().message);
      return;
    }
    impl.bytes_out += sent.value();
    ++impl.frames_out;
    impl.log_line(LogKind::kOutbound, "UDP -> " + host + ":" +
                                          std::to_string(port) + " " +
                                          one_line(text));
  });
  return {};
}

foundation::Result<void> NetConsole::send_text(std::string text) {
  if (text.empty()) {
    return foundation::Error(foundation::ErrorCode::kInvalidArgument,
                             "send_text: 内容为空");
  }
  Impl& impl = *impl_;
  impl.post([&impl, text = std::move(text)]() mutable {
    domain::Message message = impl.make_message(domain::MessageKind::kChat);
    message.text = text;

    bool any = false;
    for (auto& peer : impl.peers) {
      if (impl.send_message(*peer, message)) any = true;
    }
    if (impl.udp_socket && impl.has_udp_peer) {
      const std::string wire = domain::encode_message(message);
      auto sent =
          impl.udp_socket->send_to(impl.udp_peer, wire.data(), wire.size());
      if (sent) {
        impl.bytes_out += sent.value();
        ++impl.frames_out;
        any = true;
      }
    }
    if (!any) {
      impl.log_line(LogKind::kError, "没有可发送的对端");
      return;
    }
    impl.log_line(LogKind::kOutbound, one_line(text));
  });
  return {};
}

void NetConsole::drop_peer(std::size_t index) {
  Impl& impl = *impl_;
  impl.post([&impl, index] {
    if (index >= impl.peers.size()) return;
    auto it = impl.peers.begin() + static_cast<std::ptrdiff_t>(index);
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
  Impl& impl = *impl_;
  impl.post([&impl, channel = std::move(channel)]() mutable {
    impl.display_channel = channel;
    impl.dirty = true;
  });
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
