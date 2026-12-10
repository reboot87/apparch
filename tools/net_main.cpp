// Network console entry point.
//
// The GUI is Win32-only. Everything the window does is also reachable
// headlessly, so CI and shell users can verify the whole communication stack
// without a desktop:
//
//   apparch_net              窗口
//   apparch_net --selftest   同一进程内跑通 TCP / UDP / 命名管道
//   apparch_net --http URL   打印一次 HTTP 请求结果

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>

#include "application/net_console.hpp"
#include "foundation/diagnostics/log.hpp"
#include "foundation/system/command_line.hpp"
#include "ui/app.hpp"

namespace {

using apparch::application::NetConsole;
using apparch::application::NetView;

void print_usage() {
  std::printf(
      "用法:\n"
      "  apparch_net                打开网络控制台窗口\n"
      "  apparch_net --selftest     进程内自检 TCP / UDP / 命名管道\n"
      "  apparch_net --http URL     发起一次 HTTP 请求并打印结果\n"
      "  apparch_net --protocol   打印线上协议与限制\n"
      "  apparch_net --help\n");
}

// Polls the console's published view. The console publishes at most every
// 60 ms, so a 20 ms poll gives a prompt answer without busy-waiting.
template <typename Predicate>
bool wait_until(NetConsole& console, Predicate predicate, int timeout_ms) {
  const int step_ms = 20;
  for (int waited = 0; waited <= timeout_ms; waited += step_ms) {
    if (predicate(console.view())) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(step_ms));
  }
  return predicate(console.view());
}

// "监听中 :9000" -> 9000. Returns 0 when the view does not carry a port yet.
std::uint16_t parse_bound_port(const std::string& local_text) {
  const std::size_t colon = local_text.rfind(':');
  if (colon == std::string::npos || colon + 1 >= local_text.size()) return 0;
  int value = 0;
  for (std::size_t index = colon + 1; index < local_text.size(); ++index) {
    const char c = local_text[index];
    if (c < '0' || c > '9') return 0;
    value = value * 10 + (c - '0');
    if (value > 65535) return 0;
  }
  return static_cast<std::uint16_t>(value);
}

bool handshaked(const NetView& view) {
  if (view.peers.empty()) return false;
  for (const auto& peer : view.peers) {
    if (!peer.handshaked) return false;
  }
  return true;
}

bool log_contains(const NetView& view, const std::string& needle) {
  for (const auto& line : view.log) {
    if (line.text.find(needle) != std::string::npos) return true;
  }
  return false;
}

void print_log_tail(const NetView& view, std::size_t count) {
  const std::size_t begin =
      view.log.size() > count ? view.log.size() - count : 0;
  for (std::size_t index = begin; index < view.log.size(); ++index) {
    std::printf("    [%s] %s\n", view.log[index].time_text.c_str(),
                view.log[index].text.c_str());
  }
}

int fail(const char* step, const NetView& view) {
  std::fprintf(stderr, "失败: %s\n", step);
  std::fprintf(stderr, "状态: %s\n", view.status_text.c_str());
  print_log_tail(view, 8);
  return 1;
}

void print_protocol() {
  std::printf(
      "线上协议 v1（UTF-8）\n"
      "  流传输（TCP / 命名管道）：4 字节大端长度 + payload，单帧上限由\n"
      "    NetConsoleConfig::max_frame_bytes 决定，默认 1 MiB。\n"
      "  UDP：一个报文一条消息，默认上限 1200 B；不分片、不重组、不重传。\n"
      "       报文携带带时间戳的 HMAC 证明；过期、改包与重放都会被丢弃。\n"
      "  消息头：v1 kind=<类型> [name=<名字>] [channel=<频道>]\n"
      "          [token=<旧版令牌>] [challenge=<随机挑战>] [response=<HMAC>]\n"
      "          [ts=<Unix 毫秒>]\\n<body>\n"
      "  头值中的 %%、空格、=、CR、LF、TAB 使用 %%XX 转义；body 原样传递，\n"
      "  可包含换行。\n"
      "  类型：hello welcome auth auth_ok ping pong chat notice bye\n"
      "        file_offer file_chunk file_ack file_cancel；未知类型忽略。\n"
      "  chat 由服务端按 channel 转发给同频道其他成员，不回显给发送者；\n"
      "  不同 channel 互不可见，重名成员自动追加 -2/-3 后缀。\n"
      "  notice 的 sys=1 表示系统消息；客户端只信任服务端发来的 sys 标记。\n"
      "  文件传输：file_offer 携带 fid/fname/fsize/sha，接收端逐块回 file_ack；\n"
      "  file_chunk 的 body 是原始字节，完成后校验 SHA-256 再原子落盘。\n"
      "  令牌认证：服务端 welcome 带随机 challenge 与证明，客户端 auth 回传\n"
      "  绑定双方挑战的 HMAC-SHA-256，服务端 auth_ok 再证明一次；令牌本身\n"
      "  从不上线。连续失败达到上限会临时拉黑该连接，防止在线爆破。\n"
      "  HTTP/1.1：支持重定向、Set-Cookie、gzip/deflate、keep-alive、IPv6\n"
      "  字面量与可选 HTTP 代理；链接 TLS 后端时支持 https，证书校验默认开启，\n"
      "  没有后端时返回 kNotConfigured，绝不降级成明文。\n"
      "  命名管道仅允许 SYSTEM、Administrators 与当前用户；POSIX socket 0600。\n");
}

// --- self test -------------------------------------------------------------

int selftest_tcp(apparch::foundation::LoggerPtr logger) {
  NetConsole server(logger);
  NetConsole client(logger);
  server.set_name("server");
  server.set_channel("lobby");
  client.set_name("client");
  client.set_channel("lobby");

  if (!server.listen_tcp(0)) {
    std::fprintf(stderr, "TCP 监听失败: %s\n",
                 server.view().error.c_str());
    return 1;
  }
  std::uint16_t port = 0;
  if (!wait_until(server, [&port](const NetView& view) {
        port = parse_bound_port(view.local_text);
        return port != 0;
      },
      2000)) {
    return fail("TCP 绑定端口", server.view());
  }
  std::printf("TCP 服务端监听 :%u\n", static_cast<unsigned>(port));

  if (!client.connect_tcp("127.0.0.1", port)) {
    std::fprintf(stderr, "TCP 连接参数无效\n");
    return 1;
  }
  if (!wait_until(client, [](const NetView& view) { return handshaked(view); },
                  3000)) {
    return fail("TCP 客户端连接", client.view());
  }
  if (!wait_until(server, [](const NetView& view) { return handshaked(view); },
                  3000)) {
    return fail("TCP 服务端接受连接", server.view());
  }
  std::printf("TCP 双端已连接\n");

  client.send_text("hello over tcp");
  if (!wait_until(server, [](const NetView& view) {
        return log_contains(view, "hello over tcp");
      },
      3000)) {
    return fail("TCP 消息投递", server.view());
  }
  std::printf("TCP 消息投递成功，服务端 frames_in=%llu\n",
              static_cast<unsigned long long>(server.view().frames_in));

  // The server answers through the same framed path, which exercises the
  // reverse direction and the handshake message pair.
  server.send_text("ack from server");
  if (!wait_until(client, [](const NetView& view) {
        return log_contains(view, "ack from server");
      },
      3000)) {
    return fail("TCP 反向消息投递", client.view());
  }
  std::printf("TCP 反向投递成功\n");

  server.stop();
  client.stop();
  return 0;
}

int selftest_udp(apparch::foundation::LoggerPtr logger) {
  NetConsole receiver(logger);
  NetConsole sender(logger);
  receiver.set_name("udp-receiver");
  sender.set_name("udp-sender");
  // UDP now carries the same shared secret as stream handshakes.
  receiver.set_token("selftest-udp");
  sender.set_token("selftest-udp");

  if (!receiver.bind_udp(0)) {
    std::fprintf(stderr, "UDP 绑定失败\n");
    return 1;
  }
  std::uint16_t port = 0;
  if (!wait_until(receiver, [&port](const NetView& view) {
        port = parse_bound_port(view.local_text);
        return port != 0;
      },
      2000)) {
    return fail("UDP 绑定端口", receiver.view());
  }
  std::printf("UDP 接收端绑定 :%u\n", static_cast<unsigned>(port));

  if (!sender.bind_udp(0)) {
    std::fprintf(stderr, "UDP 发送端绑定失败\n");
    return 1;
  }
  if (!wait_until(sender,
                  [](const NetView& view) {
                    return !view.local_text.empty();
                  },
                  2000)) {
    return fail("UDP 发送端绑定", sender.view());
  }

  sender.send_datagram("127.0.0.1", port, "hello over udp");
  if (!wait_until(receiver, [](const NetView& view) {
        return log_contains(view, "hello over udp");
      },
      3000)) {
    return fail("UDP 报文投递", receiver.view());
  }
  std::printf("UDP 报文投递成功\n");

  receiver.stop();
  sender.stop();
  return 0;
}

int selftest_pipe(apparch::foundation::LoggerPtr logger) {
  const std::string name = "apparch-selftest";
  NetConsole server(logger);
  NetConsole client(logger);
  server.set_name("pipe-server");
  client.set_name("pipe-client");

  if (!server.listen_pipe(name)) {
    std::fprintf(stderr, "命名管道监听失败: %s\n",
                 server.view().error.c_str());
    return 1;
  }
  if (!wait_until(server,
                  [](const NetView& view) { return view.listening; }, 2000)) {
    return fail("命名管道监听", server.view());
  }

  if (!client.connect_pipe(name)) {
    std::fprintf(stderr, "命名管道连接参数无效\n");
    return 1;
  }
  if (!wait_until(client, [](const NetView& view) { return handshaked(view); },
                  4000)) {
    return fail("命名管道连接", client.view());
  }
  if (!wait_until(server, [](const NetView& view) { return handshaked(view); },
                  4000)) {
    return fail("命名管道接受连接", server.view());
  }
  std::printf("命名管道双端已连接\n");

  client.send_text("hello over pipe");
  if (!wait_until(server, [](const NetView& view) {
        return log_contains(view, "hello over pipe");
      },
      3000)) {
    return fail("命名管道消息投递", server.view());
  }
  std::printf("命名管道消息投递成功\n");

  server.stop();
  client.stop();
  return 0;
}

int run_selftest(apparch::foundation::LoggerPtr logger) {
  std::printf("== TCP ==\n");
  if (const int code = selftest_tcp(logger); code != 0) return code;
  std::printf("== UDP ==\n");
  if (const int code = selftest_udp(logger); code != 0) return code;
  std::printf("== 命名管道 ==\n");
  if (const int code = selftest_pipe(logger); code != 0) return code;
  std::printf("\n全部通信自检通过\n");
  return 0;
}

int run_http(apparch::foundation::LoggerPtr logger, const std::string& url) {
  NetConsole console(logger);
  console.request_http("GET", url, "");
  if (!wait_until(console,
                  [](const NetView& view) {
                    return !view.http_busy && !view.http_status_text.empty();
                  },
                  15000)) {
    std::fprintf(stderr, "HTTP 请求超时\n");
    return 1;
  }
  const NetView view = console.view();
  std::printf("%s\n", view.http_status_text.c_str());
  print_log_tail(view, 4);
  return view.http_status_text.rfind("失败", 0) == 0 ? 1 : 0;
}

}  // namespace

int main(int argc, char** argv) {
  bool selftest = false;
  bool protocol = false;
  std::string http_url;

  const apparch::foundation::CommandLine line =
      apparch::foundation::command_line(argc, argv);
  for (std::size_t index = 1; index < line.size(); ++index) {
    const std::string& argument = line.text[index];
    if (argument == "--selftest") {
      selftest = true;
    } else if (argument == "--http") {
      if (index + 1 >= line.size()) {
        std::fprintf(stderr, "--http 需要 URL\n");
        return 1;
      }
      http_url = line.text[++index];
    } else if (argument == "--protocol") {
      protocol = true;
    } else if (argument == "--help" || argument == "-h") {
      print_usage();
      return 0;
    } else {
      std::fprintf(stderr, "未知选项: %s\n", argument.c_str());
      print_usage();
      return 1;
    }
  }

  apparch::foundation::LoggerRegistry loggers;
  auto logger = loggers.create("net");
  logger->set_pattern("[%n][%l] %v");

  if (protocol) {
    print_protocol();
    return 0;
  }
  if (selftest) return run_selftest(logger);
  if (!http_url.empty()) return run_http(logger, http_url);

  apparch::application::NetConsole console(logger);
  apparch::ui::NetConsoleOptions options;
  return apparch::ui::run_net_console(console, options);
}
