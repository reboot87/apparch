// Browser front end for the network console. Binds a local HTTP server and
// prints the URL; the page in the browser only renders NetView and forwards
// commands, so the console layer keeps every protocol decision.
//
//   apparch_web                     http://127.0.0.1:<free port>/
//   apparch_web --port 9000         fixed port
//   apparch_web --config file.ini   enable the /api/config persistence
//   apparch_web --host 0.0.0.0 --auth-token secret
//                                   required for any non-loopback binding

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>

#include "application/net_console.hpp"
#include "foundation/system/command_line.hpp"
#include "ui/web/web_console.hpp"

namespace {

int usage() {
  std::printf(
      "用法:\n"
      "  apparch_web [--port N] [--host 127.0.0.1] [--config file.ini]\n"
      "              [--auth-token token]\n"
      "非回环 --host 必须提供 --auth-token。\n");
  return 2;
}

}  // namespace

int main(int argc, char** argv) {
  const auto args = apparch::foundation::command_line(argc, argv);
  apparch::ui::WebConsoleOptions options;
  for (std::size_t index = 1; index < args.size(); ++index) {
    const std::string& arg = args.text[index];
    if (arg == "--help") return usage();
    if (arg == "--port" && index + 1U < args.size()) {
      options.port = static_cast<std::uint16_t>(
          std::strtoul(args.text[++index].c_str(), nullptr, 10));
      continue;
    }
    if (arg == "--host" && index + 1U < args.size()) {
      options.host = args.text[++index];
      continue;
    }
    if (arg == "--config" && index + 1U < args.size()) {
      options.config_path = args.text[++index];
      continue;
    }
    if (arg == "--auth-token" && index + 1U < args.size()) {
      options.auth_token = args.text[++index];
      continue;
    }
    return usage();
  }

  apparch::application::NetConsole console;
  apparch::ui::WebConsoleServer server(console);
  const auto started = server.start(options);
  if (!started) {
    std::fprintf(stderr, "无法启动网页服务：%s\n",
                 started.error().message.c_str());
    return 1;
  }
  std::printf("apparch 网页控制台：http://%s:%u/\n", options.host.c_str(),
              static_cast<unsigned>(server.port()));
  std::printf("按 Ctrl+C 退出。\n");
  std::fflush(stdout);
  while (server.running()) {
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
  }
  server.stop();
  console.stop();
  return 0;
}
