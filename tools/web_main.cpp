// Browser front end for the network console. Binds a local HTTP server and
// prints the URL; the page in the browser only renders NetView and forwards
// commands, so the console layer keeps every protocol decision.
//
//   apparch_web                     http://127.0.0.1:<free port>/
//   apparch_web --port 9000         fixed port
//   apparch_web --config file.ini   enable the /api/config persistence
//   apparch_web --auth-users users.ini
//                                   per-user login with roles and permissions
//   apparch_web --auth-users users.ini --session-file sessions.json
//                                   keep logins across a restart (OS secret store)
//   apparch_web --host 0.0.0.0 --auth-token secret --tls-pfx cert.p12
//                                   non-loopback bindings require auth and TLS

#include <chrono>
#include <cstdint>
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
      "              [--auth-token token] [--auth-users users.ini\n"
      "               --session-hours N --session-file sessions.json]\n"
      "              [--tls-cert cert.pem --tls-key key.pem]\n"
      "              [--tls-pfx cert.p12 --tls-pfx-password pw]\n"
      "非回环 --host 必须提供 --auth-token 或 --auth-users，以及 TLS 证书。\n"
      "用户库只存 PBKDF2 摘要；初始管理员需先用配置工具或 ini 文件创建。\n"
      "--session-file 让登录会话跨进程重启续接，令牌用系统密钥库加密，\n"
      "无系统密钥库的平台会拒绝该选项。\n");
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
    if (arg == "--auth-users" && index + 1U < args.size()) {
      options.auth_users_path = args.text[++index];
      continue;
    }
    if (arg == "--session-hours" && index + 1U < args.size()) {
      options.session_ttl_seconds =
          static_cast<std::int64_t>(std::strtoll(args.text[++index].c_str(),
                                                 nullptr, 10)) *
          60 * 60;
      continue;
    }
    if (arg == "--session-file" && index + 1U < args.size()) {
      options.session_path = args.text[++index];
      continue;
    }
    if (arg == "--tls-cert" && index + 1U < args.size()) {
      options.tls_cert_file = args.text[++index];
      options.tls_enabled = true;
      continue;
    }
    if (arg == "--tls-key" && index + 1U < args.size()) {
      options.tls_key_file = args.text[++index];
      options.tls_enabled = true;
      continue;
    }
    if (arg == "--tls-pfx" && index + 1U < args.size()) {
      options.tls_pfx_file = args.text[++index];
      options.tls_enabled = true;
      continue;
    }
    if (arg == "--tls-pfx-password" && index + 1U < args.size()) {
      options.tls_pfx_password = args.text[++index];
      options.tls_enabled = true;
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
  const std::string host =
      options.host.empty() ? std::string("127.0.0.1") : options.host;
  std::printf("apparch 网页控制台：%s://%s:%u/\n",
              options.tls_enabled ? "https" : "http", host.c_str(),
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
