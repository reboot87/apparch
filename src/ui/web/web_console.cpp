#include "ui/web/web_console.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "foundation/diagnostics/metrics_export.hpp"
#include "foundation/system/file.hpp"
#include "foundation/text/json.hpp"
#include "platform/secret_store.hpp"
#include "platform/socket.hpp"
#include "platform/tls.hpp"

namespace apparch::ui {

using foundation::Error;
using foundation::ErrorCode;
using foundation::JsonValue;
using foundation::Result;

namespace {

const char* log_kind_text(application::LogKind kind) noexcept {
  switch (kind) {
    case application::LogKind::kInbound: return "in";
    case application::LogKind::kOutbound: return "out";
    case application::LogKind::kError: return "error";
    case application::LogKind::kInfo: break;
  }
  return "info";
}

// Matches application::to_string(TransportKind), which is the token shared
// with persisted settings and the view JSON.
application::TransportKind parse_transport(std::string_view text) {
  if (text == "tcp-server") return application::TransportKind::kTcpServer;
  if (text == "tcp-client") return application::TransportKind::kTcpClient;
  if (text == "udp") return application::TransportKind::kUdp;
  if (text == "pipe-server") return application::TransportKind::kPipeServer;
  if (text == "pipe-client") return application::TransportKind::kPipeClient;
  return application::TransportKind::kNone;
}

std::uint16_t parse_port(const JsonValue& value) {
  const std::int64_t parsed = value.as_int(0);
  if (parsed < 0 || parsed > 65535) return 0;
  return static_cast<std::uint16_t>(parsed);
}

JsonValue view_json(const application::NetView& view) {
  JsonValue root = JsonValue::object();
  root.set("transport", application::to_string(view.transport));
  root.set("listening", view.listening);
  root.set("connected", view.connected);
  root.set("reconnecting", view.reconnecting);
  root.set("name", view.name);
  // `channel` stays the primary channel so older pages keep working; the full
  // list is exposed as `channels` plus a display-ready `channel_text`.
  root.set("channel", view.channels.empty() ? std::string()
                                            : view.channels.front());
  JsonValue channels = JsonValue::array();
  for (const std::string& channel : view.channels) {
    channels.push_back(JsonValue(channel));
  }
  root.set("channels", std::move(channels));
  root.set("channel_text", view.channel_text);
  root.set("status", view.status_text);
  root.set("local", view.local_text);
  root.set("rtt", view.rtt_text);
  root.set("bytes_in", static_cast<std::int64_t>(view.bytes_in));
  root.set("bytes_out", static_cast<std::int64_t>(view.bytes_out));
  root.set("frames_in", static_cast<std::int64_t>(view.frames_in));
  root.set("frames_out", static_cast<std::int64_t>(view.frames_out));
  root.set("udp_pending", static_cast<std::int64_t>(view.udp_pending));
  root.set("udp_retransmits",
           static_cast<std::int64_t>(view.udp_retransmits));
  root.set("http_busy", view.http_busy);
  root.set("http_status", view.http_status_text);
  root.set("error", view.error);

  JsonValue peers = JsonValue::array();
  for (const auto& peer : view.peers) {
    JsonValue item = JsonValue::object();
    item.set("peer", peer.peer);
    item.set("name", peer.name);
    item.set("channel", peer.channel);
    item.set("frames_in", static_cast<std::int64_t>(peer.frames_in));
    item.set("frames_out", static_cast<std::int64_t>(peer.frames_out));
    item.set("handshaked", peer.handshaked);
    peers.push_back(std::move(item));
  }
  root.set("peers", std::move(peers));

  JsonValue transfers = JsonValue::array();
  for (const auto& transfer : view.transfers) {
    JsonValue item = JsonValue::object();
    item.set("id", transfer.id);
    item.set("name", transfer.name);
    item.set("peer", transfer.peer);
    item.set("size", static_cast<std::int64_t>(transfer.size));
    item.set("done", static_cast<std::int64_t>(transfer.done));
    item.set("outbound", transfer.outbound);
    item.set("state", transfer.state);
    transfers.push_back(std::move(item));
  }
  root.set("transfers", std::move(transfers));

  JsonValue log = JsonValue::array();
  for (const auto& line : view.log) {
    JsonValue item = JsonValue::object();
    item.set("seq", static_cast<std::int64_t>(line.seq));
    item.set("time", line.time_text);
    item.set("kind", log_kind_text(line.kind));
    item.set("text", line.text);
    log.push_back(std::move(item));
  }
  root.set("log", std::move(log));
  return root;
}

JsonValue settings_json(const application::NetConsoleSettings& settings) {
  JsonValue root = JsonValue::object();
  root.set("transport", application::to_string(settings.transport));
  root.set("host", settings.host);
  root.set("port", settings.port);
  root.set("name", settings.name);
  root.set("channel", settings.channel);
  // The settings field is one comma-separated string; echo both shapes so the
  // page can bind either a text input or a chip list.
  JsonValue channels = JsonValue::array();
  for (const std::string& channel : application::split_channels(settings.channel)) {
    channels.push_back(JsonValue(channel));
  }
  root.set("channels", std::move(channels));
  root.set("token", settings.token);
  root.set("http_method", settings.http_method);
  root.set("http_url", settings.http_url);
  root.set("tls_enable", settings.tls_enable);
  root.set("tls_verify", settings.tls_verify);
  root.set("tls_ca", settings.tls_ca);
  root.set("tls_cert", settings.tls_cert);
  root.set("tls_key", settings.tls_key);
  root.set("tls_server", settings.tls_server);
  root.set("tls_pfx_file", settings.tls_pfx_file);
  // The password is deliberately not echoed: it lives in the OS secret store.
  return root;
}

application::NetConsoleSettings settings_from_json(const JsonValue& value) {
  application::NetConsoleSettings settings;
  settings.transport = parse_transport(value["transport"].as_string());
  settings.host = value["host"].as_string();
  settings.port = value["port"].as_string();
  settings.name = value["name"].as_string();
  settings.channel = value["channel"].as_string();
  settings.token = value["token"].as_string();
  settings.http_method = value["http_method"].as_string("GET");
  settings.http_url = value["http_url"].as_string();
  settings.tls_enable = value["tls_enable"].as_bool(false);
  settings.tls_verify = value["tls_verify"].as_bool(true);
  settings.tls_ca = value["tls_ca"].as_string();
  settings.tls_cert = value["tls_cert"].as_string();
  settings.tls_key = value["tls_key"].as_string();
  settings.tls_server = value["tls_server"].as_string();
  settings.tls_pfx_file = value["tls_pfx_file"].as_string();
  return settings;
}

bool is_loopback_host(std::string_view host) {
  return host.empty() || host == "localhost" || host == "127.0.0.1" ||
         host == "::1";
}

std::string trim_header_value(std::string_view value) {
  const std::size_t begin = value.find_first_not_of(" \t");
  if (begin == std::string_view::npos) return {};
  const std::size_t end = value.find_last_not_of(" \t");
  return std::string(value.substr(begin, end - begin + 1U));
}

bool token_equals(std::string_view left, std::string_view right) {
  if (left.size() != right.size()) return false;
  unsigned char difference = 0U;
  for (std::size_t i = 0; i < left.size(); ++i) {
    difference = static_cast<unsigned char>(
        difference | (static_cast<unsigned char>(left[i]) ^
                      static_cast<unsigned char>(right[i])));
  }
  return difference == 0U;
}

std::string html_page(bool auth_required) {
  std::string page = R"HTML(<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>apparch 网络控制台</title>
<style>
body{font-family:system-ui,sans-serif;margin:0;background:#10131a;color:#e7e9ee}
header{padding:10px 16px;background:#1b2030;font-size:16px}
section{padding:8px 16px} fieldset{border:1px solid #343b4f;margin:8px 0}
label{display:inline-block;min-width:92px} input,select{background:#22283a;color:inherit;border:1px solid #3d465e;padding:3px 6px}
button{background:#2f6fed;color:#fff;border:0;padding:5px 12px;margin:2px;cursor:pointer}
table{border-collapse:collapse;width:100%} td,th{border-bottom:1px solid #2b3143;padding:3px 6px;text-align:left}
#status{color:#8fd6a0} #log{height:220px;overflow:auto;font-family:monospace;font-size:12px}
.error{color:#ff8b8b} .out{color:#8ecbff} .in{color:#a9e6a0}
#account{float:right;font-size:13px;color:#b9c7e8}
</style></head><body>
<header>apparch 网络控制台 <span id="status"></span><span id="account"></span></header>
<section>
<fieldset><legend>账户</legend>
<label>用户</label><input id="login_user"><label>密码</label><input id="login_pass" type="password">
<button onclick="login()">登录</button><button onclick="logout()">注销</button>
<label>访问令牌</label><input id="access_token" type="password" placeholder="共享令牌或会话令牌">
<button onclick="setToken()">应用令牌</button><span id="identity"></span>
</fieldset>
<fieldset><legend>连接</legend>
<label>传输</label><select id="transport"><option value="tcp-server">TCP 服务端</option>
<option value="tcp-client">TCP 客户端</option><option value="udp">UDP</option>
<option value="pipe-server">管道服务端</option><option value="pipe-client">管道客户端</option></select>
<label>主机</label><input id="host" value="127.0.0.1"><label>端口</label><input id="port" value="9000">
<label>名称</label><input id="name"><label>频道</label><input id="channel"><label>对端令牌</label><input id="token" type="password">
<button onclick="act('listen_tcp')">监听 TCP</button><button onclick="act('bind_udp')">绑定 UDP</button>
<button onclick="act('connect_tcp')">连接 TCP</button><button onclick="act('stop')">停止</button>
</fieldset>
<fieldset><legend>TLS</legend><label>启用</label><input id="tls_enable" type="checkbox">
<label>校验</label><input id="tls_verify" type="checkbox" checked><label>CA</label><input id="tls_ca">
<label>证书</label><input id="tls_cert"><label>私钥</label><input id="tls_key">
<label>SNI</label><input id="tls_server"><label>PFX</label><input id="tls_pfx_file">
<button onclick="saveConfig()">保存配置</button><button onclick="loadConfig()">加载配置</button>
</fieldset>
<fieldset><legend>消息</legend><input id="message" size="60" onkeydown="if(event.key==='Enter')act('send_text')">
<button onclick="act('send_text')">发送</button><input id="file" size="40" placeholder="文件路径"><button onclick="act('send_file')">发送文件</button>
</fieldset>
<fieldset><legend>管理</legend>
<button onclick="loadUsers()">用户列表</button><button onclick="loadAudit()">审计日志</button>
<label>新用户</label><input id="new_user"><label>角色</label><input id="new_role" value="viewer">
<label>密码</label><input id="new_pass" type="password"><button onclick="addUser()">添加用户</button>
<div id="users"></div><div id="audit"></div>
</fieldset>
</section>
<section><div id="peers"></div><div id="transfers"></div><div id="log"></div></section>
<script>
const $=id=>document.getElementById(id);
const AUTH_REQUIRED=__APPARCH_AUTH_REQUIRED__;
let API_TOKEN=sessionStorage.getItem('apparchToken')||'';
if(AUTH_REQUIRED&&!API_TOKEN){API_TOKEN=prompt('请输入访问令牌（也可留空后用下方登录）')||'';
if(API_TOKEN)sessionStorage.setItem('apparchToken',API_TOKEN)}
let lastSeq=0,unauthorized=false;
async function api(path,body){const headers={};if(API_TOKEN)headers['X-AppArch-Token']=API_TOKEN;
if(body)headers['Content-Type']='application/json';
const r=await fetch(path,body?{method:'POST',headers,body:JSON.stringify(body)}:{headers});
if(r.status===401||r.status===403){unauthorized=true;API_TOKEN='';sessionStorage.removeItem('apparchToken');
$('status').textContent='会话已失效，请重新登录';throw new Error('unauthorized')}
return r.json()}
async function login(){try{const r=await api('/api/login',{user:$('login_user').value,password:$('login_pass').value});
if(r.ok&&r.token){API_TOKEN=r.token;unauthorized=false;sessionStorage.setItem('apparchToken',r.token);$('login_pass').value='';
await loadIdentity();if(!window.__eventsStarted)window.__eventsStarted=startEvents()}else alert(r.error||'登录失败')}catch(e){}}
async function logout(){await api('/api/logout',{});API_TOKEN='';sessionStorage.removeItem('apparchToken');await loadIdentity()}
function setToken(){API_TOKEN=$('access_token').value;if(API_TOKEN)sessionStorage.setItem('apparchToken',API_TOKEN);else sessionStorage.removeItem('apparchToken');loadIdentity()}
async function loadIdentity(){const r=await api('/api/identity');if(r.ok){$('identity').textContent=r.user+' / '+r.role+' ['+r.permissions+']';$('account').textContent=r.bearer?'共享令牌':(r.user||'未登录')}}
async function loadUsers(){const r=await api('/api/users');if(r.ok)$('users').innerHTML=rows(r.users,['name','role','enabled','permissions']);else alert(r.error)}
async function loadAudit(){const r=await api('/api/audit');if(r.ok){const es=r.entries.map(e=>({...e,time:new Date(e.time_ms).toLocaleString()}));$('audit').innerHTML=rows(es,['time','user','action','target','allowed','detail'])}else alert(r.error)}
async function addUser(){const r=await api('/api/users',{action:'add',name:$('new_user').value,role:$('new_role').value,password:$('new_pass').value});if(r.ok){$('new_pass').value='';loadUsers()}else alert(r.error)}
function fields(){return {transport:$('transport').value,host:$('host').value,port:$('port').value,name:$('name').value,
channel:$('channel').value,token:$('token').value,tls_enable:$('tls_enable').checked,tls_verify:$('tls_verify').checked,
tls_ca:$('tls_ca').value,tls_cert:$('tls_cert').value,tls_key:$('tls_key').value,tls_server:$('tls_server').value,tls_pfx_file:$('tls_pfx_file').value}}
async function act(action){const extra={};if(action==='send_text')extra.text=$('message').value;
if(action==='send_file')extra.path=$('file').value;
const r=await api('/api/action',{action,...extra,...fields()});if(!r.ok)alert(r.error);await refresh()}
async function saveConfig(){const r=await api('/api/config',fields());if(!r.ok)alert(r.error)}
async function loadConfig(){const r=await api('/api/config');if(r.ok){for(const k of Object.keys(r.settings))if($(k)){
const v=r.settings[k];if(typeof v==='boolean')$(k).checked=v;else $(k).value=v}}}
function rows(items,cols){return '<table><tr>'+cols.map(c=>'<th>'+c+'</th>').join('')+'</tr>'+items.map(i=>'<tr>'+cols.map(c=>'<td>'+(i[c]??'')+'</td>').join('')+'</tr>').join('')+'</table>'}
function applyView(v){$('status').textContent=v.status+' · '+v.local+
' · '+v.bytes_in+'B↓ '+v.bytes_out+'B↑'+(v.udp_pending?' · UDP 待确认 '+v.udp_pending+' 重传 '+v.udp_retransmits:'');
$('peers').innerHTML=rows(v.peers,['peer','name','channel','handshaked']);
$('transfers').innerHTML=rows(v.transfers,['name','size','done','state']);
for(const line of v.log){if(line.seq<=lastSeq)continue;lastSeq=line.seq;const d=document.createElement('div');
d.className=line.kind;d.textContent=line.time+' ['+line.kind+'] '+line.text;$('log').appendChild(d)}
$('log').scrollTop=$('log').scrollHeight}
async function refresh(){const r=await api('/api/view');if(r.ok)applyView(r.view);else $('status').textContent=r.error}
function startEvents(){if(!window.fetch||!window.TextDecoder)return false;
async function run(){if(unauthorized)return;
try{const r=await fetch('/api/events',{headers:{'X-AppArch-Token':API_TOKEN}});
if(r.status===401||r.status===403){unauthorized=true;API_TOKEN='';sessionStorage.removeItem('apparchToken');
$('status').textContent='会话已失效，请重新登录';return}
if(!r.ok||!r.body)throw new Error('sse');const reader=r.body.getReader();const decoder=new TextDecoder();let buffer='';
for(;;){const part=await reader.read();if(part.done)break;buffer+=decoder.decode(part.value,{stream:true});
let cut;while((cut=buffer.indexOf('\n\n'))>=0){const block=buffer.slice(0,cut);buffer=buffer.slice(cut+2);
for(const line of block.split('\n'))if(line.startsWith('data: ')){try{applyView(JSON.parse(line.slice(6)))}catch(e){}}}}}
catch(e){}if(!unauthorized)setTimeout(run,1000)}
run();return true}
loadIdentity().catch(()=>{});refresh().catch(()=>{}).then(()=>{if(!startEvents())setInterval(refresh,1000)});
</script></body></html>)HTML";
  const std::string placeholder = "__APPARCH_AUTH_REQUIRED__";
  const std::size_t at = page.find(placeholder);
  if (at != std::string::npos) {
    page.replace(at, placeholder.size(), auth_required ? "true" : "false");
  }
  return page;
}

std::string json_response(int status, std::string_view body,
                          std::string_view content_type) {
  std::string out = "HTTP/1.1 ";
  out += std::to_string(status);
  out += status == 200 ? " OK\r\n" : " Error\r\n";
  out += "Content-Type: ";
  out += content_type;
  out += "\r\nContent-Length: ";
  out += std::to_string(body.size());
  out += "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
  out.append(body);
  return out;
}

JsonValue error_json(std::string_view message) {
  JsonValue root = JsonValue::object();
  root.set("ok", false);
  root.set("error", std::string(message));
  return root;
}

JsonValue ok_json() {
  JsonValue root = JsonValue::object();
  root.set("ok", true);
  return root;
}

// Resolved caller for one request. An empty user means "not authenticated";
// `bearer` marks the legacy shared token so the UI can show its origin.
struct Identity {
  std::string user;
  std::string role;
  application::PermissionFlags permissions;
  bool bearer = false;

  bool authenticated() const noexcept { return !user.empty(); }
};

application::Permission permission_for_action(std::string_view action) {
  using application::Permission;
  if (action == "listen_tcp" || action == "bind_udp" ||
      action == "listen_pipe" || action == "connect_tcp" ||
      action == "connect_pipe" || action == "stop") {
    return Permission::kConnect;
  }
  if (action == "send_text" || action == "send_datagram") {
    return Permission::kSend;
  }
  if (action == "send_file" || action == "cancel_file" ||
      action == "set_download_directory") {
    return Permission::kTransfer;
  }
  if (action == "drop_peer") return Permission::kPeer;
  if (action == "request_http") return Permission::kHttp;
  // Unknown actions are rejected by run_action; no extra permission needed.
  return Permission::kNone;
}

JsonValue identity_json(const Identity& identity) {
  JsonValue root = ok_json();
  root.set("user", identity.user);
  root.set("role", identity.role);
  root.set("permissions",
           application::permissions_to_string(identity.permissions));
  root.set("bearer", identity.bearer);
  root.set("authenticated", identity.authenticated());
  return root;
}

JsonValue audit_entries_json(
    const std::vector<application::AuditEntry>& entries) {
  JsonValue array = JsonValue::array();
  for (const application::AuditEntry& entry : entries) {
    JsonValue item = JsonValue::object();
    item.set("time_ms", entry.time_ms);
    item.set("user", entry.user);
    item.set("action", entry.action);
    item.set("target", entry.target);
    item.set("allowed", entry.allowed);
    item.set("detail", entry.detail);
    array.push_back(std::move(item));
  }
  return array;
}

JsonValue string_array_json(const std::vector<std::string>& values) {
  JsonValue array = JsonValue::array();
  for (const std::string& value : values) array.push_back(JsonValue(value));
  return array;
}

JsonValue users_json(const std::vector<application::AuthUser>& users) {
  JsonValue array = JsonValue::array();
  for (const application::AuthUser& user : users) {
    JsonValue item = JsonValue::object();
    item.set("name", user.name);
    item.set("role", user.role);
    item.set("enabled", user.enabled);
    // Never expose the password hash, even though it is only a PBKDF2 digest.
    item.set("permissions", application::permissions_to_string(
                                application::role_permissions(user.role)));
    array.push_back(std::move(item));
  }
  return array;
}

}  // namespace

struct WebConsoleServer::Impl {
  explicit Impl(application::NetConsole& console) : console(console) {}

  application::NetConsole& console;
  std::unique_ptr<platform::TcpListener> listener;
  std::thread worker;
  std::atomic<bool> running{false};
  std::uint16_t bound_port = 0;
  int receive_timeout_ms = 250;
  std::string config_path;
  std::filesystem::path session_path;
  bool sessions_persistent = false;
  foundation::MetricsRegistry* metrics = nullptr;
  std::string auth_token;
  std::unique_ptr<application::AuthStore> auth_store;
  std::unique_ptr<application::SessionManager> sessions;
  std::unique_ptr<application::AuditLog> audit;
  bool tls_enabled = false;
  platform::TlsOptions tls_options;

  struct SseClient {
    std::unique_ptr<platform::ByteChannel> channel;
    std::string pending;
  };
  std::thread event_worker;
  std::mutex sse_mutex;
  std::vector<std::unique_ptr<SseClient>> sse_clients;

  bool auth_required() const noexcept {
    return !auth_token.empty() || auth_store != nullptr;
  }

  // Writes all live sessions to `session_path`, encrypting each token with the
  // OS secret store so the file never holds a usable bearer token. Failures are
  // surfaced to the caller; a session already created in memory stays valid.
  Result<void> save_sessions() const {
    if (!sessions_persistent || !sessions) return {};
    JsonValue root;
    root.set("version", JsonValue(1));
    JsonValue array;
    for (const application::PersistedSession& session :
         sessions->export_sessions()) {
      auto protected_token = platform::protect_secret(session.token);
      if (!protected_token) return protected_token.error();
      JsonValue entry;
      entry.set("token", JsonValue(std::move(protected_token).take()));
      entry.set("user", JsonValue(session.user));
      entry.set("expires", JsonValue(session.expires_at_ms));
      array.push_back(std::move(entry));
    }
    root.set("sessions", std::move(array));
    return foundation::atomic_write(session_path, root.dump());
  }

  // Restores previously persisted sessions. A missing file is an empty store.
  // Any bad entry is skipped rather than aborting all sessions.
  Result<void> load_sessions() {
    if (!sessions_persistent || !sessions) return {};
    auto exists = foundation::file_exists(session_path);
    if (!exists) return exists.error();
    if (!exists.value()) return {};
    auto text = foundation::read_file(session_path);
    if (!text) return text.error();
    if (text.value().empty()) return {};
    auto parsed = JsonValue::parse(text.value());
    if (!parsed) return parsed.error();
    std::vector<application::PersistedSession> restored;
    const JsonValue& array = parsed.value()["sessions"];
    const std::size_t count = array.size();
    for (std::size_t i = 0; i < count; ++i) {
      const JsonValue& entry = array[i];
      auto token = platform::unprotect_secret(entry["token"].as_string());
      if (!token) continue;  // cipher text from another user/machine or corrupt
      restored.push_back(application::PersistedSession{
          std::move(token).take(), entry["user"].as_string(),
          entry["expires"].as_int()});
    }
    sessions->import_sessions(restored);
    return {};
  }

  // Resolve a presented token to a caller. The legacy bearer token maps to an
  // admin identity; with no auth configured the loopback console is open.
  Identity identify(std::string_view token) const {
    Identity identity;
    if (!auth_token.empty() && !token.empty() && token_equals(token, auth_token)) {
      identity.user = "bearer";
      identity.role = "admin";
      identity.permissions = application::Permission::kAll;
      identity.bearer = true;
      return identity;
    }
    if (!auth_required()) {
      identity.user = "local";
      identity.role = "admin";
      identity.permissions = application::Permission::kAll;
      return identity;
    }
    if (token.empty() || !sessions) return identity;
    const std::optional<std::string> user = sessions->authenticate(token);
    if (!user) return identity;
    identity.user = *user;
    const auto stored = auth_store ? auth_store->find(*user) : std::nullopt;
    identity.role = stored ? stored->role : std::string{};
    identity.permissions =
        auth_store ? auth_store->permissions(*user) : application::PermissionFlags{};
    return identity;
  }

  void audit_access(const Identity& identity, std::string_view action,
                    std::string_view target, bool allowed,
                    std::string_view detail = {}) const {
    if (!audit) return;
    audit->record(identity.authenticated() ? identity.user : "<anonymous>",
                  std::string(action), std::string(target), allowed,
                  std::string(detail));
  }

  JsonValue dispatch(std::string_view method, std::string_view target,
                     const std::string& body, const Identity& identity,
                     std::string_view token) {
    if (method == "GET" && (target == "/" || target == "/index.html")) {
      JsonValue root = JsonValue::object();
      root.set("ok", true);
      root.set("html", html_page(auth_required()));
      return root;
    }
    if (method == "GET" && target == "/api/view") {
      JsonValue root = ok_json();
      root.set("view", view_json(console.view()));
      return root;
    }
    if (method == "GET" && target == "/api/metrics") {
      const std::string text = metrics
                                   ? foundation::export_prometheus(*metrics)
                                   : std::string{};
      JsonValue root = ok_json();
      root.set("text", JsonValue(text));
      return root;
    }
    // Public: exchanges user+password for an in-memory session token.
    if (method == "POST" && target == "/api/login") {
      auto parsed = JsonValue::parse(body);
      if (!parsed) return error_json(parsed.error().message);
      const std::string user = parsed.value()["user"].as_string();
      const std::string password = parsed.value()["password"].as_string();
      if (!auth_store || !auth_store->verify(user, password)) {
        audit_access(Identity{}, "login", user, false, "用户名或密码错误");
        return error_json("用户名或密码错误");
      }
      auto session = sessions->create(user);
      if (!session) return error_json(session.error().message);
      auto saved = save_sessions();
      if (!saved) {
        audit_access(Identity{}, "session-save", user, false,
                     saved.error().message);
      }
      Identity logged_in;
      logged_in.user = user;
      const auto stored = auth_store->find(user);
      logged_in.role = stored ? stored->role : std::string{};
      logged_in.permissions = auth_store->permissions(user);
      audit_access(logged_in, "login", user, true);
      JsonValue root = ok_json();
      root.set("token", std::move(session).take());
      root.set("user", user);
      root.set("role", logged_in.role);
      root.set("permissions",
               application::permissions_to_string(logged_in.permissions));
      return root;
    }
    if (method == "POST" && target == "/api/logout") {
      if (sessions) sessions->revoke(token);
      auto saved = save_sessions();
      if (!saved) {
        audit_access(identity, "session-save", identity.user, false,
                     saved.error().message);
      }
      audit_access(identity, "logout", identity.user, true);
      return ok_json();
    }
    if (method == "GET" && target == "/api/identity") {
      return identity_json(identity);
    }
    if (method == "GET" && target == "/api/audit") {
      if (!audit) return error_json("审计未启用");
      JsonValue root = ok_json();
      root.set("entries", audit_entries_json(audit->entries()));
      return root;
    }
    if (method == "GET" && target == "/api/users") {
      if (!auth_store) return error_json("用户库未启用");
      JsonValue root = ok_json();
      root.set("users", users_json(auth_store->users()));
      root.set("roles", string_array_json(application::builtin_roles()));
      return root;
    }
    if (method == "POST" && target == "/api/users") {
      if (!auth_store) return error_json("用户库未启用");
      auto parsed = JsonValue::parse(body);
      if (!parsed) return error_json(parsed.error().message);
      const JsonValue& request = parsed.value();
      const std::string op = request["action"].as_string();
      const std::string name = request["name"].as_string();
      auto apply = [&]() -> Result<void> {
        if (op == "add") {
          return auth_store->add_user(
              name, request["password"].as_string(),
              request["role"].as_string("viewer"));
        }
        if (op == "remove") return auth_store->remove_user(name);
        if (op == "role") {
          return auth_store->set_role(name, request["role"].as_string("viewer"));
        }
        if (op == "enable") {
          return auth_store->set_enabled(name, request["enabled"].as_bool(true));
        }
        if (op == "password") {
          return auth_store->set_password(name, request["password"].as_string());
        }
        return Result<void>(Error(ErrorCode::kInvalidArgument,
                                  "dispatch: 未知用户操作 " + op));
      };
      Result<void> changed = apply();
      if (!changed) {
        audit_access(identity, "users." + op, name, false,
                     changed.error().message);
        return error_json(changed.error().message);
      }
      Result<void> saved = auth_store->save();
      if (!saved) {
        audit_access(identity, "users." + op, name, false,
                     saved.error().message);
        return error_json(saved.error().message);
      }
      audit_access(identity, "users." + op, name, true);
      return ok_json();
    }
    if (method == "GET" && target == "/api/config") {
      if (config_path.empty()) {
        return settings_json(application::NetConsoleSettings{});
      }
      auto loaded = application::load_net_console_settings(config_path);
      const application::NetConsoleSettings settings =
          loaded ? std::move(loaded).take()
                 : application::NetConsoleSettings{};
      return settings_json(settings);
    }
    if (method == "POST" && target == "/api/config") {
      auto parsed = JsonValue::parse(body);
      if (!parsed) return error_json(parsed.error().message);
      const application::NetConsoleSettings settings =
          settings_from_json(parsed.value());
      apply_settings(settings);
      bool ok = true;
      std::string error;
      if (!config_path.empty()) {
        auto saved = application::save_net_console_settings(config_path, settings);
        if (!saved) {
          ok = false;
          error = saved.error().message;
        }
      }
      audit_access(identity, "config", "save", ok, error);
      if (!ok) return error_json(error);
      return ok_json();
    }
    if (method == "POST" && target == "/api/action") {
      auto parsed = JsonValue::parse(body);
      if (!parsed) return error_json(parsed.error().message);
      const std::string action = parsed.value()["action"].as_string();
      JsonValue result = run_action(parsed.value());
      const bool ok = result["ok"].as_bool(false);
      audit_access(identity, "action", action, ok,
                   ok ? std::string{} : result["error"].as_string());
      return result;
    }
    return error_json("unknown endpoint");
  }

  void apply_settings(const application::NetConsoleSettings& settings) {
    application::NetConsoleConfig config;
    config.require_tls = settings.tls_enable;
    config.tls_verify_peer = settings.tls_verify;
    config.tls_ca_file = settings.tls_ca;
    config.tls_cert_file = settings.tls_cert;
    config.tls_key_file = settings.tls_key;
    config.tls_server_name = settings.tls_server;
    config.tls_pfx_file = settings.tls_pfx_file;
    console.configure(config);
    console.set_name(settings.name);
    console.set_channels(application::split_channels(settings.channel));
    console.set_token(settings.token);
  }

  JsonValue run_action(const JsonValue& request) {
    const std::string action = request["action"].as_string();
    auto report = [](const Result<void>& result) {
      return result ? ok_json() : error_json(result.error().message);
    };
    if (action == "listen_tcp") {
      return report(console.listen_tcp(request["host"].as_string(""),
                                       parse_port(request["port"])));
    }
    if (action == "bind_udp") {
      return report(console.bind_udp(request["host"].as_string(""),
                                     parse_port(request["port"])));
    }
    if (action == "listen_pipe") {
      return report(console.listen_pipe(request["name"].as_string()));
    }
    if (action == "connect_tcp") {
      return report(console.connect_tcp(request["host"].as_string(),
                                        parse_port(request["port"])));
    }
    if (action == "connect_pipe") {
      return report(console.connect_pipe(request["name"].as_string()));
    }
    if (action == "send_text") {
      return report(console.send_text(request["text"].as_string()));
    }
    if (action == "send_file") {
      return report(console.send_file(request["path"].as_string()));
    }
    if (action == "send_datagram") {
      return report(console.send_datagram(request["host"].as_string(),
                                          parse_port(request["port"]),
                                          request["text"].as_string()));
    }
    if (action == "set_download_directory") {
      console.set_download_directory(request["path"].as_string());
      return ok_json();
    }
    if (action == "cancel_file") {
      console.cancel_file(request["id"].as_string());
      return ok_json();
    }
    if (action == "drop_peer") {
      console.drop_peer(static_cast<std::size_t>(
          request["peer"].as_int(-1) < 0 ? 0
                                         : request["peer"].as_int(0)));
      return ok_json();
    }
    if (action == "request_http") {
      console.request_http(request["http_method"].as_string("GET"),
                           request["http_url"].as_string(),
                           request["body"].as_string());
      return ok_json();
    }
    if (action == "stop") {
      console.stop();
      return ok_json();
    }
    return error_json("unknown action: " + action);
  }

  bool flush_sse(SseClient& client) {
    while (!client.pending.empty()) {
      const platform::IoResult sent = client.channel->try_send(
          client.pending.data(), client.pending.size());
      if (sent.status == platform::IoStatus::kOk) {
        if (sent.bytes == 0U) return false;
        client.pending.erase(0U, sent.bytes);
        continue;
      }
      if (sent.status == platform::IoStatus::kTimeout) return true;
      return false;
    }
    return true;
  }

  void start_event_stream(std::unique_ptr<platform::ByteChannel> channel) {
    static constexpr std::string_view kHeaders =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream; charset=utf-8\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: keep-alive\r\n"
        "X-Accel-Buffering: no\r\n\r\n";
    const auto sent = channel->send(kHeaders.data(), kHeaders.size());
    if (!sent.ok()) {
      channel->close();
      return;
    }
    auto client = std::make_unique<SseClient>();
    client->channel = std::move(channel);
    std::lock_guard<std::mutex> lock(sse_mutex);
    sse_clients.push_back(std::move(client));
  }

  void event_loop() {
    while (running.load()) {
      {
        std::lock_guard<std::mutex> lock(sse_mutex);
        if (!sse_clients.empty()) {
          std::string event = "event: view\ndata: ";
          event += view_json(console.view()).dump();
          event += "\n\n";
          for (auto it = sse_clients.begin(); it != sse_clients.end();) {
            SseClient& client = **it;
            if (client.pending.size() + event.size() > (1U << 20)) {
              client.channel->close();
              it = sse_clients.erase(it);
              continue;
            }
            client.pending += event;
            if (!flush_sse(client)) {
              client.channel->close();
              it = sse_clients.erase(it);
              continue;
            }
            ++it;
          }
        }
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    std::lock_guard<std::mutex> lock(sse_mutex);
    for (auto& client : sse_clients) client->channel->close();
    sse_clients.clear();
  }

  void handle_client(std::unique_ptr<platform::ByteChannel> channel_ptr) {
    platform::ByteChannel& channel = *channel_ptr;
    std::string request;
    char buffer[4096];
    const std::size_t head_limit = 64U * 1024U;
    while (request.find("\r\n\r\n") == std::string::npos &&
           request.size() < head_limit) {
      const platform::IoResult read =
          channel.receive(buffer, sizeof(buffer), receive_timeout_ms);
      if (read.status != platform::IoStatus::kOk || read.bytes == 0) return;
      request.append(buffer, read.bytes);
    }
    const std::size_t head_end = request.find("\r\n\r\n");
    if (head_end == std::string::npos) return;
    const std::string head = request.substr(0U, head_end);
    std::size_t body_length = 0;
    std::string presented_token;
    std::size_t line = 0;
    while (line < head.size()) {
      const std::size_t eol = head.find("\r\n", line);
      const std::string field = head.substr(
          line, eol == std::string::npos ? std::string::npos : eol - line);
      const std::size_t colon = field.find(':');
      if (colon != std::string::npos) {
        std::string name = field.substr(0U, colon);
        for (char& c : name) {
          c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        if (name == "content-length") {
          body_length = static_cast<std::size_t>(
              std::strtoul(field.substr(colon + 1U).c_str(), nullptr, 10));
        } else if (name == "x-apparch-token") {
          presented_token = trim_header_value(field.substr(colon + 1U));
        }
      }
      if (eol == std::string::npos) break;
      line = eol + 2U;
    }
    body_length = std::min<std::size_t>(body_length, 4U * 1024U * 1024U);
    while (request.size() - (head_end + 4U) < body_length) {
      const platform::IoResult read =
          channel.receive(buffer, sizeof(buffer), receive_timeout_ms);
      if (read.status != platform::IoStatus::kOk || read.bytes == 0) break;
      request.append(buffer, read.bytes);
    }
    const std::string body = request.substr(head_end + 4U, body_length);

    const std::size_t first_space = head.find(' ');
    const std::size_t second_space =
        first_space == std::string::npos
            ? std::string::npos
            : head.find(' ', first_space + 1U);
    if (first_space == std::string::npos || second_space == std::string::npos) {
      return;
    }
    const std::string method = head.substr(0U, first_space);
    std::string target =
        head.substr(first_space + 1U, second_space - first_space - 1U);
    const std::size_t query = target.find('?');
    if (query != std::string::npos) target.erase(query);

    auto reject = [&](int status, std::string_view message) {
      const std::string response = json_response(
          status, error_json(message).dump(), "application/json; charset=utf-8");
      channel.send(response.data(), response.size());
    };

    const Identity identity = identify(presented_token);
    const bool is_api = target.rfind("/api/", 0U) == 0U;
    const bool is_login = is_api && target == "/api/login" && method == "POST";
    if (is_api && !is_login) {
      application::Permission needed = application::Permission::kNone;
      std::string audit_action(target);
      std::string audit_target;
      if (target == "/api/view" || target == "/api/events" ||
          target == "/api/metrics") {
        needed = application::Permission::kView;
      } else if (target == "/api/config") {
        needed = application::Permission::kConfigure;
        audit_action = "config";
        audit_target = method;
      } else if (target == "/api/audit") {
        needed = application::Permission::kAudit;
      } else if (target == "/api/users") {
        needed = application::Permission::kAdmin;
        audit_action = "users";
        audit_target = method;
      } else if (target == "/api/identity" || target == "/api/logout") {
        needed = application::Permission::kNone;
      } else if (target == "/api/action") {
        auto parsed = JsonValue::parse(body);
        const std::string action =
            parsed ? parsed.value()["action"].as_string() : std::string{};
        needed = permission_for_action(action);
        audit_action = "action";
        audit_target = action;
      } else {
        // Unknown endpoints default to deny rather than silently passing.
        needed = application::Permission::kAdmin;
      }

      if (!identity.authenticated()) {
        audit_access(identity, audit_action, audit_target, false, "未认证");
        reject(401, "unauthorized");
        return;
      }
      if (!identity.permissions.contains(needed)) {
        audit_access(identity, audit_action, audit_target, false,
                     "缺少权限: " +
                         application::permissions_to_string(needed));
        reject(403, "forbidden");
        return;
      }
    }

    if (method == "GET" && target == "/api/events") {
      start_event_stream(std::move(channel_ptr));
      return;
    }

    const JsonValue result =
        dispatch(method, target, body, identity, presented_token);
    if (target == "/" || target == "/index.html") {
      const std::string html = result["html"].as_string();
      const std::string response =
          json_response(200, html, "text/html; charset=utf-8");
      channel.send(response.data(), response.size());
      return;
    }
    if (target == "/api/metrics") {
      const std::string text = result["text"].as_string();
      const std::string response = json_response(
          200, text, "text/plain; version=0.0.4; charset=utf-8");
      channel.send(response.data(), response.size());
      return;
    }
    const std::string response =
        json_response(200, result.dump(), "application/json; charset=utf-8");
    channel.send(response.data(), response.size());
  }

  void serve() {
    while (running.load()) {
      platform::AcceptResult accepted = listener->accept(200);
      if (!running.load()) break;
      if (accepted.status != platform::AcceptStatus::kAccepted ||
          !accepted.connection) {
        continue;
      }
      std::unique_ptr<platform::ByteChannel> connection =
          std::move(accepted.connection);
      if (tls_enabled) {
        auto wrapped =
            platform::tls_wrap_server(std::move(connection), tls_options);
        if (!wrapped) continue;
        connection = std::move(wrapped).take();
      }
      // A malformed request must not take the whole console down: this thread
      // is the only acceptor, so an escaping exception would silently stop
      // serving.
      try {
        handle_client(std::move(connection));
      } catch (...) {
      }
    }
  }
};

WebConsoleServer::WebConsoleServer(application::NetConsole& console)
    : impl_(std::make_unique<Impl>(console)) {}

WebConsoleServer::~WebConsoleServer() { stop(); }

Result<void> WebConsoleServer::start(const WebConsoleOptions& options) {
  if (impl_->running.load()) return {};
  const std::string host =
      options.host.empty() ? std::string("127.0.0.1") : options.host;
  if (!is_loopback_host(host) && options.auth_token.empty() &&
      options.auth_users_path.empty()) {
    return Error(ErrorCode::kInvalidArgument,
                 "start: non-loopback web console requires an auth token "
                 "or a user database");
  }
  if (!is_loopback_host(host) && !options.tls_enabled) {
    return Error(ErrorCode::kInvalidArgument,
                 "start: non-loopback web console requires TLS");
  }
  if (options.tls_enabled) {
    if (!platform::tls_available()) {
      return Error(ErrorCode::kNotConfigured,
                   "start: TLS backend is not configured");
    }
    const bool schannel =
        std::string(platform::tls_backend_name()) == "schannel";
    if (schannel) {
      // SChannel imports a PKCS#12 blob; detached PEM keys cannot be loaded.
      if (options.tls_pfx_file.empty()) {
        return Error(ErrorCode::kInvalidArgument,
                     "start: SChannel web console requires a PFX certificate");
      }
    } else {
      const bool has_pem =
          !options.tls_cert_file.empty() && !options.tls_key_file.empty();
      const bool has_inline = !options.tls_certificate_pem.empty() &&
                              !options.tls_private_key_pem.empty();
      if (!has_pem && !has_inline) {
        return Error(
            ErrorCode::kInvalidArgument,
            "start: TLS needs a certificate and private key (PEM)");
      }
    }
  }
  // Initialise security before binding, so a bad user file fails fast.
  if (!options.auth_users_path.empty()) {
    application::AuthStoreConfig auth_config;
    auth_config.users_path = options.auth_users_path;
    auth_config.logger = options.auth_logger;
    auto store = std::make_unique<application::AuthStore>(std::move(auth_config));
    auto loaded = store->load();
    if (!loaded) {
      Error error = loaded.error();
      error.message = "start: load auth users failed: " + error.message;
      return error;
    }
    impl_->auth_store = std::move(store);
  }
  impl_->sessions =
      std::make_unique<application::SessionManager>(options.session_ttl_seconds);
  impl_->session_path = options.session_path;
  impl_->sessions_persistent = !options.session_path.empty();
  if (impl_->sessions_persistent && !platform::secret_store_available()) {
    return Error(ErrorCode::kUnsupported,
                 "start: session persistence requires an OS secret store");
  }
  if (impl_->sessions_persistent) {
    auto loaded = impl_->load_sessions();
    if (!loaded) {
      Error error = loaded.error();
      error.message = "start: load sessions failed: " + error.message;
      return error;
    }
  }
  impl_->audit = std::make_unique<application::AuditLog>(
      200U, options.auth_logger);

  auto listener = platform::TcpListener::bind({host, options.port});
  if (!listener) return listener.error();
  impl_->listener = std::move(listener).take();
  impl_->bound_port = impl_->listener->port();
  impl_->receive_timeout_ms = options.receive_timeout_ms;
  impl_->config_path = options.config_path;
  impl_->metrics = options.metrics;
  impl_->auth_token = options.auth_token;
  impl_->tls_enabled = options.tls_enabled;
  impl_->tls_options = platform::TlsOptions{};
  impl_->tls_options.verify_peer = false;
  impl_->tls_options.cert_file = options.tls_cert_file;
  impl_->tls_options.key_file = options.tls_key_file;
  impl_->tls_options.certificate_pem = options.tls_certificate_pem;
  impl_->tls_options.private_key_pem = options.tls_private_key_pem;
  impl_->tls_options.certificate_pfx_file = options.tls_pfx_file;
  impl_->tls_options.pfx_password = options.tls_pfx_password;
  impl_->running.store(true);
  impl_->worker = std::thread([this] { impl_->serve(); });
  impl_->event_worker = std::thread([this] { impl_->event_loop(); });
  return {};
}

void WebConsoleServer::stop() {
  if (!impl_->running.exchange(false)) return;
  if (impl_->listener) impl_->listener->close();
  if (impl_->worker.joinable()) impl_->worker.join();
  if (impl_->event_worker.joinable()) impl_->event_worker.join();
}

std::uint16_t WebConsoleServer::port() const noexcept {
  return impl_->bound_port;
}

bool WebConsoleServer::running() const noexcept { return impl_->running.load(); }

}  // namespace apparch::ui
