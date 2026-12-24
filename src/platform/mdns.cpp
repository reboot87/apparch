#include "platform/mdns.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace apparch::platform {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

namespace {

constexpr std::uint16_t kClassIn = 1U;
constexpr std::uint16_t kFlagResponse = 0x8400U;  // QR + AA
constexpr std::size_t kMaxNameJumps = 64U;

void append_u16(std::string* out, std::uint16_t value) {
  out->push_back(static_cast<char>((value >> 8U) & 0xFFU));
  out->push_back(static_cast<char>(value & 0xFFU));
}

void append_u32(std::string* out, std::uint32_t value) {
  out->push_back(static_cast<char>((value >> 24U) & 0xFFU));
  out->push_back(static_cast<char>((value >> 16U) & 0xFFU));
  out->push_back(static_cast<char>((value >> 8U) & 0xFFU));
  out->push_back(static_cast<char>(value & 0xFFU));
}

std::uint16_t read_u16(std::string_view data, std::size_t offset) {
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(data.data());
  return static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(bytes[offset]) << 8U) | bytes[offset + 1U]);
}

std::uint32_t read_u32(std::string_view data, std::size_t offset) {
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(data.data());
  return (static_cast<std::uint32_t>(bytes[offset]) << 24U) |
         (static_cast<std::uint32_t>(bytes[offset + 1U]) << 16U) |
         (static_cast<std::uint32_t>(bytes[offset + 2U]) << 8U) |
         static_cast<std::uint32_t>(bytes[offset + 3U]);
}

std::int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

}  // namespace

std::string mdns_encode_name(std::string_view name) {
  std::string out;
  std::size_t start = 0U;
  while (start < name.size()) {
    if (name[start] == '.') {
      ++start;
      continue;
    }
    const std::size_t dot = name.find('.', start);
    const std::string_view label =
        dot == std::string_view::npos ? name.substr(start)
                                      : name.substr(start, dot - start);
    const std::size_t bounded = std::min<std::size_t>(label.size(), 63U);
    out.push_back(static_cast<char>(bounded));
    out.append(label.data(), bounded);
    if (dot == std::string_view::npos) break;
    start = dot + 1U;
  }
  out.push_back('\0');
  return out;
}

Result<std::string> mdns_decode_name(std::string_view packet,
                                     std::size_t offset,
                                     std::size_t* consumed) {
  if (offset >= packet.size()) {
    return Error(ErrorCode::kFormat,
                 "mdns_decode_name: offset past end of packet");
  }
  std::string out;
  std::size_t cursor = offset;
  std::size_t local_consumed = 0U;
  bool jumped = false;
  for (std::size_t hops = 0U; hops < kMaxNameJumps; ++hops) {
    if (cursor >= packet.size()) {
      return Error(ErrorCode::kFormat,
                   "mdns_decode_name: truncated name");
    }
    const auto length_byte =
        static_cast<std::uint8_t>(packet[static_cast<std::size_t>(cursor)]);
    if ((length_byte & 0xC0U) == 0xC0U) {
      if (cursor + 2U > packet.size()) {
        return Error(ErrorCode::kFormat,
                     "mdns_decode_name: truncated pointer");
      }
      const std::size_t pointer =
          ((static_cast<std::size_t>(length_byte) & 0x3FU) << 8U) |
          static_cast<std::uint8_t>(packet[cursor + 1U]);
      if (!jumped) {
        local_consumed = cursor + 2U - offset;
        jumped = true;
      }
      cursor = pointer;
      if (cursor >= packet.size()) {
        return Error(ErrorCode::kFormat,
                     "mdns_decode_name: pointer past end of packet");
      }
      continue;
    }
    if (length_byte == 0U) {
      if (!jumped) local_consumed = cursor + 1U - offset;
      if (!out.empty() && out.back() == '.') out.pop_back();
      if (consumed != nullptr) *consumed = local_consumed;
      return out;
    }
    if (cursor + 1U + length_byte > packet.size()) {
      return Error(ErrorCode::kFormat,
                   "mdns_decode_name: truncated label");
    }
    out.append(packet.substr(cursor + 1U, length_byte));
    out.push_back('.');
    cursor += 1U + length_byte;
  }
  return Error(ErrorCode::kFormat,
               "mdns_decode_name: too many compression pointers");
}

std::string mdns_encode_message(const MdnsMessage& message) {
  std::string out;
  append_u16(&out, message.id);
  append_u16(&out, message.response ? kFlagResponse : 0U);
  append_u16(&out, static_cast<std::uint16_t>(message.questions.size()));
  append_u16(&out, static_cast<std::uint16_t>(message.answers.size()));
  append_u16(&out, static_cast<std::uint16_t>(message.authorities.size()));
  append_u16(&out, static_cast<std::uint16_t>(message.additionals.size()));

  auto append_question = [&out](const MdnsQuestion& question) {
    out.append(mdns_encode_name(question.name));
    append_u16(&out, static_cast<std::uint16_t>(question.type));
    append_u16(&out, kClassIn);
  };
  auto append_record = [&out](const MdnsRecord& record) {
    out.append(mdns_encode_name(record.name));
    append_u16(&out, static_cast<std::uint16_t>(record.type));
    // RFC 6762 section 10.2: the high bit of the rrclass is the cache-flush bit.
    append_u16(&out, static_cast<std::uint16_t>(
                         kClassIn | (record.cache_flush ? 0x8000U : 0U)));
    append_u32(&out, record.ttl);
    append_u16(&out, static_cast<std::uint16_t>(record.rdata.size()));
    out.append(record.rdata);
  };
  for (const MdnsQuestion& question : message.questions) {
    append_question(question);
  }
  for (const MdnsRecord& record : message.answers) {
    append_record(record);
  }
  for (const MdnsRecord& record : message.authorities) {
    append_record(record);
  }
  for (const MdnsRecord& record : message.additionals) {
    append_record(record);
  }
  return out;
}

Result<MdnsMessage> mdns_decode_message(std::string_view packet) {
  if (packet.size() < 12U) {
    return Error(ErrorCode::kFormat, "mdns_decode_message: header too short");
  }
  MdnsMessage message;
  message.id = read_u16(packet, 0U);
  message.response = (read_u16(packet, 2U) & 0x8000U) != 0U;
  const std::size_t question_count = read_u16(packet, 4U);
  const std::size_t answer_count = read_u16(packet, 6U);
  const std::size_t authority_count = read_u16(packet, 8U);
  const std::size_t additional_count = read_u16(packet, 10U);
  std::size_t offset = 12U;

  for (std::size_t i = 0U; i < question_count; ++i) {
    std::size_t consumed = 0U;
    auto name = mdns_decode_name(packet, offset, &consumed);
    if (!name) return name.error();
    if (offset + consumed + 4U > packet.size()) {
      return Error(ErrorCode::kFormat,
                   "mdns_decode_message: truncated question");
    }
    MdnsQuestion question;
    question.name = std::move(name.value());
    question.type = static_cast<MdnsRecordType>(
        read_u16(packet, offset + consumed));
    offset += consumed + 4U;
    message.questions.push_back(std::move(question));
  }

  auto read_records = [&](std::size_t count,
                          std::vector<MdnsRecord>* destination) -> Result<void> {
    for (std::size_t i = 0U; i < count; ++i) {
      std::size_t consumed = 0U;
      auto name = mdns_decode_name(packet, offset, &consumed);
      if (!name) return name.error();
      if (offset + consumed + 10U > packet.size()) {
        return Error(ErrorCode::kFormat,
                     "mdns_decode_message: truncated record");
      }
      MdnsRecord record;
      record.name = std::move(name.value());
      std::size_t field = offset + consumed;
      record.type = static_cast<MdnsRecordType>(read_u16(packet, field));
      record.cache_flush = (read_u16(packet, field + 2U) & 0x8000U) != 0U;
      field += 4U;  // type (2) + class (2)
      record.ttl = read_u32(packet, field);
      field += 4U;
      const std::size_t length = read_u16(packet, field);
      field += 2U;
      if (field + length > packet.size()) {
        return Error(ErrorCode::kFormat,
                     "mdns_decode_message: truncated rdata");
      }
      record.rdata = std::string(packet.substr(field, length));
      offset = field + length;
      destination->push_back(std::move(record));
    }
    return {};
  };

  auto answers = read_records(answer_count, &message.answers);
  if (!answers) return answers.error();
  auto authority = read_records(authority_count, &message.authorities);
  if (!authority) return authority.error();
  auto additionals = read_records(additional_count, &message.additionals);
  if (!additionals) return additionals.error();
  return message;
}

std::string mdns_ptr_rdata(std::string_view target) {
  return mdns_encode_name(target);
}

Result<std::string> mdns_decode_ptr_rdata(std::string_view rdata) {
  std::size_t consumed = 0U;
  return mdns_decode_name(rdata, 0U, &consumed);
}

std::string mdns_srv_rdata(const MdnsSrv& srv) {
  std::string out;
  append_u16(&out, srv.priority);
  append_u16(&out, srv.weight);
  append_u16(&out, srv.port);
  out.append(mdns_encode_name(srv.target));
  return out;
}

Result<MdnsSrv> mdns_decode_srv_rdata(std::string_view rdata) {
  if (rdata.size() < 6U) {
    return Error(ErrorCode::kFormat, "mdns_decode_srv_rdata: too short");
  }
  MdnsSrv srv;
  srv.priority = read_u16(rdata, 0U);
  srv.weight = read_u16(rdata, 2U);
  srv.port = read_u16(rdata, 4U);
  std::size_t consumed = 0U;
  auto target = mdns_decode_name(rdata, 6U, &consumed);
  if (!target) return target.error();
  srv.target = std::move(target.value());
  return srv;
}

std::string mdns_txt_rdata(const std::vector<ServiceAttribute>& attributes) {
  std::string out;
  for (const ServiceAttribute& attribute : attributes) {
    std::string entry = attribute.key + "=" + attribute.value;
    const std::size_t bounded = std::min<std::size_t>(entry.size(), 255U);
    out.push_back(static_cast<char>(bounded));
    out.append(entry.data(), bounded);
  }
  return out;
}

Result<std::vector<ServiceAttribute>> mdns_decode_txt_rdata(
    std::string_view rdata) {
  std::vector<ServiceAttribute> attributes;
  std::size_t offset = 0U;
  while (offset < rdata.size()) {
    const auto length =
        static_cast<std::uint8_t>(rdata[static_cast<std::size_t>(offset++)]);
    if (length == 0U || offset + length > rdata.size()) {
      return Error(ErrorCode::kFormat,
                   "mdns_decode_txt_rdata: invalid string length");
    }
    const std::string_view entry = rdata.substr(offset, length);
    offset += length;
    const std::size_t equals = entry.find('=');
    if (equals == std::string_view::npos) {
      attributes.push_back({std::string(entry), {}});
    } else {
      attributes.push_back({std::string(entry.substr(0U, equals)),
                            std::string(entry.substr(equals + 1U))});
    }
  }
  return attributes;
}

std::string mdns_a_rdata(std::string_view ipv4) {
  std::array<unsigned, 4U> parts{};
  std::size_t index = 0U;
  std::size_t begin = 0U;
  while (index < 4U && begin <= ipv4.size()) {
    const std::size_t dot = ipv4.find('.', begin);
    const std::string_view segment =
        dot == std::string_view::npos ? ipv4.substr(begin)
                                      : ipv4.substr(begin, dot - begin);
    if (segment.empty() || segment.size() > 3U) return {};
    unsigned value = 0U;
    for (const char ch : segment) {
      if (ch < '0' || ch > '9') return {};
      value = value * 10U + static_cast<unsigned>(ch - '0');
    }
    if (value > 255U) return {};
    parts[index++] = value;
    if (dot == std::string_view::npos) break;
    begin = dot + 1U;
  }
  if (index != 4U) return {};
  std::string out;
  for (const unsigned part : parts) out.push_back(static_cast<char>(part));
  return out;
}

Result<std::string> mdns_decode_a_rdata(std::string_view rdata) {
  if (rdata.size() != 4U) {
    return Error(ErrorCode::kFormat, "mdns_decode_a_rdata: need 4 bytes");
  }
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(rdata.data());
  return std::to_string(bytes[0]) + "." + std::to_string(bytes[1]) + "." +
         std::to_string(bytes[2]) + "." + std::to_string(bytes[3]);
}

namespace {

int ipv6_hex_digit(char ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

bool parse_ipv6_groups(std::string_view text,
                       std::vector<std::uint16_t>* groups) {
  if (text.empty()) return true;
  std::size_t pos = 0U;
  for (;;) {
    const std::size_t colon = text.find(':', pos);
    const std::string_view segment =
        colon == std::string_view::npos ? text.substr(pos)
                                        : text.substr(pos, colon - pos);
    if (segment.empty() || segment.size() > 4U) return false;
    unsigned value = 0U;
    for (const char ch : segment) {
      const int digit = ipv6_hex_digit(ch);
      if (digit < 0) return false;
      value = (value << 4U) | static_cast<unsigned>(digit);
    }
    groups->push_back(static_cast<std::uint16_t>(value));
    if (colon == std::string_view::npos) break;
    pos = colon + 1U;
  }
  return true;
}

bool parse_ipv6_bytes(std::string_view text, std::string* out) {
  const std::size_t double_colon = text.find("::");
  std::vector<std::uint16_t> head;
  std::vector<std::uint16_t> tail;
  if (double_colon == std::string_view::npos) {
    if (!parse_ipv6_groups(text, &head) || head.size() != 8U) return false;
  } else {
    if (text.find("::", double_colon + 2U) != std::string_view::npos) {
      return false;
    }
    if (!parse_ipv6_groups(text.substr(0U, double_colon), &head) ||
        !parse_ipv6_groups(text.substr(double_colon + 2U), &tail) ||
        head.size() + tail.size() >= 8U) {
      return false;
    }
  }
  std::uint16_t groups[8]{};
  for (std::size_t i = 0U; i < head.size(); ++i) groups[i] = head[i];
  for (std::size_t i = 0U; i < tail.size(); ++i) {
    groups[8U - tail.size() + i] = tail[i];
  }
  out->clear();
  out->reserve(16U);
  for (const std::uint16_t group : groups) {
    out->push_back(static_cast<char>((group >> 8U) & 0xFFU));
    out->push_back(static_cast<char>(group & 0xFFU));
  }
  return true;
}

std::string format_ipv6_bytes(std::string_view bytes) {
  std::uint16_t groups[8]{};
  for (std::size_t i = 0U; i < 8U; ++i) {
    groups[i] = static_cast<std::uint16_t>(
        (static_cast<unsigned char>(bytes[2U * i]) << 8U) |
        static_cast<unsigned char>(bytes[2U * i + 1U]));
  }
  std::size_t best_start = 8U;
  std::size_t best_length = 0U;
  for (std::size_t i = 0U; i < 8U;) {
    if (groups[i] != 0U) {
      ++i;
      continue;
    }
    std::size_t end = i;
    while (end < 8U && groups[end] == 0U) ++end;
    if (end - i >= 2U && end - i > best_length) {
      best_start = i;
      best_length = end - i;
    }
    i = end;
  }
  static const char* digits = "0123456789abcdef";
  std::string out;
  for (std::size_t i = 0U; i < 8U;) {
    if (i == best_start) {
      out += "::";
      i += best_length;
      continue;
    }
    if (!out.empty() && out.back() != ':') out.push_back(':');
    const std::uint16_t group = groups[i];
    bool started = false;
    for (int shift = 12; shift >= 0; shift -= 4) {
      const unsigned nibble = (group >> shift) & 0x0FU;
      if (nibble != 0U || started || shift == 0) {
        out.push_back(digits[nibble]);
        started = true;
      }
    }
    ++i;
  }
  return out;
}

}  // namespace

std::string mdns_aaaa_rdata(std::string_view ipv6) {
  std::string out;
  if (!parse_ipv6_bytes(ipv6, &out)) return {};
  return out;
}

Result<std::string> mdns_decode_aaaa_rdata(std::string_view rdata) {
  if (rdata.size() != 16U) {
    return Error(ErrorCode::kFormat, "mdns_decode_aaaa_rdata: need 16 bytes");
  }
  return format_ipv6_bytes(rdata);
}

struct MdnsDaemon::Impl {
  static constexpr std::int64_t kProbeIntervalMs = 250;
  static constexpr int kProbeCount = 3;

  struct ProbeState {
    bool active = false;
    MdnsServiceInfo service;
    int ttl_seconds = 120;
    std::string base_instance;
    std::string instance;
    int probes_sent = 0;
    int conflicts = 0;
    std::int64_t next_probe_at_ms = 0;
    MdnsProbeState state = MdnsProbeState::kIdle;
  };

  std::unique_ptr<UdpSocket> socket;
  std::vector<Endpoint> targets;
  std::map<std::string, MdnsServiceInfo> published;  // type|instance
  std::map<std::string, MdnsServiceInfo> cache;      // type|instance
  std::function<std::int64_t()> clock;
  ProbeState probe;

  std::int64_t now() const { return clock ? clock() : now_ms(); }

  static std::string key(std::string_view type, std::string_view instance) {
    return std::string(type) + "|" + std::string(instance);
  }

  static std::string full_name(const MdnsServiceInfo& service) {
    return service.instance + "." + service.type;
  }

  // Builds the four records that describe one service for an mDNS response.
  // Unique records (SRV/TXT/A/AAAA) set the cache-flush bit; the shared PTR
  // record does not (RFC 6762 section 10.2).
  static void append_service_records(MdnsMessage* message,
                                     const MdnsServiceInfo& service,
                                     std::uint32_t ttl) {
    const std::string instance_name = full_name(service);
    MdnsRecord ptr;
    ptr.name = service.type;
    ptr.type = MdnsRecordType::kPtr;
    ptr.ttl = ttl;
    ptr.rdata = mdns_ptr_rdata(instance_name);
    message->answers.push_back(std::move(ptr));

    MdnsRecord srv;
    srv.name = instance_name;
    srv.type = MdnsRecordType::kSrv;
    srv.ttl = ttl;
    srv.cache_flush = true;
    MdnsSrv srv_data;
    srv_data.port = service.endpoint.port;
    srv_data.target = service.endpoint.host;
    srv.rdata = mdns_srv_rdata(srv_data);
    message->answers.push_back(std::move(srv));

    MdnsRecord txt;
    txt.name = instance_name;
    txt.type = MdnsRecordType::kTxt;
    txt.ttl = ttl;
    txt.cache_flush = true;
    txt.rdata = mdns_txt_rdata(service.attributes);
    message->answers.push_back(std::move(txt));

    if (service.endpoint.host.find(':') != std::string::npos) {
      const std::string address = mdns_aaaa_rdata(service.endpoint.host);
      if (!address.empty()) {
        MdnsRecord aaaa;
        aaaa.name = service.endpoint.host;
        aaaa.type = MdnsRecordType::kAaaa;
        aaaa.ttl = ttl;
        aaaa.cache_flush = true;
        aaaa.rdata = address;
        message->additionals.push_back(std::move(aaaa));
      }
    } else {
      const std::string address = mdns_a_rdata(service.endpoint.host);
      if (!address.empty()) {
        MdnsRecord a;
        a.name = service.endpoint.host;
        a.type = MdnsRecordType::kA;
        a.ttl = ttl;
        a.cache_flush = true;
        a.rdata = address;
        message->additionals.push_back(std::move(a));
      }
    }
  }

  std::string probe_srv_rdata() const {
    MdnsSrv srv_data;
    srv_data.port = probe.service.endpoint.port;
    srv_data.target = probe.service.endpoint.host;
    return mdns_srv_rdata(srv_data);
  }

  void send_probe() {
    const std::string name = full_name(probe.service);
    MdnsMessage query;
    query.questions.push_back({name, MdnsRecordType::kAny});
    const std::uint32_t ttl =
        static_cast<std::uint32_t>(std::max(0, probe.ttl_seconds));
    MdnsRecord srv;
    srv.name = name;
    srv.type = MdnsRecordType::kSrv;
    srv.ttl = ttl;
    srv.cache_flush = true;
    srv.rdata = probe_srv_rdata();
    query.authorities.push_back(std::move(srv));
    MdnsRecord txt;
    txt.name = name;
    txt.type = MdnsRecordType::kTxt;
    txt.ttl = ttl;
    txt.cache_flush = true;
    txt.rdata = mdns_txt_rdata(probe.service.attributes);
    query.authorities.push_back(std::move(txt));
    const std::string wire = mdns_encode_message(query);
    for (const Endpoint& target : targets) {
      socket->send_to(target, wire.data(), wire.size());
    }
  }

  bool conflicts_with_probe(const MdnsMessage& message) const {
    if (!probe.active) return false;
    const std::string name = full_name(probe.service);
    const std::string expected_srv = probe_srv_rdata();
    const std::string expected_txt = mdns_txt_rdata(probe.service.attributes);
    auto check = [&](const std::vector<MdnsRecord>& records) {
      for (const MdnsRecord& record : records) {
        if (record.name != name) continue;
        if (record.type == MdnsRecordType::kSrv &&
            record.rdata != expected_srv) {
          return true;
        }
        if (record.type == MdnsRecordType::kTxt &&
            record.rdata != expected_txt) {
          return true;
        }
      }
      return false;
    };
    return check(message.answers) || check(message.authorities) ||
           check(message.additionals);
  }

  void handle_conflict() {
    if (!probe.active) return;
    ++probe.conflicts;
    probe.instance =
        probe.base_instance + " (" + std::to_string(probe.conflicts + 1) + ")";
    probe.service.instance = probe.instance;
    probe.probes_sent = 0;
    probe.state = MdnsProbeState::kProbing;
    send_probe();
    probe.probes_sent = 1;
    probe.next_probe_at_ms = now() + kProbeIntervalMs;
  }

  void advance_probe() {
    if (!probe.active || probe.state != MdnsProbeState::kProbing) return;
    const std::int64_t current = now();
    if (current < probe.next_probe_at_ms) return;
    if (probe.probes_sent < kProbeCount) {
      send_probe();
      ++probe.probes_sent;
      probe.next_probe_at_ms = current + kProbeIntervalMs;
      return;
    }
    // Three conflict-free probes passed: claim the name and announce.
    published[key(probe.service.type, probe.service.instance)] = probe.service;
    MdnsMessage response;
    response.response = true;
    append_service_records(
        &response, probe.service,
        static_cast<std::uint32_t>(std::max(0, probe.ttl_seconds)));
    const std::string wire = mdns_encode_message(response);
    for (const Endpoint& target : targets) {
      socket->send_to(target, wire.data(), wire.size());
    }
    probe.active = false;
    probe.state = MdnsProbeState::kClaimed;
  }

  void answer_question(const MdnsQuestion& question, const Endpoint& from) {
    if (question.type != MdnsRecordType::kPtr &&
        question.type != MdnsRecordType::kAny) {
      return;
    }
    MdnsMessage response;
    response.response = true;
    for (const auto& entry : published) {
      const MdnsServiceInfo& service = entry.second;
      if (!question.name.empty() && question.name != service.type) continue;
      append_service_records(&response, service, 120U);
    }
    if (response.answers.empty()) return;
    const std::string wire = mdns_encode_message(response);
    socket->send_to(from, wire.data(), wire.size());
  }

  void erase_by_full_name(std::string_view name) {
    for (auto it = cache.begin(); it != cache.end();) {
      if (full_name(it->second) == name) {
        it = cache.erase(it);
      } else {
        ++it;
      }
    }
  }

  void ingest_response(const MdnsMessage& message) {
    struct Pending {
      std::string type;
      std::string instance;
      std::uint16_t port = 0U;
      std::string target;
      std::string host;
      std::vector<ServiceAttribute> attributes;
      std::uint32_t ttl = 0U;
      bool have_ptr = false;
      bool have_srv = false;
    };
    std::map<std::string, Pending> pending;  // keyed by instance full name

    // RFC 6762 section 10.1: a TTL of 0 is a goodbye that removes the record.
    // Section 10.2: a set cache-flush bit on a PTR flushes other instances of
    // the same service type that are not listed in this message.
    std::map<std::string, std::vector<std::string>> flush_targets;
    auto handle_goodbye = [&](const MdnsRecord& record) {
      if (record.ttl != 0U) return;
      if (record.type == MdnsRecordType::kPtr) {
        auto target = mdns_decode_ptr_rdata(record.rdata);
        if (!target) return;
        for (auto it = cache.begin(); it != cache.end();) {
          if (it->second.type == record.name &&
              full_name(it->second) == target.value()) {
            it = cache.erase(it);
          } else {
            ++it;
          }
        }
      } else if (record.type == MdnsRecordType::kSrv ||
                 record.type == MdnsRecordType::kTxt) {
        erase_by_full_name(record.name);
      }
    };
    for (const MdnsRecord& record : message.answers) {
      handle_goodbye(record);
      if (record.type == MdnsRecordType::kPtr && record.cache_flush) {
        auto target = mdns_decode_ptr_rdata(record.rdata);
        if (target) {
          flush_targets[record.name].push_back(std::move(target.value()));
        }
      }
    }
    for (const MdnsRecord& record : message.additionals) handle_goodbye(record);

    for (const MdnsRecord& record : message.answers) {
      if (record.ttl == 0U) continue;
      const auto add_srv = [&](const MdnsRecord& r) {
        auto srv = mdns_decode_srv_rdata(r.rdata);
        if (!srv) return;
        Pending& item = pending[r.name];
        item.have_srv = true;
        item.port = srv.value().port;
        item.target = srv.value().target;
        item.ttl = r.ttl;
      };
      if (record.type == MdnsRecordType::kPtr) {
        auto target = mdns_decode_ptr_rdata(record.rdata);
        if (!target) continue;
        Pending& item = pending[target.value()];
        item.have_ptr = true;
        item.type = record.name;
        const std::size_t dot = target.value().find('.');
        item.instance =
            dot == std::string::npos ? target.value()
                                     : target.value().substr(0U, dot);
        item.ttl = record.ttl;
      } else if (record.type == MdnsRecordType::kSrv) {
        add_srv(record);
      } else if (record.type == MdnsRecordType::kTxt) {
        auto attributes = mdns_decode_txt_rdata(record.rdata);
        if (!attributes) continue;
        pending[record.name].attributes = std::move(attributes.value());
      }
    }

    // SRV/TXT may also arrive in the additional section.
    for (const MdnsRecord& record : message.additionals) {
      if (record.ttl == 0U) continue;
      if (record.type == MdnsRecordType::kSrv) {
        auto srv = mdns_decode_srv_rdata(record.rdata);
        if (!srv) continue;
        Pending& item = pending[record.name];
        item.have_srv = true;
        item.port = srv.value().port;
        item.target = srv.value().target;
        item.ttl = item.ttl == 0U ? record.ttl : item.ttl;
      } else if (record.type == MdnsRecordType::kTxt) {
        auto attributes = mdns_decode_txt_rdata(record.rdata);
        if (!attributes) continue;
        pending[record.name].attributes = std::move(attributes.value());
      }
    }

    std::map<std::string, std::string> hosts;  // hostname -> address
    auto resolve_address = [&](const MdnsRecord& record) {
      if (record.type == MdnsRecordType::kA) {
        auto address = mdns_decode_a_rdata(record.rdata);
        if (address) hosts[record.name] = std::move(address.value());
      } else if (record.type == MdnsRecordType::kAaaa) {
        auto address = mdns_decode_aaaa_rdata(record.rdata);
        if (address) hosts[record.name] = std::move(address.value());
      }
    };
    for (const MdnsRecord& record : message.answers) resolve_address(record);
    for (const MdnsRecord& record : message.additionals) resolve_address(record);

    for (auto& entry : pending) {
      Pending& item = entry.second;
      if (!item.have_ptr || !item.have_srv || item.port == 0U) continue;
      const auto host = hosts.find(item.target);
      if (host == hosts.end()) continue;
      MdnsServiceInfo service;
      service.instance = item.instance;
      service.type = item.type;
      service.endpoint = {host->second, item.port};
      service.attributes = std::move(item.attributes);
      service.expires_at_ms =
          now() + static_cast<std::int64_t>(item.ttl) * 1000LL;
      cache[key(service.type, service.instance)] = std::move(service);
    }

    for (const auto& entry : flush_targets) {
      const std::string& type = entry.first;
      const std::vector<std::string>& keep = entry.second;
      for (auto it = cache.begin(); it != cache.end();) {
        if (it->second.type == type &&
            std::find(keep.begin(), keep.end(), full_name(it->second)) ==
                keep.end()) {
          it = cache.erase(it);
        } else {
          ++it;
        }
      }
    }
  }
};

MdnsDaemon::MdnsDaemon() = default;
MdnsDaemon::~MdnsDaemon() = default;
MdnsDaemon::MdnsDaemon(MdnsDaemon&&) noexcept = default;
MdnsDaemon& MdnsDaemon::operator=(MdnsDaemon&&) noexcept = default;

Result<MdnsDaemon> MdnsDaemon::create(const Endpoint& bind,
                                      std::vector<Endpoint> targets,
                                      std::string_view multicast_group) {
  MdnsDaemon daemon;
  daemon.impl_ = std::make_unique<Impl>();
  auto socket = UdpSocket::bind(bind);
  if (!socket) return socket.error();
  if (!multicast_group.empty()) {
    auto joined = socket.value()->join_multicast(multicast_group);
    if (!joined) return joined.error();
    auto ttl = socket.value()->set_multicast_ttl(1);
    if (!ttl) return ttl.error();
  }
  daemon.impl_->socket = std::move(socket.value());
  daemon.impl_->targets = std::move(targets);
  return daemon;
}

void MdnsDaemon::set_targets(std::vector<Endpoint> targets) {
  impl_->targets = std::move(targets);
}

const std::vector<Endpoint>& MdnsDaemon::targets() const {
  return impl_->targets;
}

std::uint16_t MdnsDaemon::port() const noexcept { return impl_->socket->port(); }

Result<void> MdnsDaemon::announce(const MdnsServiceInfo& service,
                                  int ttl_seconds) {
  if (service.instance.empty() || service.type.empty() ||
      service.endpoint.port == 0U) {
    return Error(ErrorCode::kInvalidArgument,
                 "MdnsDaemon::announce: incomplete service");
  }
  impl_->published[Impl::key(service.type, service.instance)] = service;
  MdnsMessage response;
  response.response = true;
  Impl::append_service_records(
      &response, service,
      static_cast<std::uint32_t>(std::max(0, ttl_seconds)));
  const std::string wire = mdns_encode_message(response);
  for (const Endpoint& target : impl_->targets) {
    auto sent = impl_->socket->send_to(target, wire.data(), wire.size());
    if (!sent) return sent.error();
  }
  return {};
}

Result<void> MdnsDaemon::browse(std::string_view service_type) {
  MdnsMessage query;
  query.questions.push_back(
      {std::string(service_type), MdnsRecordType::kPtr});
  const std::string wire = mdns_encode_message(query);
  for (const Endpoint& target : impl_->targets) {
    auto sent = impl_->socket->send_to(target, wire.data(), wire.size());
    if (!sent) return sent.error();
  }
  return {};
}

Result<void> MdnsDaemon::probe(const MdnsServiceInfo& service,
                               int ttl_seconds) {
  if (service.instance.empty() || service.type.empty() ||
      service.endpoint.port == 0U) {
    return Error(ErrorCode::kInvalidArgument,
                 "MdnsDaemon::probe: incomplete service");
  }
  impl_->probe.active = true;
  impl_->probe.service = service;
  impl_->probe.ttl_seconds = ttl_seconds;
  impl_->probe.base_instance = service.instance;
  impl_->probe.instance = service.instance;
  impl_->probe.probes_sent = 0;
  impl_->probe.conflicts = 0;
  impl_->probe.state = MdnsProbeState::kProbing;
  impl_->send_probe();
  impl_->probe.probes_sent = 1;
  impl_->probe.next_probe_at_ms = impl_->now() + Impl::kProbeIntervalMs;
  return {};
}

MdnsProbeStatus MdnsDaemon::probe_status() const {
  MdnsProbeStatus status;
  status.state = impl_->probe.state;
  status.instance = impl_->probe.instance;
  status.probes_sent = impl_->probe.probes_sent;
  status.conflicts = impl_->probe.conflicts;
  return status;
}

void MdnsDaemon::set_clock(std::function<std::int64_t()> clock) {
  impl_->clock = std::move(clock);
}

Result<std::size_t> MdnsDaemon::poll(int timeout_ms) {
  std::array<char, 4096> buffer{};
  Endpoint from;
  const IoResult received = impl_->socket->receive_from(
      buffer.data(), buffer.size(), timeout_ms, &from);
  if (received.status == IoStatus::kClosed) {
    return Error(ErrorCode::kIo, "MdnsDaemon::poll: socket closed");
  }
  if (received.status == IoStatus::kTimeout) {
    impl_->advance_probe();
    return 0U;
  }
  std::size_t processed = 0U;
  auto message = mdns_decode_message(
      std::string_view(buffer.data(), received.bytes));
  if (message) {
    if (impl_->conflicts_with_probe(message.value())) {
      impl_->handle_conflict();
    }
    if (message.value().response) {
      impl_->ingest_response(message.value());
      processed = message.value().answers.size();
    } else {
      for (const MdnsQuestion& question : message.value().questions) {
        impl_->answer_question(question, from);
        ++processed;
      }
    }
  }
  impl_->advance_probe();
  return processed;
}

void MdnsDaemon::expire() {
  const std::int64_t now = impl_->now();
  for (auto it = impl_->cache.begin(); it != impl_->cache.end();) {
    if (it->second.expires_at_ms != 0U && it->second.expires_at_ms <= now) {
      it = impl_->cache.erase(it);
    } else {
      ++it;
    }
  }
}

std::vector<MdnsServiceInfo> MdnsDaemon::services(
    std::string_view type) const {
  std::vector<MdnsServiceInfo> result;
  for (const auto& entry : impl_->cache) {
    if (!type.empty() && entry.second.type != type) continue;
    result.push_back(entry.second);
  }
  return result;
}

}  // namespace apparch::platform
