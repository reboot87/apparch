#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"

namespace apparch::domain {

// Application-level message vocabulary for the network console. This is what
// travels inside the length-prefixed frames from net/frame.hpp, so the same
// envelope works over TCP, named pipes and (one datagram per message) UDP.
//
// On-wire shape, always UTF-8:
//
//   v1 kind=chat name=alice channel=lobby ts=1730000000000\n
//   hello, is this thing on?
//
// * The first line is a space-separated list of `key=value` tokens; the first
//   token is the protocol version, so a future v2 can be rejected cleanly.
// * Everything after the first `\n` is the body and is passed through
//   untouched, newlines included. That keeps chat text readable and lets a
//   single frame carry a multi-line paste.
// * Values inside the header are percent-escaped (`%20` for space, `%25` for a
//   literal `%`, and so on) because space and `=` are the delimiters.
//
// The encoder and decoder are pure string functions: no socket, no clock. A
// malformed message can therefore be tested with a string literal.
enum class MessageKind {
  kUnknown = 0,
  // Session opening: "I am <name>, put me in <channel>".
  kHello,
  // Server answer to kHello, carrying the accepted name and channel. When a
  // token is configured it also carries the server's random challenge and the
  // MAC that proves the server knows the shared secret.
  kWelcome,
  // Client proof during token authentication, and the server's final proof.
  kAuth,
  kAuthOk,
  // Keepalive pair driven by HeartbeatMonitor.
  kPing,
  kPong,
  // User text.
  kChat,
  // Server-originated informational line (joins, parts, errors).
  kNotice,
  // Clean shutdown.
  kBye,
  // Binary transfer envelope. file_offer and file_ack have a text body;
  // file_chunk puts raw bytes after the header newline.
  kFileOffer,
  kFileChunk,
  kFileAck,
  kFileCancel,
  // UDP reliability acknowledgement. `message_id` names the message being
  // acknowledged; the body is empty.
  kUdpAck,
};

// Stable lowercase token used on the wire and in logs. Never localised.
const char* to_string(MessageKind kind) noexcept;

// Parses a wire token. Anything unrecognised yields kUnknown rather than an
// error, so a newer peer can add message types without breaking older ones.
MessageKind parse_message_kind(std::string_view token) noexcept;

// One protocol message.
struct Message {
  MessageKind kind = MessageKind::kUnknown;
  std::string name;     // sender name, set by kHello and copied into kChat
  std::string channel;  // room or topic
  // Legacy/shared secret marker. Kept for decoding older peers; current
  // handshakes never put the secret itself on the wire.
  std::string token;
  // Random challenge (lower-case hex) and HMAC-SHA-256 response of the
  // challenge-response handshake. Also used for replay-resistant UDP messages.
  std::string challenge;
  std::string response;
  // True for server-originated notices (join/part/errors). A peer must not be
  // able to make a client treat its own text as a system line.
  bool system = false;
  std::int64_t stamp_ms = 0;
  // file_id correlates the messages of one transfer; file_size and
  // file_offset are byte counts. file_sha256 is lower-case hex and only
  // appears on file_offer.
  std::string file_id;
  std::string file_name;
  std::uint64_t file_size = 0;
  std::uint64_t file_offset = 0;
  std::string file_sha256;
  // Reliable-UDP message id. Zero means the message is not acknowledged and
  // may be retransmitted by legacy senders; kUdpAck stores the acked id here.
  std::uint64_t message_id = 0;
  // body: chat line, notice, ping note, or raw bytes for file_chunk.
  std::string text;
};

// Serialises a message. Never fails: every byte sequence is encodable because
// header values are escaped and the body is raw.
std::string encode_message(const Message& message);

// Parses a message. Fails with kFormat when the version token is missing or
// unknown, when a header token has no `=`, or when the timestamp is not a
// number. Unknown header keys are ignored for forward compatibility.
foundation::Result<Message> decode_message(std::string_view wire);

// Escapes a header value: `%`, space, `=`, CR and LF become `%XX`. Other bytes,
// including UTF-8 sequences, pass through unchanged.
std::string escape_header_value(std::string_view value);

// Reverses escape_header_value(). Fails with kFormat on a truncated or
// non-hexadecimal `%` sequence.
foundation::Result<std::string> unescape_header_value(std::string_view text);

}  // namespace apparch::domain
