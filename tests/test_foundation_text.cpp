// Split from the former monolithic test_core.cpp. Every file registers its own
// cases through APPARCH_TEST_CASE; the binary has a single main().
#include "support/test_helpers.hpp"
#include "support/media_fakes.hpp"

#include "application/file_browser.hpp"
#include "application/media_player.hpp"
#include "application/kv_note_repository.hpp"
#include "application/workspace.hpp"
#include "foundation/core/bit_flags.hpp"
#include "foundation/core/bytes.hpp"
#include "foundation/core/noncopyable.hpp"
#include "foundation/system/config.hpp"
#include "foundation/diagnostics/event.hpp"
#include "foundation/diagnostics/metrics.hpp"
#include "foundation/diagnostics/stopwatch.hpp"
#include "foundation/system/file.hpp"
#include "foundation/system/file_watch.hpp"
#include "foundation/system/error_text.hpp"
#include "foundation/system/env.hpp"
#include "foundation/system/mmap.hpp"
#include "foundation/text/format.hpp"
#include "foundation/text/base64.hpp"
#include "foundation/text/hex.hpp"
#include "foundation/text/humanize.hpp"
#include "foundation/system/id.hpp"
#include "foundation/system/path.hpp"
#include "foundation/system/plugin.hpp"
#include "foundation/system/shared_library.hpp"
#include "foundation/text/json.hpp"
#include "foundation/diagnostics/log.hpp"
#include "foundation/diagnostics/log_format.hpp"
#include "foundation/system/process.hpp"
#include "foundation/core/result.hpp"
#include "foundation/core/scope.hpp"
#include "foundation/text/string.hpp"
#include "foundation/text/checksum.hpp"
#include "foundation/text/compress.hpp"
#include "foundation/text/glob.hpp"
#include "foundation/text/regex.hpp"
#include "foundation/text/unicode.hpp"
#include "foundation/diagnostics/test.hpp"
#include "foundation/system/thread.hpp"
#include "foundation/system/time.hpp"
#include "platform/http.hpp"
#include "platform/store_factory.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <mutex>

using namespace apparch;
using namespace apparch::platform;
using namespace apparch::test_support;

APPARCH_TEST_CASE("string helpers") {
  APPARCH_CHECK_EQ(foundation::trim("  hi \n"), std::string("hi"));
  APPARCH_CHECK_EQ(foundation::to_lower("AbC"), std::string("abc"));
  APPARCH_CHECK_EQ(foundation::split("a,b,c", ',').size(), 3U);
}

APPARCH_TEST_CASE("binary reader") {
  const std::vector<std::uint8_t> bytes = {0x78U, 0x56U, 0x34U, 0x12U,
                                           0xEFU, 0xBEU, 0xADU, 0xDEU};
  foundation::BinaryReader reader(bytes.data(), bytes.size());
  APPARCH_CHECK_EQ(reader.u32_le_at(0U), 0x12345678U);
  APPARCH_CHECK_EQ(reader.u64_le_at(0U), 0xDEADBEEF12345678ULL);

  std::uint32_t value = 0U;
  APPARCH_CHECK(reader.seek(0U) && reader.read_u32_le(value));
  APPARCH_CHECK_EQ(value, 0x12345678U);
  APPARCH_CHECK(reader.seek(bytes.size()) && !reader.read_u32_le(value));
}

APPARCH_TEST_CASE("extended string helpers") {
  APPARCH_CHECK(foundation::contains("hello", "ell"));
  APPARCH_CHECK(foundation::starts_with("hello", "he"));
  APPARCH_CHECK(foundation::ends_with("hello", "lo"));
  APPARCH_CHECK_EQ(
      foundation::join(std::vector<std::string>{"a", "b", "c"}, ","),
      std::string("a,b,c"));
  APPARCH_CHECK_EQ(foundation::replace("a-b-c", "-", "_"),
                   std::string("a_b_c"));
  APPARCH_CHECK(foundation::utf8_valid("中文abc"));
  APPARCH_CHECK_EQ(foundation::utf8_length("中文abc"), 5U);
  APPARCH_CHECK(!foundation::utf8_valid("\xff"));
  APPARCH_CHECK_EQ(foundation::url_encode("a b&c"),
                   std::string("a%20b%26c"));
  APPARCH_CHECK_EQ(foundation::url_decode("a+b%20c"),
                   std::string("a b c"));
}

APPARCH_TEST_CASE("hex and padding helpers") {
  APPARCH_CHECK_EQ(foundation::hex(0U), std::string("0x0"));
  APPARCH_CHECK_EQ(foundation::hex(0xabcdefU), std::string("0xabcdef"));
  APPARCH_CHECK_EQ(foundation::hex_padded(1U),
                   std::string("0x0000000000000001"));
  APPARCH_CHECK_EQ(foundation::hex_padded(0xabcdefU, 8U),
                   std::string("0x00abcdef"));
  APPARCH_CHECK_EQ(foundation::pad_left("7", 3U), std::string("  7"));
  APPARCH_CHECK_EQ(foundation::pad_right("7", 3U), std::string("7  "));
  APPARCH_CHECK_EQ(foundation::pad_left("abcd", 2U), std::string("abcd"));
}

APPARCH_TEST_CASE("json parse and access") {
  const auto parsed = foundation::JsonValue::parse(R"({
    "name": "apparch",
    "version": 1,
    "ratio": 1.5,
    "active": true,
    "tags": ["a", "b"],
    "nested": {"x": null}
  })");
  APPARCH_CHECK(parsed.ok());
  const auto& root = parsed.value();
  APPARCH_CHECK(root.is_object());
  APPARCH_CHECK_EQ(root["name"].as_string(), std::string("apparch"));
  APPARCH_CHECK_EQ(root["version"].as_int(), 1);
  APPARCH_CHECK_EQ(root["ratio"].as_double(), 1.5);
  APPARCH_CHECK(root["active"].as_bool());
  APPARCH_CHECK_EQ(root["tags"].size(), 2U);
  APPARCH_CHECK_EQ(root["tags"][1].as_string(), std::string("b"));
  APPARCH_CHECK(root["nested"]["x"].is_null());
  APPARCH_CHECK(root.contains("name"));
  APPARCH_CHECK(!root.contains("missing"));
  APPARCH_CHECK_EQ(root["missing"].as_string("fallback"), std::string("fallback"));
}

APPARCH_TEST_CASE("json build and roundtrip") {
  foundation::JsonValue root = foundation::JsonValue::object();
  root["name"] = "apparch";
  root["count"] = 3;
  root["enabled"] = true;
  root["items"] = foundation::JsonValue::array();
  root["items"].push_back("a");
  root["items"].push_back(2);
  root["items"].push_back(foundation::JsonValue::object());
  root["items"][2]["id"] = 7;
  root["unicode"] = "\xE4\xB8\xAD\xE6\x96\x87";

  const std::string compact = root.dump();
  APPARCH_CHECK(compact.find("\"name\":\"apparch\"") != std::string::npos);
  APPARCH_CHECK(compact.find("\"count\":3") != std::string::npos);

  const auto reparsed = foundation::JsonValue::parse(compact);
  APPARCH_CHECK(reparsed.ok());
  APPARCH_CHECK_EQ(reparsed.value()["items"][2]["id"].as_int(), 7);
  APPARCH_CHECK_EQ(reparsed.value()["unicode"].as_string(),
                   std::string("\xE4\xB8\xAD\xE6\x96\x87"));

  const std::string pretty = root.dump(2);
  APPARCH_CHECK(pretty.find('\n') != std::string::npos);
  APPARCH_CHECK(pretty.find("  \"name\"") != std::string::npos);
}

APPARCH_TEST_CASE("text extras: case, trim, replace_all, base64") {
  APPARCH_CHECK_EQ(foundation::to_upper("aBc"), std::string("ABC"));
  APPARCH_CHECK_EQ(foundation::ltrim("  hi \t"), std::string("hi \t"));
  APPARCH_CHECK_EQ(foundation::rtrim("  hi \t"), std::string("  hi"));
  std::string text = "a-b-a-b";
  APPARCH_CHECK_EQ(foundation::replace_all(text, "a", "X"), 2U);
  APPARCH_CHECK_EQ(text, std::string("X-b-X-b"));
  APPARCH_CHECK_EQ(foundation::replace_all(text, "", "z"), 0U);

  APPARCH_CHECK_EQ(foundation::base64_encode("Man"), std::string("TWFu"));
  APPARCH_CHECK_EQ(foundation::base64_encode("Ma"), std::string("TWE="));
  APPARCH_CHECK_EQ(foundation::base64_encode("M"), std::string("TQ=="));
  std::string decoded;
  APPARCH_CHECK(foundation::base64_decode("TWFu", decoded));
  APPARCH_CHECK_EQ(decoded, std::string("Man"));
  APPARCH_CHECK(!foundation::base64_decode("TWF@", decoded));  // invalid char
}

APPARCH_TEST_CASE("format size") {
  APPARCH_CHECK_EQ(foundation::format_size(0U), std::string("0 B"));
  APPARCH_CHECK_EQ(foundation::format_size(1023U), std::string("1023 B"));
  APPARCH_CHECK_EQ(foundation::format_size(1024U), std::string("1.0 KB"));
  APPARCH_CHECK_EQ(foundation::format_size(1536U), std::string("1.5 KB"));
  APPARCH_CHECK_EQ(foundation::format_size(1024U * 1024U), std::string("1.0 MB"));
}

APPARCH_TEST_CASE("glob matching") {
  using foundation::glob_is_literal;
  using foundation::glob_match;

  APPARCH_CHECK(glob_match("*.txt", "a.txt"));
  APPARCH_CHECK(!glob_match("*.txt", "a.md"));
  APPARCH_CHECK(glob_match("a?c", "abc"));
  APPARCH_CHECK(!glob_match("a?c", "a/c"));
  // A single star never crosses a separator; a double star does.
  APPARCH_CHECK(!glob_match("*", "a/b"));
  APPARCH_CHECK(glob_match("**", "a/b"));
  APPARCH_CHECK(glob_match("[a-c]x", "bx"));
  APPARCH_CHECK(!glob_match("[a-c]x", "dx"));
  APPARCH_CHECK(glob_match("[!a-c]x", "dx"));
  APPARCH_CHECK(glob_match("[^a-c]x", "dx"));
  APPARCH_CHECK(glob_match("src/**/test.cpp", "src/test.cpp"));
  APPARCH_CHECK(glob_match("src/**/test.cpp", "src/a/b/test.cpp"));
  APPARCH_CHECK(!glob_match("src/**/test.cpp", "src/a/b/test.hpp"));
  APPARCH_CHECK(glob_match("a/**", "a/b/c"));
  // An unterminated class is a literal '['.
  APPARCH_CHECK(glob_match("[abc", "[abc"));
  APPARCH_CHECK(glob_is_literal("plain.txt"));
  APPARCH_CHECK(!glob_is_literal("a*"));
  APPARCH_CHECK(!glob_is_literal("a?"));
  APPARCH_CHECK(!glob_is_literal("a[bc]"));
}

APPARCH_TEST_CASE("checksums and hashes") {
  // Standard check value for CRC-32/IEEE.
  APPARCH_CHECK_EQ(foundation::crc32("123456789"), 0xCBF43926U);
  // Chunked hashing must equal hashing the whole buffer at once.
  APPARCH_CHECK_EQ(foundation::crc32("456789", foundation::crc32("123")),
                   foundation::crc32("123456789"));

  APPARCH_CHECK_EQ(foundation::fnv1a64(""), 14695981039346656037ULL);
  APPARCH_CHECK_EQ(foundation::fnv1a64("a"), 0xaf63dc4c8601ec8cULL);

  APPARCH_CHECK_EQ(
      foundation::sha256_hex(""),
      std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b78"
                  "52b855"));
  APPARCH_CHECK_EQ(
      foundation::sha256_hex("abc"),
      std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f2"
                  "0015ad"));
  APPARCH_CHECK_EQ(
      foundation::sha256_hex(
          "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
      std::string("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419"
                  "db06c1"));

  // RFC 4231 test case 1.
  APPARCH_CHECK_EQ(
      foundation::hmac_sha256_hex(std::string(20, '\x0b'), "Hi There"),
      std::string("b0344c61d8db38535ca8afceaf0bf12b"
                  "881dc200c9833da726e9376c2e32cff7"));
  foundation::Sha256Stream stream;
  stream.update("abc");
  stream.update("def");
  APPARCH_CHECK_EQ(stream.finish().hex(), foundation::sha256_hex("abcdef"));
  APPARCH_CHECK_EQ(stream.finish().hex(), foundation::sha256_hex(""));

  APPARCH_CHECK(foundation::constant_time_equal("secret", "secret"));
  APPARCH_CHECK(!foundation::constant_time_equal("secret", "secrex"));
  APPARCH_CHECK(!foundation::constant_time_equal("secret", "sec"));
}

APPARCH_TEST_CASE("unicode conversion") {
  const auto chinese = foundation::utf8_to_utf16("\xE4\xB8\xAD\xE6\x96\x87");
  APPARCH_CHECK(chinese.ok());
  APPARCH_CHECK_EQ(chinese.value().size(), std::size_t(2));
  APPARCH_CHECK_EQ(static_cast<std::uint32_t>(chinese.value()[0]), 0x4E2DU);

  // U+1F600 becomes a surrogate pair in UTF-16 and must round-trip.
  const auto emoji = foundation::utf8_to_utf16("\xF0\x9F\x98\x80");
  APPARCH_CHECK(emoji.ok());
  APPARCH_CHECK_EQ(emoji.value().size(), std::size_t(2));
  APPARCH_CHECK_EQ(static_cast<std::uint32_t>(emoji.value()[0]), 0xD83DU);
  APPARCH_CHECK_EQ(static_cast<std::uint32_t>(emoji.value()[1]), 0xDE00U);
  const auto back = foundation::utf16_to_utf8(emoji.value());
  APPARCH_CHECK(back.ok());
  const std::string back_text = back.value();
  APPARCH_CHECK_EQ(back_text, std::string("\xF0\x9F\x98\x80"));

  const auto code_points =
      foundation::utf8_to_utf32("a\xE4\xB8\xAD\xF0\x9F\x98\x80");
  APPARCH_CHECK(code_points.ok());
  APPARCH_CHECK_EQ(code_points.value().size(), std::size_t(3));
  APPARCH_CHECK_EQ(static_cast<std::uint32_t>(code_points.value()[1]), 0x4E2DU);
  const auto utf8_again = foundation::utf32_to_utf8(code_points.value());
  APPARCH_CHECK(utf8_again.ok());
  const std::string utf8_again_text = utf8_again.value();
  APPARCH_CHECK_EQ(utf8_again_text,
                   std::string("a\xE4\xB8\xAD\xF0\x9F\x98\x80"));

  // Invalid input fails instead of silently becoming U+FFFD.
  APPARCH_CHECK(!foundation::utf8_to_utf16("\xFF").ok());
  APPARCH_CHECK(!foundation::utf8_to_utf16("\xC0\x80").ok());      // overlong
  APPARCH_CHECK(!foundation::utf8_to_utf16("\xED\xA0\x80").ok());  // surrogate
  APPARCH_CHECK(!foundation::utf8_to_utf16("\xE4\xB8").ok());      // truncated
  const auto lone = foundation::utf16_to_utf8(std::u16string(1, u'\xD800'));
  APPARCH_CHECK(!lone.ok());
  APPARCH_CHECK(lone.error().is(foundation::ErrorCode::kFormat));
}

APPARCH_TEST_CASE("compression roundtrip") {
  const std::string input =
      "apparch compression roundtrip " + std::string(1000, 'x');

  if (!foundation::compression_available()) {
    // A build without a backend must say so instead of storing the data as-is.
    const auto packed = foundation::compress(input);
    APPARCH_CHECK(!packed.ok());
    APPARCH_CHECK(packed.error().is(foundation::ErrorCode::kNotConfigured));
    return;
  }

  for (const foundation::CompressionFormat format :
       {foundation::CompressionFormat::kZlib,
        foundation::CompressionFormat::kGzip,
        foundation::CompressionFormat::kDeflate}) {
    const auto packed = foundation::compress(input, format);
    APPARCH_CHECK(packed.ok());
    const std::string packed_text = packed.value();
    APPARCH_CHECK(packed_text.size() < input.size());

    const auto unpacked = foundation::decompress(packed_text, format);
    APPARCH_CHECK(unpacked.ok());
    const std::string unpacked_text = unpacked.value();
    APPARCH_CHECK_EQ(unpacked_text, input);
  }

  const auto packed = foundation::compress(input);
  APPARCH_CHECK(packed.ok());
  std::string corrupt = packed.value();
  corrupt[corrupt.size() / 2U] ^= 0xFF;
  APPARCH_CHECK(!foundation::decompress(corrupt).ok());

  const std::string truncated = packed.value().substr(0U, packed.value().size() / 2U);
  APPARCH_CHECK(!foundation::decompress(truncated).ok());

  // The output cap must stop a decompression bomb, not just be advisory.
  APPARCH_CHECK(!foundation::decompress(packed.value(),
                                        foundation::CompressionFormat::kZlib, 16U)
                     .ok());
}

APPARCH_TEST_CASE("brotli compression") {
  const std::string input = "apparch brotli roundtrip " + std::string(2000, 'y');

  if (!foundation::brotli_available()) {
    // Without the brotli backend the format must say so instead of silently
    // storing or misreading data.
    APPARCH_CHECK(!foundation::brotli_compress(input).ok());
    APPARCH_CHECK(!foundation::brotli_decompress("\x1b\x3f\x00").ok());
    APPARCH_CHECK(!foundation::brotli_compress(input).ok());
    APPARCH_CHECK(!foundation::format_available(
        foundation::CompressionFormat::kBrotli));
    return;
  }
  APPARCH_CHECK(
      foundation::format_available(foundation::CompressionFormat::kBrotli));

  const auto packed =
      foundation::compress(input, foundation::CompressionFormat::kBrotli, 5);
  APPARCH_CHECK(packed.ok());
  const std::string packed_text = packed.value();
  APPARCH_CHECK(packed_text.size() < input.size());

  const auto unpacked = foundation::decompress(packed_text,
                                               foundation::CompressionFormat::kBrotli);
  APPARCH_CHECK(unpacked.ok());
  APPARCH_CHECK_EQ(unpacked.value(), input);

  // Direct brotli_* entry points behave identically.
  const auto direct = foundation::brotli_decompress(packed_text);
  APPARCH_CHECK(direct.ok());
  APPARCH_CHECK_EQ(direct.value(), input);

  // Corrupt, truncated and capped inputs all fail with kFormat.
  std::string corrupt = packed_text;
  corrupt[corrupt.size() / 2U] ^= 0xFF;
  APPARCH_CHECK(!foundation::brotli_decompress(corrupt).ok());
  APPARCH_CHECK(!foundation::brotli_decompress(packed_text.substr(
                    0U, packed_text.size() / 2U))
                     .ok());
  APPARCH_CHECK(!foundation::brotli_decompress(packed_text, 16U).ok());
}

APPARCH_TEST_CASE("incremental decompression") {
  if (!foundation::compression_available()) return;

  // Large enough that several push() chunks and the internal 64 KiB buffers
  // are all exercised.
  const std::string input =
      "apparch incremental decompression " + std::string(150000, 'n');

  for (const foundation::CompressionFormat format :
       {foundation::CompressionFormat::kZlib,
        foundation::CompressionFormat::kGzip,
        foundation::CompressionFormat::kDeflate}) {
    const auto packed = foundation::compress(input, format);
    APPARCH_CHECK(packed.ok());
    const std::string& payload = packed.value();

    auto stream = foundation::DecompressStream::create(format, 1U << 20U);
    APPARCH_CHECK(stream.ok());
    if (!stream.ok()) return;
    APPARCH_CHECK(!stream.value()->finished());

    // Odd-sized chunks so block boundaries never align.
    std::string output;
    for (std::size_t offset = 0U; offset < payload.size(); offset += 7001U) {
      const auto piece = stream.value()->push(
          std::string_view(payload).substr(offset, 7001U));
      APPARCH_CHECK(piece.ok());
      if (!piece.ok()) return;
      output += piece.value();
    }
    const auto tail = stream.value()->finish();
    APPARCH_CHECK(tail.ok());
    if (!tail.ok()) return;
    output += tail.value();
    APPARCH_CHECK_EQ(output, input);
    APPARCH_CHECK(stream.value()->finished());

    // Anything fed after the end is trailing garbage, not silent loss.
    const auto extra = stream.value()->push("trailing");
    APPARCH_CHECK(!extra.ok());
  }

  // Truncation is caught at finish(), not silently swallowed.
  {
    const auto packed =
        foundation::compress(input, foundation::CompressionFormat::kGzip);
    APPARCH_CHECK(packed.ok());
    auto stream = foundation::DecompressStream::create(
        foundation::CompressionFormat::kGzip);
    APPARCH_CHECK(stream.ok());
    if (!stream.ok()) return;
    const auto half = stream.value()->push(packed.value().substr(
        0U, packed.value().size() / 2U));
    APPARCH_CHECK(half.ok());
    const auto done = stream.value()->finish();
    APPARCH_CHECK(!done.ok());
    APPARCH_CHECK(done.error().is(foundation::ErrorCode::kFormat));
  }

  // Corruption fails instead of producing bytes.
  {
    const auto packed =
        foundation::compress(input, foundation::CompressionFormat::kGzip);
    APPARCH_CHECK(packed.ok());
    std::string payload = packed.value();
    payload[payload.size() / 3U] ^= 0x5A;
    auto stream = foundation::DecompressStream::create(
        foundation::CompressionFormat::kGzip);
    APPARCH_CHECK(stream.ok());
    if (!stream.ok()) return;
    auto pushed = stream.value()->push(payload);
    // The error may surface on push or on finish depending on where the
    // corrupted block lands; either way it must not pass silently.
    if (pushed.ok()) {
      const auto done = stream.value()->finish();
      APPARCH_CHECK(!done.ok());
    }
  }

  // The cap counts the combined decoded output across pushes.
  {
    const auto packed =
        foundation::compress(input, foundation::CompressionFormat::kGzip);
    APPARCH_CHECK(packed.ok());
    auto stream = foundation::DecompressStream::create(
        foundation::CompressionFormat::kGzip, 1024U);
    APPARCH_CHECK(stream.ok());
    if (!stream.ok()) return;
    auto pushed = stream.value()->push(packed.value());
    APPARCH_CHECK(!pushed.ok());
    APPARCH_CHECK(pushed.error().is(foundation::ErrorCode::kFormat));
  }

  // Trailing garbage after a complete gzip stream is a framing bug.
  {
    const auto packed =
        foundation::compress("short", foundation::CompressionFormat::kGzip);
    APPARCH_CHECK(packed.ok());
    auto stream = foundation::DecompressStream::create(
        foundation::CompressionFormat::kGzip);
    APPARCH_CHECK(stream.ok());
    if (!stream.ok()) return;
    auto pushed = stream.value()->push(packed.value() + "junk");
    // Junk may be reported by push (same chunk) or by finish (later chunk).
    if (pushed.ok()) {
      const auto done = stream.value()->finish();
      APPARCH_CHECK(!done.ok());
    }
  }
}

APPARCH_TEST_CASE("incremental brotli decompression") {
  if (!foundation::brotli_available()) return;

  const std::string input =
      "apparch incremental brotli " + std::string(90000, 'm');
  const auto packed =
      foundation::compress(input, foundation::CompressionFormat::kBrotli);
  APPARCH_CHECK(packed.ok());
  if (!packed.ok()) return;
  const std::string& payload = packed.value();

  auto stream = foundation::DecompressStream::create(
      foundation::CompressionFormat::kBrotli, 1U << 20U);
  APPARCH_CHECK(stream.ok());
  if (!stream.ok()) return;

  std::string output;
  for (std::size_t offset = 0U; offset < payload.size(); offset += 997U) {
    const auto piece =
        stream.value()->push(std::string_view(payload).substr(offset, 997U));
    APPARCH_CHECK(piece.ok());
    if (!piece.ok()) return;
    output += piece.value();
  }
  const auto tail = stream.value()->finish();
  APPARCH_CHECK(tail.ok());
  if (!tail.ok()) return;
  output += tail.value();
  APPARCH_CHECK_EQ(output, input);

  // Truncated brotli input fails at finish().
  auto broken = foundation::DecompressStream::create(
      foundation::CompressionFormat::kBrotli);
  APPARCH_CHECK(broken.ok());
  if (!broken.ok()) return;
  const auto half = broken.value()->push(payload.substr(0U, payload.size() / 2U));
  APPARCH_CHECK(half.ok());
  const auto done = broken.value()->finish();
  APPARCH_CHECK(!done.ok());
}

APPARCH_TEST_CASE("legacy credential digests") {
  APPARCH_CHECK_EQ(foundation::md5("abc").hex(),
                   std::string("900150983cd24fb0d6963f7d28e17f72"));
  APPARCH_CHECK_EQ(
      foundation::sha1("abc").hex(),
      std::string("a9993e364706816aba3e25717850c26c9cd0d89d"));
  APPARCH_CHECK_EQ(
      foundation::hmac_sha1("key", "The quick brown fox jumps over the lazy dog")
          .hex(),
      std::string("de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9"));
}

APPARCH_TEST_CASE("regex") {
  const auto number = foundation::Regex::compile("\\d{3}-\\d{4}");
  APPARCH_CHECK(number.ok());
  APPARCH_CHECK(number.value().matches("555-1234"));
  APPARCH_CHECK(!number.value().matches("555-12345"));
  APPARCH_CHECK(number.value().search("call 555-1234 now"));

  const auto groups = foundation::Regex::compile("(\\w+)@(\\w+)\\.com");
  APPARCH_CHECK(groups.ok());
  const auto user = groups.value().capture("mail: alice@example.com", 1);
  APPARCH_CHECK(user.has_value());
  const std::string user_text = user.value_or("");
  APPARCH_CHECK_EQ(user_text, std::string("alice"));

  const auto missing_group = groups.value().capture("no match here", 1);
  APPARCH_CHECK(!missing_group.has_value());

  const std::string replaced =
      groups.value().replace_all("a@x.com b@y.com", "$1");
  APPARCH_CHECK_EQ(replaced, std::string("a b"));

  const auto insensitive = foundation::Regex::compile("hello", true);
  APPARCH_CHECK(insensitive.ok());
  APPARCH_CHECK(insensitive.value().matches("HeLLo"));

  // An invalid pattern is a compile failure, not an empty regex.
  const auto broken = foundation::Regex::compile("(");
  APPARCH_CHECK(!broken.ok());
  APPARCH_CHECK(broken.error().is(foundation::ErrorCode::kFormat));
}
