#include "foundation/core/result.hpp"
#include "foundation/system/file.hpp"
#include "foundation/system/path.hpp"
#include "platform/image.hpp"

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <string>
#include <string_view>

// apparch_image_info - decode an image with a plugin decoder.
//
//   apparch_image_info <image> [--plugin-dir <dir>]
//
// Decoders are discovered in <dir> (default: the executable's directory), so
// dropping a new decoder library next to the binary is all it takes to add a
// format.

namespace {

void print_usage() {
  std::printf(
      "usage: apparch_image_info <image> [--plugin-dir <dir>]\n"
      "\n"
      "Decodes <image> with the first plugin decoder that recognises it and\n"
      "prints its dimensions. --plugin-dir defaults to the directory holding\n"
      "this executable.\n");
}

}  // namespace

int main(int argc, char** argv) {
  using namespace apparch;

  std::filesystem::path image_file;
  std::filesystem::path plugin_dir;
  for (int i = 1; i < argc; ++i) {
    const std::string arg(argv[i]);
    if (arg == "-h" || arg == "--help") {
      print_usage();
      return 0;
    }
    if (arg == "--plugin-dir") {
      if (i + 1 >= argc) {
        std::fprintf(stderr, "--plugin-dir needs a value\n");
        return 2;
      }
      plugin_dir = argv[++i];
      continue;
    }
    if (image_file.empty()) {
      image_file = arg;
      continue;
    }
    std::fprintf(stderr, "unexpected argument: %s\n", arg.c_str());
    return 2;
  }
  if (image_file.empty()) {
    print_usage();
    return 2;
  }
  if (plugin_dir.empty()) {
    plugin_dir = foundation::executable_dir();
  }
  if (plugin_dir.empty()) {
    std::fprintf(stderr, "cannot determine the plugin directory\n");
    return 2;
  }

  bool read_ok = false;
  const std::string bytes = foundation::read_file(image_file, read_ok);
  if (!read_ok) {
    std::fprintf(stderr, "cannot read %s\n", image_file.string().c_str());
    return 2;
  }

  platform::ImageDecoders decoders = platform::ImageDecoders::scan(plugin_dir);
  for (const std::string& error : decoders.errors()) {
    std::fprintf(stderr, "skipped: %s\n", error.c_str());
  }
  if (decoders.empty()) {
    std::fprintf(stderr, "no image decoder plugins in %s\n",
                 plugin_dir.string().c_str());
    return 1;
  }

  const auto* data = reinterpret_cast<const std::uint8_t*>(bytes.data());
  const platform::ImageDecoder* decoder = decoders.detect(data, bytes.size());
  if (decoder == nullptr) {
    std::fprintf(stderr, "no decoder recognised %s\n",
                 image_file.string().c_str());
    return 1;
  }

  foundation::Result<platform::Image> decoded =
      decoder->decode(data, bytes.size());
  if (!decoded) {
    std::fprintf(stderr, "decode failed: %s\n",
                 decoded.error().message.c_str());
    return 1;
  }

  const platform::Image& image = decoded.value();
  const std::string_view name = decoder->name();
  std::printf("file: %s\n", image_file.string().c_str());
  std::printf("decoder: %.*s\n", static_cast<int>(name.size()), name.data());
  std::printf("size: %ux%u\n", image.width, image.height);
  std::printf("channels: %u\n", image.channels);
  std::printf("bytes: %zu\n", image.pixels.size());
  return 0;
}
