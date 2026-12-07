from conan import ConanFile
from conan.tools.cmake import CMakeDeps, CMakeToolchain, cmake_layout


class AppArchConan(ConanFile):
    name = "apparch"
    version = "0.2.0"
    license = "MIT"
    settings = "os", "compiler", "build_type", "arch"
    options = {
        "with_fmt": [True, False],
        "with_spdlog": [True, False],
        "with_json": [True, False],
        "with_zlib": [True, False],
        "with_sqlite": [True, False],
        "with_player": [True, False],
        "with_downloader": [True, False],
        # Crashpad builds crashpad_handler + client from source with GN/Ninja.
        # vcpkg has no crashpad port, so this backend is Conan only.
        "with_crashpad": [True, False],
    }
    default_options = {
        "with_fmt": False,
        "with_spdlog": False,
        "with_json": False,
        "with_zlib": False,
        "with_sqlite": False,
        "with_player": False,
        "with_downloader": False,
        "with_crashpad": False,
    }
    exports_sources = "CMakeLists.txt", "cmake/*", "src/*", "tests/*"

    def requirements(self):
        if self.options.with_fmt:
            self.requires("fmt/[>=10 <11]")
        if self.options.with_spdlog:
            # spdlog 1.14+ pins fmt 10.x, so keep the fmt range consistent
            # when both backends are enabled at once.
            self.requires("spdlog/[>=1.12 <2]")
        if self.options.with_json:
            self.requires("nlohmann_json/[>=3.11 <4]")
        if self.options.with_zlib:
            self.requires("zlib/[>=1.2.13 <2]")
        if self.options.with_sqlite:
            self.requires("sqlite3/[>=3.45 <4]")
        if self.options.with_crashpad:
            self.requires("crashpad/cci.20220219")

    def layout(self):
        cmake_layout(self)

    def generate(self):
        toolchain = CMakeToolchain(self)
        toolchain.variables["APPARCH_FORMAT_BACKEND"] = "1" if self.options.with_fmt else "0"
        toolchain.variables["APPARCH_LOG_BACKEND"] = "1" if self.options.with_spdlog else "0"
        toolchain.variables["APPARCH_JSON_BACKEND"] = "1" if self.options.with_json else "0"
        toolchain.variables["APPARCH_COMPRESS_BACKEND"] = "1" if self.options.with_zlib else "0"
        toolchain.variables["APPARCH_WITH_SQLITE"] = bool(self.options.with_sqlite)
        toolchain.variables["APPARCH_CRASH_BACKEND"] = "1" if self.options.with_crashpad else "0"
        toolchain.generate()
        deps = CMakeDeps(self)
        deps.generate()
