#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <Psapi.h>
#include <array>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string_view>

extern "C" __declspec(dllimport) int SensorVersion() noexcept;
namespace fs = std::filesystem;

static fs::path module_path(HMODULE module) {
    std::array<wchar_t, 32768> buf{};
    const auto n = GetModuleFileNameW(module, buf.data(), static_cast<DWORD>(buf.size()));
    if (n == 0 || n >= buf.size()) throw std::runtime_error("GetModuleFileNameW");
    return fs::path(buf.data());
}

int wmain(int argc, wchar_t** argv) try {
    if (argc != 2) return 64;
    const std::wstring_view mode(argv[1]);
    if (mode != L"normal" && mode != L"extension" && mode != L"alternate") return 64;
    const auto dir = module_path(nullptr).parent_path();
    const auto core = GetModuleHandleW(L"sensor1.dll");
    if (!core || SensorVersion() != 1 || module_path(core) != dir / L"sensor1.dll") return 65;
    const auto plugin = dir / (mode == L"alternate" ? L"alt" : L"plugins") / L"feature.dll";
    const auto feature = LoadLibraryExW(plugin.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!feature) return 66;
    if (mode == L"extension" && !LoadLibraryExW((dir / L"extra.dll").c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)) return 67;
    // Snapshot only this process. No observations of other applications.
    std::array<HMODULE, 512> modules{};
    DWORD needed{};
    if (!K32EnumProcessModules(GetCurrentProcess(), modules.data(), static_cast<DWORD>(sizeof(modules)), &needed)
        || needed > sizeof(modules) || needed % sizeof(HMODULE)) return 68;
    std::cout << BUILD_ID << '\t' << GetCurrentProcessId() << '\n';
    for (size_t i = 0; i < needed / sizeof(HMODULE); ++i) {
        const auto path = module_path(modules[i]);
        const auto relative = path.lexically_relative(dir);
        if (relative.empty() || *relative.begin() == L".." || path.extension() != L".dll") continue;
        const auto name = relative.generic_u8string();
        std::cout.write(reinterpret_cast<const char*>(name.data()), static_cast<std::streamsize>(name.size()));
        std::cout << '\n';
    }
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 70;
}
