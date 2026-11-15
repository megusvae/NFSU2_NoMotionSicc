#include <windows.h>
#include <winnt.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>

#include <safetyhook.hpp>

namespace {

// Exact upstream signature for the three stack-local zeros in CubicCameraMover::Update.
// This signature is intentionally exact: if the target executable differs, refuse to hook.
constexpr std::array<std::uint8_t, 36> kDriftCameraSignature{
    0xC7, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xC7, 0x84, 0x24, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xC7, 0x84, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x8B, 0x4E, 0x2C
};
constexpr std::size_t kHookOffset = 33;

HMODULE g_module = nullptr;
bool g_forceDriftCamera = true;
safetyhook::MidHook g_driftCameraHook{};

void Log(const wchar_t* message) {
    OutputDebugStringW(L"[NFSU2 Drift Camera] ");
    OutputDebugStringW(message);
    OutputDebugStringW(L"\n");
}

std::filesystem::path PluginDirectory() {
    std::wstring path(32768, L'\0');
    const DWORD length = GetModuleFileNameW(g_module, path.data(), static_cast<DWORD>(path.size()));
    if (length == 0 || length >= path.size()) {
        return {};
    }
    path.resize(length);
    return std::filesystem::path(path).parent_path();
}

bool ReadEnabledSetting() {
    const auto configPath = PluginDirectory() / L"NFSU2_DriftCamera.ini";
    std::ifstream input(configPath);
    if (!input) {
        return true; // Default: on, matching the user's requested behavior.
    }

    std::string line;
    while (std::getline(input, line)) {
        const auto first = line.find_first_not_of(" \t\r\n");
        if (first == std::string::npos || line[first] == '#' || line[first] == ';' || line[first] == '[') {
            continue;
        }
        const auto equals = line.find('=', first);
        if (equals == std::string::npos) {
            continue;
        }

        auto keyBegin = line.find_first_not_of(" \t", first);
        auto keyEnd = line.find_last_not_of(" \t", equals - 1);
        auto valueBegin = line.find_first_not_of(" \t", equals + 1);
        if (keyBegin == std::string::npos || keyEnd == std::string::npos || valueBegin == std::string::npos) {
            continue;
        }

        std::string_view key(line.data() + keyBegin, keyEnd - keyBegin + 1);
        if (key == "ForceDriftCamera") {
            const std::string_view value(line.data() + valueBegin, line.find_last_not_of(" \t\r\n") - valueBegin + 1);
            return value == "1" || value == "true" || value == "TRUE" || value == "yes";
        }
    }
    return true;
}

bool IsX86Executable(HMODULE module, const IMAGE_NT_HEADERS32*& ntHeaders) {
    const auto* base = reinterpret_cast<const std::uint8_t*>(module);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        return false;
    }

    ntHeaders = reinterpret_cast<const IMAGE_NT_HEADERS32*>(base + dos->e_lfanew);
    return ntHeaders->Signature == IMAGE_NT_SIGNATURE &&
           ntHeaders->FileHeader.Machine == IMAGE_FILE_MACHINE_I386 &&
           ntHeaders->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC;
}

std::uint8_t* FindUniqueSignature(HMODULE module) {
    const IMAGE_NT_HEADERS32* nt = nullptr;
    if (!IsX86Executable(module, nt)) {
        Log(L"speed2.exe is not a valid 32-bit PE image; no hook installed.");
        return nullptr;
    }

    const auto* base = reinterpret_cast<const std::uint8_t*>(module);
    const auto* section = IMAGE_FIRST_SECTION(nt);
    std::uint8_t* match = nullptr;
    unsigned matchCount = 0;

    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        if ((section->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) {
            continue;
        }
        const std::size_t sectionSize = section->Misc.VirtualSize != 0
            ? section->Misc.VirtualSize
            : section->SizeOfRawData;
        if (sectionSize < kDriftCameraSignature.size()) {
            continue;
        }

        const auto* begin = base + section->VirtualAddress;
        for (std::size_t offset = 0; offset <= sectionSize - kDriftCameraSignature.size(); ++offset) {
            if (std::equal(kDriftCameraSignature.begin(), kDriftCameraSignature.end(), begin + offset)) {
                match = const_cast<std::uint8_t*>(begin + offset);
                if (++matchCount > 1) {
                    Log(L"Camera signature matched more than once; refusing to install hook.");
                    return nullptr;
                }
            }
        }
    }

    if (matchCount != 1) {
        Log(L"Expected camera signature was not found exactly once; no hook installed.");
        return nullptr;
    }
    return match;
}

void DriftCameraMidHook(SafetyHookContext& regs) {
    if (!g_forceDriftCamera) {
        return;
    }

    // At the upstream hook point, esp+0x100 is the three-float camera pullback data.
    auto* offsets = reinterpret_cast<float*>(regs.esp + 0x100);
    offsets[0] = 0.0f;
    offsets[1] = 0.0f;
    offsets[2] = 0.0f;
}

DWORD WINAPI InitializeOnWorkerThread(void*) {
    g_forceDriftCamera = ReadEnabledSetting();

    HMODULE game = GetModuleHandleW(L"speed2.exe");
    if (game == nullptr) {
        Log(L"speed2.exe not found; no hook installed.");
        return 0;
    }

    auto* signature = FindUniqueSignature(game);
    if (signature == nullptr) {
        return 0;
    }

    // The upstream Fusion Fix installs its MidHook at signature + 33, the instruction
    // after the three assignments. SafetyHook restores/resumes the displaced instruction stream.
    const auto result = safetyhook::create_mid(signature + kHookOffset, &DriftCameraMidHook);
    if (!result) {
        Log(L"SafetyHook failed to install the mid-hook.");
        return 0;
    }

    g_driftCameraHook = std::move(result);
    Log(g_forceDriftCamera ? L"Drift camera override enabled." : L"Hook installed; override disabled by config.");
    return 0;
}

} // namespace

extern "C" __declspec(dllexport) void InitializeASI() {
    // Supports ASI loaders that invoke InitializeASI. DllMain also queues initialization
    // for loaders that only load the plugin as a normal DLL.
    HANDLE thread = CreateThread(nullptr, 0, InitializeOnWorkerThread, nullptr, 0, nullptr);
    if (thread != nullptr) {
        CloseHandle(thread);
    }
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_module = module;
        DisableThreadLibraryCalls(module);
        HANDLE thread = CreateThread(nullptr, 0, InitializeOnWorkerThread, nullptr, 0, nullptr);
        if (thread != nullptr) {
            CloseHandle(thread);
        }
    }
    return TRUE;
}
