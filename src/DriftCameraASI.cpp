#include <windows.h>
#include <winnt.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <utility>

#include <safetyhook.hpp>

namespace {

constexpr std::array<std::uint8_t, 36> kDriftCameraSignature{
    0xC7, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xC7, 0x84, 0x24, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xC7, 0x84, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x8B, 0x4E, 0x2C
};
constexpr std::size_t kHookOffset = 33;

HMODULE g_module = nullptr;
safetyhook::MidHook g_driftCameraHook{};
std::once_flag g_initOnce;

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
                    return nullptr;
                }
            }
        }
    }

    return matchCount == 1 ? match : nullptr;
}

void DriftCameraMidHook(SafetyHookContext& regs) {
    auto* offsets = reinterpret_cast<float*>(regs.esp + 0x100);
    offsets[0] = 0.0f;
    offsets[1] = 0.0f;
    offsets[2] = 0.0f;
}

DWORD WINAPI InitializeOnWorkerThread(void*) {
    HMODULE game = GetModuleHandleW(L"speed2.exe");
    if (game == nullptr) {
        return 0;
    }

    auto* signature = FindUniqueSignature(game);
    if (signature == nullptr) {
        return 0;
    }

    auto hookResult = safetyhook::create_mid(signature + kHookOffset, &DriftCameraMidHook);
    if (!hookResult) {
        return 0;
    }

    g_driftCameraHook = std::move(hookResult);
    return 0;
}

void InitializeOnce() {
    std::call_once(g_initOnce, []() {
        HANDLE thread = CreateThread(nullptr, 0, InitializeOnWorkerThread, nullptr, 0, nullptr);
        if (thread != nullptr) {
            CloseHandle(thread);
        }
    });
}

} // namespace

extern "C" __declspec(dllexport) void InitializeASI() {
    InitializeOnce();
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_module = module;
        DisableThreadLibraryCalls(module);
        InitializeOnce();
    }

    if (reason == DLL_PROCESS_DETACH) {
        g_driftCameraHook = {};
    }

    return TRUE;
}
