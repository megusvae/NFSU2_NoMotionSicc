#include <windows.h>
#include <winnt.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cwchar>
#include <mutex>
#include <utility>

#include <safetyhook.hpp>

namespace {

// ---------------------------------------------------------------------------
// Pullback signature (from FusionFix DriftCamera)
// ---------------------------------------------------------------------------
constexpr std::array<std::uint8_t, 36> kDriftCameraSignature{
    0xC7, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xC7, 0x84, 0x24, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xC7, 0x84, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x8B, 0x4E, 0x2C
};
constexpr std::size_t kPullbackHookOffset = 33;

// ---------------------------------------------------------------------------
// Turn-sway offsets (US v1.2 SPEED2.EXE, relative to module base)
// ---------------------------------------------------------------------------
constexpr std::uintptr_t kOffCallLookAt = 0x53B44;   // call eCreateLookAtMatrix
constexpr std::uintptr_t kOffOrigLookAt = 0x1BA9A0;  // eCreateLookAtMatrix
constexpr std::uintptr_t kOffCar        = 0x2C;      // mover + 0x2C: car*
constexpr std::uintptr_t kOffCamMode    = 0x48;      // mover + 0x48: 0 = Far, 1 = Close
constexpr std::uintptr_t kOffLookBehind = 0x51;      // mover + 0x51: look behind flag
constexpr std::uintptr_t kOffCarForward = 0x90;      // car + 0x90: forward vector (xyz)

struct bVector3 {
    float x, y, z;
};

HMODULE g_module = nullptr;
safetyhook::MidHook g_driftCameraHook{};
safetyhook::MidHook g_noSwayHook{};
std::once_flag g_initOnce;

// Config
bool g_removePullback = true;
bool g_removeTurnSway = true;
float g_swayScale = 0.0f; // 0.0 = no sway, 1.0 = full vanilla sway

void LoadConfig() {
    wchar_t iniPath[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(g_module, iniPath, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return;
    }

    // Replace .asi / .dll extension with .ini
    wchar_t* lastDot = std::wcsrchr(iniPath, L'.');
    wchar_t* lastSlash = std::wcsrchr(iniPath, L'\\');
    if (lastDot != nullptr && (lastSlash == nullptr || lastDot > lastSlash)) {
        std::wcscpy(lastDot, L".ini");
    } else if (len + 4 < MAX_PATH) {
        std::wcscat(iniPath, L".ini");
    }

    // Create default INI if it does not exist yet
    if (GetFileAttributesW(iniPath) == INVALID_FILE_ATTRIBUTES) {
        WritePrivateProfileStringW(L"Camera", L"RemovePullback", L"1", iniPath);
        WritePrivateProfileStringW(L"Camera", L"RemoveTurnSway", L"1", iniPath);
        WritePrivateProfileStringW(L"Camera", L"SwayScale", L"0.0", iniPath);
    }

    g_removePullback = GetPrivateProfileIntW(L"Camera", L"RemovePullback", 1, iniPath) != 0;
    g_removeTurnSway = GetPrivateProfileIntW(L"Camera", L"RemoveTurnSway", 1, iniPath) != 0;

    wchar_t swayBuf[64]{};
    GetPrivateProfileStringW(L"Camera", L"SwayScale", L"0.0", swayBuf, 64, iniPath);
    wchar_t* endPtr = nullptr;
    const float parsed = std::wcstof(swayBuf, &endPtr);
    if (endPtr != swayBuf && std::isfinite(parsed)) {
        g_swayScale = std::clamp(parsed, 0.0f, 1.0f);
    } else {
        g_swayScale = 0.0f;
    }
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

void NoCameraSwayMidHook(SafetyHookContext& regs) {
    const auto mover = static_cast<std::uintptr_t>(regs.esi);
    if (mover == 0) {
        return;
    }

    const auto lookBehind = *reinterpret_cast<const std::uint8_t*>(mover + kOffLookBehind);
    const auto camMode = *reinterpret_cast<const std::uint32_t*>(mover + kOffCamMode);
    if (lookBehind != 0 || (camMode != 0 && camMode != 1)) {
        return;
    }

    const auto car = *reinterpret_cast<const std::uintptr_t*>(mover + kOffCar);
    if (car == 0) {
        return;
    }

    const auto* stack = reinterpret_cast<const std::uintptr_t*>(regs.esp);
    auto* from = reinterpret_cast<bVector3*>(stack[1]);
    const auto* to = reinterpret_cast<const bVector3*>(stack[2]);
    if (from == nullptr || to == nullptr) {
        return;
    }

    const auto* fwd = reinterpret_cast<const float*>(car + kOffCarForward);
    if (std::hypot(fwd[0], fwd[1]) < 1.0e-4f) {
        return;
    }

    const float dx = to->x - from->x;
    const float dy = to->y - from->y;
    const float horizDist = std::hypot(dx, dy);
    if (horizDist < 1.0e-3f) {
        return;
    }

    const float carYaw = std::atan2(fwd[1], fwd[0]);
    const float camYaw = std::atan2(dy, dx);
    const float diff = std::atan2(std::sin(camYaw - carYaw), std::cos(camYaw - carYaw));
    const float newYaw = carYaw + diff * g_swayScale;

    from->x = to->x - std::cos(newYaw) * horizDist;
    from->y = to->y - std::sin(newYaw) * horizDist;
}

DWORD WINAPI InitializeOnWorkerThread(void*) {
    LoadConfig();

    HMODULE game = GetModuleHandleW(L"speed2.exe");
    if (game == nullptr) {
        return 0;
    }

    if (g_removePullback) {
        if (auto* signature = FindUniqueSignature(game)) {
            if (auto hookResult = safetyhook::create_mid(signature + kPullbackHookOffset, &DriftCameraMidHook)) {
                g_driftCameraHook = std::move(hookResult);
            }
        }
    }

    if (g_removeTurnSway) {
        const auto base = reinterpret_cast<std::uintptr_t>(game);
        const auto* callSite = reinterpret_cast<const std::uint8_t*>(base + kOffCallLookAt);
        if (callSite[0] == 0xE8) {
            const auto rel = *reinterpret_cast<const std::int32_t*>(callSite + 1);
            const auto target = (base + kOffCallLookAt + 5) + static_cast<std::uintptr_t>(rel);
            if (target == base + kOffOrigLookAt) {
                if (auto hookResult = safetyhook::create_mid(reinterpret_cast<void*>(base + kOffCallLookAt), &NoCameraSwayMidHook)) {
                    g_noSwayHook = std::move(hookResult);
                }
            }
        }
    }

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
        g_noSwayHook = {};
    }

    return TRUE;
}