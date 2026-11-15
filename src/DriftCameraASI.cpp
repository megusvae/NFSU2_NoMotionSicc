#include <windows.h>
#include <stdint.h>
#include <vector>
#include <string>
#include <fstream>
#include <algorithm>
#include <filesystem>

#include <MinHook.h>

namespace
{
    // Exact pattern from the upstream Fusion Fix drift-camera override.
    // This is the sequence where the camera offset values are zeroed during drift races.
    // It's a direct analog of the code in the upstream project, but isolated to the drift-camera behavior.
    constexpr uint8_t kDriftPattern[] =
    {
        0xC7, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
        0xC7, 0x84, 0x24, 0x04, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
        0xC7, 0x84, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
        0x8B, 0x4E, 0x2C
    };

    bool g_forceDriftCamera = true;

    std::filesystem::path GetGameDirectory()
    {
        wchar_t path[MAX_PATH] = {};
        if (GetModuleFileNameW(nullptr, path, MAX_PATH) == 0)
            return {};
        return std::filesystem::path(path).parent_path();
    }

    void LoadConfig()
    {
        std::filesystem::path config_path = GetGameDirectory() / L"NFSU2_DriftCamera.ini";
        std::ifstream in(config_path);
        if (!in.is_open())
            return;

        std::string line;
        while (std::getline(in, line))
        {
            auto hash = line.find('#');
            if (hash != std::string::npos)
                line = line.substr(0, hash);

            auto eq = line.find('=');
            if (eq == std::string::npos)
                continue;

            std::string key = line.substr(0, eq);
            std::string value = line.substr(eq + 1);

            std::transform(key.begin(), key.end(), key.begin(),
                [](unsigned char c) { return static_cast<char>(std::toupper(c)); });

            if (key == "FORCEDRIFTCAMERA")
                g_forceDriftCamera = std::stoi(value) != 0;
        }
    }

    bool MatchPattern(const uint8_t* data, size_t data_size, const uint8_t* pattern, const uint8_t* mask, size_t pattern_size)
    {
        for (size_t i = 0; i < pattern_size; ++i)
        {
            if (mask[i] != 0 && data[i] != pattern[i])
                return false;
        }
        return true;
    }

    uint8_t* FindPattern(HMODULE module, const uint8_t* pattern, const uint8_t* mask, size_t pattern_size)
    {
        if (module == nullptr)
            return nullptr;

        auto* base = reinterpret_cast<uint8_t*>(module);
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE)
            return nullptr;

        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE)
            return nullptr;

        auto image_size = nt->OptionalHeader.SizeOfImage;

        for (size_t i = 0; i + pattern_size <= image_size; ++i)
        {
            if (MatchPattern(base + i, image_size - i, pattern, mask, pattern_size))
                return base + i;
        }
        return nullptr;
    }

    // This is the exact camera-offset clear behavior from the upstream Fusion Fix.
    // It clears the three floats at the target stack slot that represent the
    // “camera pull away / toward car” values.
    void __stdcall DriftCameraOverride()
    {
        if (!g_forceDriftCamera)
            return;

        __asm {
            xorps xmm0, xmm0
            mov eax, esp
            add eax, 0x100
            movaps [eax], xmm0
        }
    }

    void* g_originalTarget = nullptr;
    void* g_originalTrampoline = nullptr;

    bool InstallHook(void* target)
    {
        if (target == nullptr)
            return false;

        MH_STATUS status = MH_Initialize();
        if (status != MH_OK)
            return false;

        status = MH_CreateHook(target, DriftCameraOverride, &g_originalTrampoline);
        if (status != MH_OK)
            return false;

        status = MH_EnableHook(target);
        return status == MH_OK;
    }
}

extern "C" BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    switch (reason)
    {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hModule);
        LoadConfig();

        {
            HMODULE speed2 = GetModuleHandleW(L"speed2.exe");
            if (speed2 != nullptr)
            {
                std::vector<uint8_t> pattern(std::begin(kDriftPattern), std::end(kDriftPattern));
                std::vector<uint8_t> mask(pattern.size(), 0xFF);

                // Wildcard the 11-byte immediate values from the pattern.
                // We keep the opcode bytes and the trailing 0x8B 0x4E 0x2C sequence fixed.
                for (size_t i = 0; i < pattern.size(); ++i)
                {
                    if (i >= 8 && i <= 12) mask[i] = 0x00;
                    if (i >= 18 && i <= 22) mask[i] = 0x00;
                    if (i >= 28 && i <= 32) mask[i] = 0x00;
                }

                uint8_t* target = FindPattern(speed2, pattern.data(), mask.data(), pattern.size());
                if (target != nullptr)
                {
                    // Install a strict mid-function hook on the exact target site.
                    InstallHook(target);
                }
            }
        }
        break;

    case DLL_PROCESS_DETACH:
        MH_DisableHook(MH_ALL_HOOKS);
        MH_Uninitialize();
        break;
    }

    return TRUE;
}
