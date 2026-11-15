# NFS Underground 2 Drift Camera ASI

This repository contains a private standalone ASI mod that keeps only the drift-camera override behavior from the newer Fusion Fix code, without shipping the rest of the Fusion Fix stack.

What this project does
- Looks for the exact drift-camera patch site in `speed2.exe`.
- Installs a targeted mid-function hook on the camera update routine.
- Clears the three camera offset floats when the override is enabled.
- Provides a minimal config file to toggle the behavior.

Important notes
- This repo is intentionally separate from the upstream Widescreen Fix/Fusion Fix project.
- It is intended for private use only.
- The patch is x86-specific and targets `speed2.exe` used by NFSU2.

Quick start
1. Install Visual Studio 2022 with Desktop C++ and CMake.
2. Configure the project:
   ```powershell
   cmake -S . -B build -G "Visual Studio 17 2022" -A Win32
3. Build:
   ```powerShell
   cmake --build build --config Release --target NFSU2_DriftCamera_ASI
4. Copy build/Release/NFSU2_DriftCamera.asi next to speed2.exe.
5. Optional config file: place NFSU2_DriftCamera.ini next to the game or the ASI:
   ```INI
    [General]
    ForceDriftCamera=1

Build artifact
    GitHub Actions builds the .asi automatically and publishes it as a workflow artifact.
