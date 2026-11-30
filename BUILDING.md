# Building `lu_hash`

This source package builds the module as a 32-bit x86 DLL on Windows or shared object on Linux. CMake, a C++11 compiler, and vcpkg are required. The vcpkg manifest installs OpenSSL, Argon2, Crypto++, and the Squirrel headers.

## Windows x86

Run from a Visual Studio Developer Command Prompt configured for x86:

```powershell
cmake -S . -B build `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x86-windows-static
cmake --build build --config Release
```

The output is `build/Release/lu_hash.dll` for a multi-configuration generator, or `build/lu_hash.dll` otherwise.

## Linux x86

The Linux host needs a working 32-bit compiler and C++ runtime (for example, GCC multilib on Ubuntu):

```sh
cmake -S . -B build \
  -DCMAKE_TOOLCHAIN_FILE="$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" \
  -DVCPKG_TARGET_TRIPLET=x86-linux
cmake --build build --config Release -j
```

The output is `build/lu_hash.so`. The runtime server needs 32-bit glibc, `libstdc++.so.6`, and `libgcc_s.so.1`.

Place the architecture-matching binary in the server's `Modules` directory and load it with `LoadModule("lu_hash")`. Include `lu_hash-THIRD-PARTY-NOTICES.txt` when redistributing the binaries.
