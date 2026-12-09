#!/data/data/com.termux/files/usr/bin/bash
# Build and test RETK inside Termux (Android aarch64, bionic libc).
#
# Capstone is optional: when the package is present the disassembly backend
# is built; without it `retk caps` reports "disasm": false and the loader,
# analysis and agent still work.
set -eu

pkg install -y clang cmake ninja pkg-config capstone

cmake -S . -B build/termux -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DRETK_WERROR=ON
cmake --build build/termux
ctest --test-dir build/termux --output-on-failure

echo
echo "retk: $(build/termux/retk --version)"
build/termux/retk caps
