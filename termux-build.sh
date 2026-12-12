#!/bin/sh
set -eu
cd "$(dirname "$0")"

: "${KP_DIR:?KP_DIR must point to KernelPatch}"
src=VirtualFileSystem.c
ver=$(sed -n 's/.*KPM_VERSION("\([^"]*\)").*/\1/p' "$src")
[ -n "$ver" ] || { echo "error: KPM_VERSION missing" >&2; exit 1; }
out=$PWD/VirtualFileSystem_${ver}.kpm

aarch64-linux-android-gcc -O1 -std=gnu11 \
    -fno-pic -fno-PIC \
    -fno-stack-protector \
    -fno-asynchronous-unwind-tables \
    -fno-unwind-tables \
    -fno-builtin \
    -I"$KP_DIR/kernel/include" \
    -I"$KP_DIR/kernel/patch/include" \
    -I"$KP_DIR/kernel/linux/include" \
    -I"$KP_DIR/kernel/linux/arch/arm64/include" \
    -c "$src" -o VirtualFileSystem.o

aarch64-linux-android-gcc -r -nostdlib -Wl,--no-eh-frame-hdr \
    -o "$out" VirtualFileSystem.o
rm -f VirtualFileSystem.o

if readelf -rW "$out" | grep -q 'R_AARCH64_ADR_GOT_PAGE'; then
    echo "error: GOT relocation remains" >&2
    exit 1
fi

sync
echo "built: $out"
