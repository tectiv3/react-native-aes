#!/usr/bin/env bash
# Compiles the iOS crypto sources for macOS (same CommonCrypto/CryptoKit APIs) and runs test/vectors/vectors.json.
# Covers AesCrypt and AesGcm only; the TurboModule wrapper (Aes.mm) needs a React Native app.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
lib="$(cd "$here/../.." && pwd)"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
xcrun swiftc -target arm64-apple-macos13 -module-name react_native_aes -parse-as-library -O \
  -emit-objc-header-path "$out/react_native_aes-Swift.h" -c "$lib/ios/Aes/AesGcm.swift" -o "$out/AesGcm.o"
for f in "$lib/ios/Aes/lib/AesCrypt.m" "$here/main.m"; do
  xcrun clang -target arm64-apple-macos13 -fobjc-arc -fmodules -Wall -Wno-deprecated-declarations \
    -I"$out" -I"$lib/ios/Aes/lib" -c "$f" -o "$out/$(basename "$f").o"
done
xcrun swiftc -target arm64-apple-macos13 "$out"/*.o -o "$out/harness"
python3 "$here/vectors.py" encode | "$out/harness" | python3 "$here/vectors.py" verify ios-native
