#!/usr/bin/env bash
# Compiles AesCrypto.kt for the JVM (with an android.util.Base64 stand-in) and runs test/vectors/vectors.json.
# Covers the crypto logic only: devices use Conscrypt rather than the JDK providers, and the TurboModule wrapper
# (AesModule.kt) needs a React Native app. Needs kotlinc and java, e.g. `nix shell nixpkgs#kotlin nixpkgs#jdk17`.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
lib="$(cd "$here/../.." && pwd)"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
kotlinc -nowarn "$lib/android/src/main/java/com/tectiv3/aes/AesCrypto.kt" "$here/Main.kt" \
  "$here/android-stub/android/util/Base64.kt" -include-runtime -d "$out/harness.jar"
python3 "$here/vectors.py" encode | java -cp "$out/harness.jar" com.tectiv3.aes.MainKt | python3 "$here/vectors.py" verify android-jvm
