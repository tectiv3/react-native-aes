{
  description = "Development shell for react-native-aes-crypto and its example app";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forAll =
        f:
        nixpkgs.lib.genAttrs systems (
          system:
          f (
            import nixpkgs {
              inherit system;
              config = {
                allowUnfree = true;
                android_sdk.accept_license = true;
              };
            }
          )
        );
    in
    {
      packages = forAll (
        pkgs:
        let
          abi = if pkgs.stdenv.hostPlatform.isAarch64 then "arm64-v8a" else "x86_64";
          # Matches example/android (RN 0.89: compileSdk 37, build-tools 37, NDK 28.2). The library module does not
          # pin build-tools, so AGP falls back to its default 36.0.0. The SDK is read-only: Gradle cannot add to it.
          build = pkgs.androidenv.composeAndroidPackages {
            platformVersions = [ "37.0" ];
            buildToolsVersions = [
              "36.0.0"
              "37.0.0"
            ];
            includeNDK = true;
            ndkVersions = [ "28.2.13676358" ];
            cmakeVersions = [ "3.22.1" ];
          };
          # Separate SDK so the build SDK stays small; system images follow platformVersions. An API 36 device runs the
          # example fine (minSdk 24).
          emulator = pkgs.androidenv.composeAndroidPackages {
            platformVersions = [ "36" ];
            buildToolsVersions = [ "36.0.0" ];
            includeCmake = false;
            includeEmulator = true;
            includeSystemImages = true;
            systemImageTypes = [ "google_apis" ];
            abiVersions = [ abi ];
          };
        in
        {
          androidsdk = build.androidsdk;
          androidemulator = emulator.androidsdk;
        }
      );

      devShells = forAll (
        pkgs:
        let
          sdk = "${self.packages.${pkgs.stdenv.hostPlatform.system}.androidsdk}/libexec/android-sdk";
          emuSdk = "${self.packages.${pkgs.stdenv.hostPlatform.system}.androidemulator}/libexec/android-sdk";
        in
        {
          # NoCC: the nix darwin stdenv exports SDKROOT/DEVELOPER_DIR, which breaks xcodebuild.
          default = pkgs.mkShellNoCC {
            packages = [
              self.packages.${pkgs.stdenv.hostPlatform.system}.androidsdk
              pkgs.nodejs_24
              pkgs.pnpm
              pkgs.jdk17
              pkgs.cocoapods
              pkgs.uv
            ];
            ANDROID_HOME = sdk;
            ANDROID_SDK_ROOT = sdk;
            # The emulator and avdmanager need ANDROID_HOME/ANDROID_SDK_ROOT pointed at this SDK instead.
            ANDROID_EMULATOR_SDK = emuSdk;
            JAVA_HOME = pkgs.jdk17.home;
            shellHook = ''
              unset SDKROOT DEVELOPER_DIR
              export PATH="${sdk}/platform-tools:$PATH"
            '';
          };
        }
      );
    };
}
