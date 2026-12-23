# react-native-aes-crypto example

React Native 0.89 app that runs every check in `../test/vectors/vectors.json` on a device, once through the JS API
and once directly against the native module, then round-trips 24 MB inputs through both. It uses the
library from `../src` (Metro) and `..` (autolinking), so no packing is needed.

```sh
nix develop ..            # optional: node, pnpm, JDK 17, CocoaPods, Android SDK
pnpm install

# iOS
(cd ios && pod install)
pnpm ios

# Android
pnpm android
```

The app also logs one line, `AESEXAMPLE {"total":132,"failed":[]}`, which can be read from the device log
(`adb logcat`, `xcrun simctl spawn booted log stream --level debug`).
