# Changelog

## [4.0.0] - Unreleased

### Breaking Changes

- Minimum React Native 0.89 (New Architecture only), iOS 15.1, Android API 24, Node 22.13 for tooling
- All functions return promises; invalid arguments reject (never throw synchronously)
- Inputs are validated identically in JS, iOS and Android:
    - key length must match the algorithm (16/24/32 bytes); CBC/CTR IV must be 16 bytes, GCM IV 12 bytes
    - hex must be even-length `[0-9a-fA-F]`; base64 must be standard, padded, without whitespace
    - algorithm names are lower case only; unknown names reject
    - PBKDF2: `cost` integer ≥ 1, `length` a multiple of 8 between 128 and 8192 bits
    - `randomKey`: 1 to 1024 bytes
- CTR output is unpadded base64 on both platforms (v3: hex on iOS, PKCS#7-padded base64 on Android). See the
  [migration guide](docs/guides/migrating-from-v3.md) for decrypting v3 CTR data.
- Text with an unpaired surrogate or a leading U+FEFF rejects, because React Native would change it on iOS
- `decrypt`/`decryptGcm` reject if the plaintext is not valid UTF-8
- `randomUuid` returns lower case on iOS (as on Android)
- `pbkdf2Sync` removed
- Default export is now an object of the validated functions rather than the raw native module
- Native errors use the same `code` and `message` on iOS and Android (see README "Errors"); Android no longer
  exposes provider messages such as `error:1e000065:Cipher...`

### Fixed

- iOS: CTR counter now carries across all 128 bits (CommonCrypto's CTR mode wraps the low 64 bits)
- iOS: AES-GCM uses CryptoKit; the CommonCrypto GCM functions are private and did not compile
- iOS: TurboModule method signatures match the codegen spec (the previous selectors crashed on first call)
- iOS: a leading UTF-8 BOM in decrypted text is kept, as on Android
- iOS/Android: empty CBC ciphertext rejects instead of decrypting to an empty string
- Android: base64 decoding no longer skips invalid characters
- Android: invalid UTF-8/UTF-16 no longer turns into replacement characters
- Android: a call that runs out of memory rejects with `out_of_memory` instead of crashing the app
- Large inputs (tested with 24 MB) no longer fail with "Malformed calls from JS" (#35)
- iOS: all 3.3.1 fixes (key/IV length checks, PBKDF2 parameter and status checks, no empty-string results on failure)

### Added

- AES-GCM authenticated encryption (`encryptGcm`, `decryptGcm`), 128-bit tag
- Trailing options objects: `{ encoding }` (`'utf8'` or `'base64'`) on `encrypt` and `decrypt`, and
  `{ aad, encoding }` on `encryptGcm` and `decryptGcm`, for binary plaintext (#65, #77)
- Binary input as hex or base64: `saltEncoding` on `pbkdf2`, `encoding` on `hmac256`, `hmac512`, `sha1`, `sha256` and
  `sha512`
- `keyEncoding` on `hmac256` and `hmac512`, so a secret that is an ordinary string can be used as the key (#47)
- Jest mock with real crypto: `jest.mock('react-native-aes-crypto', () => require('react-native-aes-crypto/jest'))`
  (#42)
- README: jest, limits, export compliance
- Scenario guides in `docs/`: password vault, device key, server code for Node.js, WebCrypto, .NET and OpenSSL,
  files, BLE, request signing, chat messages, testing and migrating from v3
- TypeScript source with codegen spec; named exports
- Empty inputs where well defined: empty plaintext, empty hash/HMAC data, empty PBKDF2 password
- visionOS 1.0 support

### Changed

- Android rewritten in Kotlin as a TurboModule (`BaseReactPackage`)
- Android: BouncyCastle dependency removed; PBKDF2 implemented over JCA HMAC
- iOS/Android: calls run on the module's own serial queues instead of the thread React Native shares between modules,
  one for PBKDF2 and one for everything else
- Build: react-native-builder-bob, pnpm

### Removed

- `pbkdf2Sync`
- Old architecture (bridge) support, React Native below 0.89
- Legacy `react-native link` support, `Aes.xcodeproj`, Swift Package Manager manifest
