# React Native AES

AES encryption/decryption native module for React Native.

Requires React Native 0.89 or newer (New Architecture), iOS 15.1, Android API 24. Older apps should use 3.x.
Works in Expo development builds, not in Expo Go.

## Installation

```sh
npm install react-native-aes-crypto
```

### iOS (CocoaPods)

```sh
cd ios && pod install
```

### Android

Linking is automatic via autolinking.

## Usage

Encrypt text with a password. PBKDF2 derives the key from the password, and AES-GCM encrypts and authenticates.

```typescript
import { encryptGcm, decryptGcm, pbkdf2, randomKey } from 'react-native-aes-crypto'

const deriveKey = (password: string, salt: string) =>
    pbkdf2(password, salt, 220000, 256, 'sha512', { saltEncoding: 'hex' })

const seal = async (text: string, password: string) => {
    const salt = await randomKey(16)
    const iv = await randomKey(12)
    const cipher = await encryptGcm(text, await deriveKey(password, salt), iv)
    return { salt, iv, cipher } // store all three; only the password is secret
}

const open = async (sealed: { salt: string; iv: string; cipher: string }, password: string) =>
    decryptGcm(sealed.cipher, await deriveKey(password, sealed.salt), sealed.iv)
```

`open` rejects with `code: 'decrypt_gcm_fail'` if the password is wrong or the stored data was changed.

PBKDF2 is slow on purpose, so derive once per session, or encrypt records with a random key and encrypt that key with
the password. Changing the password then only re-encrypts the key.

### AES-GCM (Authenticated Encryption)

```typescript
import { encryptGcm, decryptGcm, randomKey } from 'react-native-aes-crypto'

const key = await randomKey(32) // 256-bit key
const iv = await randomKey(12) // 12-byte IV required for GCM

const cipher = await encryptGcm('sensitive data', key, iv, { aad: 'optional-aad' })
const plaintext = await decryptGcm(cipher, key, iv, { aad: 'optional-aad' })
```

### CBC with HMAC

For servers without GCM, encrypt with CBC and authenticate the IV and ciphertext with HMAC (encrypt-then-MAC). Use
separate keys for encryption and HMAC.

```typescript
import { encrypt, decrypt, hmac256, randomKey } from 'react-native-aes-crypto'

const encKey = await randomKey(32)
const macKey = await randomKey(32)
const iv = await randomKey(16)

const cipher = await encrypt('sensitive data', encKey, iv, 'aes-256-cbc')
const mac = await hmac256(iv + cipher, macKey)

// The receiver checks the MAC before decrypting.
if ((await hmac256(iv + cipher, macKey)) !== mac) throw new Error('Tampered data')
const plaintext = await decrypt(cipher, encKey, iv, 'aes-256-cbc')
```

### Matching a server

```typescript
// Sign a request with a secret that is an ordinary string
const signature = await hmac256(body, secret, { keyEncoding: 'utf8' }) // hex

// Match a server that uses a random binary salt
const key = await pbkdf2(password, saltBase64, 220000, 256, 'sha512', { saltEncoding: 'base64' })
```

The HMAC key is read as hex and the salt as UTF-8 text unless you say otherwise. Without `keyEncoding`, a secret that
happens to be valid hex is accepted as hex and gives a different signature.

### Binary data

Pass `{ encoding: 'base64' }` to encrypt bytes instead of text, or to get decrypted bytes back as base64. Without it,
`decrypt` rejects plaintext that is not valid UTF-8, such as an image.

```typescript
const cipher = await encrypt(jpegBase64, key, iv, 'aes-256-cbc', { encoding: 'base64' })
const jpeg = await decrypt(cipher, key, iv, 'aes-256-cbc', { encoding: 'base64' })

const sealed = await encryptGcm(jpegBase64, key, gcmIv, { encoding: 'base64' })
```

## API Reference

All functions return promises. Invalid arguments reject with a descriptive error before reaching native code.
Text is UTF-8; AES keys and IVs are hex (upper or lower case, even length); ciphertext and binary plaintext are standard
base64 with padding and no whitespace. The trailing `options` object can be left out. The default export
(`import Aes from 'react-native-aes-crypto'`) is an object with the same functions.

Native calls finish in the order they were made, except PBKDF2, which runs separately.

### Encryption

- **`encrypt(data, key, iv, algorithm, options?)`** — Encrypt plaintext. Returns base64.
- **`decrypt(ciphertext, key, iv, algorithm, options?)`** — Decrypt base64 ciphertext. Rejects on a padding error, or
  with `'utf8'` if the plaintext is not valid UTF-8.

| Parameter             | Type           | Description                                                                              |
| --------------------- | -------------- | ---------------------------------------------------------------------------------------- |
| `data` / `ciphertext` | `string`       | Plaintext (may be empty) or base64 ciphertext                                            |
| `key`                 | `string`       | Hex key; 16, 24 or 32 bytes to match `algorithm`                                         |
| `iv`                  | `string`       | Hex IV, 16 bytes                                                                         |
| `algorithm`           | `AesAlgorithm` | `aes-128-cbc`, `aes-192-cbc`, `aes-256-cbc`, `aes-128-ctr`, `aes-192-ctr`, `aes-256-ctr` |
| `options.encoding`    | `Encoding`     | Plaintext as `'utf8'` text (default) or `'base64'` bytes                                 |

CBC uses PKCS#7 padding, which for AES is the same as what Java and .NET call PKCS#5. CTR is unpadded and treats the
IV as a 128-bit big-endian counter.

### Authenticated Encryption

- **`encryptGcm(data, key, iv, options?)`** — AES-GCM. Returns base64 of ciphertext followed by the 16-byte tag.
- **`decryptGcm(ciphertext, key, iv, options?)`** — Rejects if authentication fails.

`key` is 16, 24 or 32 bytes of hex and `iv` is 12 bytes of hex. The tag is always 128 bits.

| Option     | Type       | Description                                                                            |
| ---------- | ---------- | -------------------------------------------------------------------------------------- |
| `aad`      | `string`   | UTF-8 text that is authenticated but not encrypted. Default `''`. Same for both calls. |
| `encoding` | `Encoding` | As for `encrypt`. Default `'utf8'`.                                                    |

### Key Derivation

- **`pbkdf2(password, salt, cost, length, algorithm, options?)`** — PBKDF2-HMAC. Returns hex.

| Parameter              | Type             | Description                                                           |
| ---------------------- | ---------------- | --------------------------------------------------------------------- |
| `password`             | `string`         | UTF-8 password (may be empty)                                         |
| `salt`                 | `string`         | Salt, read as `saltEncoding` says (may be empty)                      |
| `cost`                 | `number`         | Iteration count, integer from 1 to 2147483647 (see Security Guidance) |
| `length`               | `number`         | Key length **in bits**, multiple of 8 from 128 to 8192                |
| `algorithm`            | `PbkdfAlgorithm` | `sha1`, `sha256`, `sha512`                                            |
| `options.saltEncoding` | `InputEncoding`  | `'utf8'` text (default), or `'hex'` or `'base64'` bytes               |

### Hashing & HMAC

- **`hmac256(data, key, options?)`** / **`hmac512(data, key, options?)`** — HMAC-SHA256/512 with a non-empty key.
  Returns hex.
- **`sha256(text, options?)`** / **`sha512(text, options?)`** — Returns hex.
- **~~`sha1(text, options?)`~~** — Deprecated. Use `sha256` or `sha512`.

| Option        | Functions    | Description                                                             |
| ------------- | ------------ | ----------------------------------------------------------------------- |
| `encoding`    | HMAC, hashes | How `data` or `text` is read: `'utf8'` (default), `'hex'` or `'base64'` |
| `keyEncoding` | HMAC         | How `key` is read: `'hex'` (default), `'utf8'` or `'base64'`            |

### Utilities

- **`randomKey(length)`** — `length` random bytes (1 to 1024) from the platform CSPRNG. Returns hex.
- **`randomUuid()`** — Random UUID v4, lowercase.

### Errors

Arguments are validated in JS first; those errors are plain `Error`/`TypeError`/`RangeError` with a message naming
the argument. Failures in native code reject with an `Error` whose `code` and `message` are the same on iOS and
Android:

| `code`                                    | Raised by                  | Typical cause                                      |
| ----------------------------------------- | -------------------------- | -------------------------------------------------- |
| `encrypt_fail`                            | `encrypt`                  | —                                                  |
| `decrypt_fail`                            | `decrypt`                  | wrong key or IV (bad padding), plaintext not UTF-8 |
| `encrypt_gcm_fail`                        | `encryptGcm`               | —                                                  |
| `decrypt_gcm_fail`                        | `decryptGcm`               | wrong key, IV or AAD, tampered ciphertext or tag   |
| `keygen_fail`                             | `pbkdf2`                   | —                                                  |
| `hmac_fail`                               | `hmac256`, `hmac512`       | —                                                  |
| `sha1_fail`, `sha256_fail`, `sha512_fail` | `sha1`, `sha256`, `sha512` | —                                                  |
| `random_fail`                             | `randomKey`                | —                                                  |
| `out_of_memory`                           | any function, Android only | input too large for memory; iOS ends the app       |

A dash means JS validation rules out invalid input.

Only GCM or an HMAC detects a wrong key reliably. CTR never notices one: with `'base64'` it always resolves with garbage,
and with `'utf8'` it rejects only if the garbage is not valid UTF-8, so very short text often resolves. CBC usually
rejects, but can resolve with garbage (well under 1% of the time with `'base64'`).

## Same results on iOS and Android

Both platforms return byte-identical output for the same input and reject the same invalid inputs with the same error.
Data encrypted on one decrypts on the other, and on any standard AES implementation. This is tested, not assumed:
`test/vectors/vectors.json` holds reference results computed with Python's `cryptography` (OpenSSL). The same checks
run against the iOS and Android code in CI, on devices through the [example app](example/), and in the jest mock.
Check names ending in `(#NN)` guard against the GitHub issue with that number.

Text with an unpaired surrogate (such as an emoji cut in half) or a leading U+FEFF is rejected, because iOS would
change it. For a file that starts with U+FEFF, pass its bytes with `encoding: 'base64'`; the hash and HMAC functions
take the same option.

## Decrypting on a server

Ciphertext is plain AES with the key and IV you chose, so any AES library can decrypt it. Node.js:

```javascript
const crypto = require('crypto')

// encrypt(text, key, iv, 'aes-256-cbc')
const decipher = crypto.createDecipheriv(
    'aes-256-cbc',
    Buffer.from(key, 'hex'),
    Buffer.from(iv, 'hex')
)
const text = decipher.update(cipher, 'base64', 'utf8') + decipher.final('utf8')

// encryptGcm(text, key, iv, { aad }): the last 16 bytes are the tag
const data = Buffer.from(cipher, 'base64')
const gcm = crypto.createDecipheriv('aes-256-gcm', Buffer.from(key, 'hex'), Buffer.from(iv, 'hex'))
gcm.setAAD(Buffer.from(aad, 'utf8'))
gcm.setAuthTag(data.subarray(-16))
const plain = Buffer.concat([gcm.update(data.subarray(0, -16)), gcm.final()]).toString('utf8')
```

For a password-based key, as in the quick start, derive the same bytes from the stored salt. `key` is then already a
`Buffer`, so pass it to `createDecipheriv` as it is:

```javascript
const key = crypto.pbkdf2Sync(password, Buffer.from(salt, 'hex'), 220000, 32, 'sha512')
```

OpenSSL command line (CBC and CTR; `openssl enc` does not support GCM):

```sh
echo "$cipher" | openssl enc -d -aes-256-cbc -K "$key" -iv "$iv" -base64 -A
```

Elsewhere use the same parameters: AES-CBC with PKCS#7/PKCS#5 padding or AES-CTR without padding, the raw key and IV
bytes decoded from hex, and the ciphertext decoded from base64. For GCM the input is ciphertext followed by a 16-byte
tag. .NET `AesGcm` takes the tag as a separate argument, so split off the last 16 bytes.

The passphrase mode of CryptoJS and `openssl enc` (output starting with `Salted__`) is not supported. Derive the key
with PBKDF2 and pass it raw.

## Testing with Jest

The package ships a mock that runs real crypto in Node, with the same validation and the same native error codes:

```javascript
jest.mock('react-native-aes-crypto', () => require('react-native-aes-crypto/jest'))
```

## Limits

- **Whole messages only.** Data passes between JS and native code as one string, so there is no streaming or file
  API. Read the file as base64 (e.g. with a file-system library) and use `{ encoding: 'base64' }`. The example app
  round-trips 24 MB on both platforms (#35). Memory use while a call runs is several times the input size; on
  Android it is in the Java heap, and 24 MB came close to the 192 MB heap limit of the test emulator. On Android a
  call that runs out of memory rejects with `out_of_memory`; iOS ends the app instead.
- **For large data, split it yourself** and encrypt each chunk with GCM. Use a new IV per chunk and one random message
  id (`randomKey(16)`), and set `aad` to `${messageId}:${index}:${total}` on every chunk. Without the id, chunks from
  two messages with the same key can be swapped unnoticed. Keep the expected id and total somewhere an attacker can't
  change, or a whole message can be replaced.
- **The native module is a TurboModule**, which calls native code through JSI; there is no bridge serialization.
- **App Store export compliance:** the iOS code uses Apple's CommonCrypto and CryptoKit and ships no cryptography of
  its own. Whether your app is exempt from export documentation depends on what your app uses encryption for; see
  Apple's export compliance documentation.

## Security Guidance

- **Always use a random IV** — generate with `randomKey(16)` for CBC/CTR, `randomKey(12)` for GCM
- **Never reuse an IV** with the same key; for GCM, reuse breaks both confidentiality and authenticity
- **Prefer GCM**, or authenticate CBC/CTR ciphertext with `hmac256` over IV + ciphertext (encrypt-then-MAC)
- **Use sufficient PBKDF2 iterations** — OWASP Password Storage Cheat Sheet: 600,000 for SHA-256, 220,000 for SHA-512; SHA-1 is legacy only
- **The `length` parameter in `pbkdf2` is in bits** — use 256 for a 32-byte key
- **Don't use an empty salt** for new data — generate one with `randomKey(16)`

## Migrating from v3

- **Minimum RN 0.89 (New Architecture only)**, iOS 15.1, Android API 24; visionOS is no longer supported
- **Validation is strict and identical on iOS and Android.** v3 accepted, and handled differently per platform:
  null/empty IVs, keys longer than the algorithm needs, odd-length or non-hex strings, base64 with whitespace or
  without padding, and upper-case algorithm names. v4 rejects all of these.
- **`pbkdf2Sync` removed** — use the async `pbkdf2`
- **`decrypt` rejects invalid UTF-8** instead of returning replacement characters (Android) or failing silently
- **`randomUuid` is lowercase** on both platforms (v3 iOS returned upper case)
- **Empty inputs are allowed** where they are well defined (empty plaintext, empty hash/HMAC data, empty password or
  salt)
- **Import from the package.** `NativeModules.Aes` has different arguments in v4 and skips validation.

### CTR ciphertext from v3

v4 CTR output is unpadded base64 on both platforms. v3 produced a different format on each platform:

- **v3 iOS** returned hex. Convert it before decrypting with v4:
  `btoa(hex.replace(/../g, h => String.fromCharCode(parseInt(h, 16))))`. (v3 iOS also stopped carrying the counter at
  64 bits; this only matters if the IV's low 64 bits were within a few blocks of `ffffffffffffffff`, which random IVs
  essentially never are.)
- **v3 Android** returned base64 of PKCS#7-padded output. v4 decrypts it to the plaintext followed by 1–16 padding
  characters. Strip them after decrypting:

```typescript
const stripV3AndroidCtrPadding = (text: string) => {
    const n = text.charCodeAt(text.length - 1)
    const padded =
        n >= 1 &&
        n <= 16 &&
        n <= text.length &&
        [...text.slice(-n)].every(c => c.charCodeAt(0) === n)
    return padded ? text.slice(0, -n) : text
}
```

### Other v3 inputs that v4 rejects

Data encrypted by v3 with these inputs can still be decrypted by passing what v3 actually used:

| v3 input                                                                     | What v3 used                                         | Pass to v4                                                          |
| ---------------------------------------------------------------------------- | ---------------------------------------------------- | ------------------------------------------------------------------- |
| `null` IV (both platforms) or `''` IV (iOS)                                  | 16 zero bytes                                        | `'00'.repeat(16)`                                                   |
| IV longer than 16 bytes (iOS)                                                | its first 16 bytes                                   | `iv.slice(0, 32)`                                                   |
| Key longer than the algorithm's size (iOS), e.g. 32 bytes with `aes-128-cbc` | its first 16/24 bytes                                | `key.slice(0, 32)` or `key.slice(0, 48)`                            |
| Key longer or shorter than the algorithm's size (Android)                    | the whole key, so the key size chose AES-128/192/256 | the algorithm that matches the key, e.g. `aes-128-cbc` for 16 bytes |
| Upper-case algorithm name (Android)                                          | the named mode; the key size chose AES-128/192/256   | the lower-case name that matches the key                            |
| Upper-case algorithm name (iOS), including `AES-128-CBC` and `AES-256-CTR`   | `aes-256-cbc` with the first 32 key bytes            | `aes-256-cbc` and `key.slice(0, 64)`                                |

Re-encrypt migrated data with v4 so that it does not depend on the platform it was created on.

## License

MIT
