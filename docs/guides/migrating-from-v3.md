# Migrating from v3

For apps that have used version 3 and need to keep reading their data.
[All guides](../README.md)

On this page: [What changed](#what-changed) · [What did I store?](#what-did-i-store) ·
[CTR ciphertext from v3](#ctr-ciphertext-from-v3) · [Other v3 inputs that v4 rejects](#other-v3-inputs-that-v4-rejects) ·
[What to store](#what-to-store) · [What can go wrong](#what-can-go-wrong)

## What changed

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

## What did I store?

```mermaid
flowchart TD
    A[What did v3 encrypt with?] --> B{CTR?}
    B -- Yes --> C{Which platform wrote it?}
    C -- iOS --> H[Convert hex to base64]
    C -- Android --> P[Decrypt, then strip the padding]
    B -- No, CBC --> D{Unusual key, IV or algorithm name?}
    D -- Yes --> T[Pass what v3 used, see the table]
    D -- No --> E[Decrypt as it is]
```

In words: CTR data from iOS needs converting from hex, CTR data from Android needs its padding removed, and CBC data
decrypts as it is unless v3 was given an unusual key, IV or algorithm name. CTR data written with such inputs needs
both steps.

If you don't know which platform wrote a CTR value, look at it: v3 iOS wrote only `0-9` and `a-f`, v3 Android wrote
base64.

## CTR ciphertext from v3

v4 CTR output is unpadded base64 on both platforms. v3 produced a different format on each platform:

- **v3 iOS** returned hex. Convert it before decrypting with v4. (v3 iOS also stopped carrying the counter at 64 bits;
  this only matters if the IV's low 64 bits were within a few blocks of `ffffffffffffffff`, which random IVs
  essentially never are.)
- **v3 Android** returned base64 of PKCS#7-padded output. v4 decrypts it to the plaintext followed by 1–16 padding
  characters. Strip them after decrypting.

```ts
// Hermes has these, but React Native's type definitions don't declare them.
declare const btoa: (data: string) => string

export const v3IosCtrToBase64 = (hex: string) =>
    btoa(hex.replace(/../g, h => String.fromCharCode(parseInt(h, 16))))

export const stripV3AndroidCtrPadding = (text: string) => {
    const n = text.charCodeAt(text.length - 1)
    const padded =
        n >= 1 &&
        n <= 16 &&
        n <= text.length &&
        [...text.slice(-n)].every(c => c.charCodeAt(0) === n)
    return padded ? text.slice(0, -n) : text
}
```

## Other v3 inputs that v4 rejects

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

## What to store

| Value                                            | Store it                                   | Secret |
| ------------------------------------------------ | ------------------------------------------ | ------ |
| A format version next to each re-encrypted value | With the data                              | No     |
| New IV                                           | With the data                              | No     |
| Key                                              | Unchanged, or replaced when you re-encrypt | Yes    |

The version tells your app whether a value still needs the v3 steps. Running them on v4 data can damage it.

## What can go wrong

| Symptom                                                          | Cause                                                | Fix                                    |
| ---------------------------------------------------------------- | ---------------------------------------------------- | -------------------------------------- |
| `ciphertext must be standard base64 without whitespace`          | v3 iOS CTR hex, or v3 base64 with whitespace         | Convert or remove the whitespace first |
| `decrypt_fail` on CTR data                                       | Hex was passed as base64 and happened to be accepted | Convert with `v3IosCtrToBase64`        |
| Extra characters at the end of the text                          | v3 Android CTR padding                               | Strip it                               |
| `key must be 32 bytes ...`                                       | v3 used a key of another size                        | See the table                          |
| `decrypt_fail` on CBC data, or only the first 16 bytes are wrong | A different IV from the one v3 used                  | See the table                          |

[Previous: testing](testing.md) · [Next: all guides](../README.md)
