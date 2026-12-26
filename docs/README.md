# Guides

Each guide covers one use of `react-native-aes-crypto`, with code you can copy. The
[API reference](../README.md#api-reference) is in the main README.

- [Password vault](guides/password-vault.md): notes or secrets that open with a password the user types.
- [Device key](guides/device-key.md): local records encrypted without a password.
- [Backend](guides/backend.md): exchanging encrypted data with Node, a browser, .NET or OpenSSL.
- [Files](guides/files.md): encrypting photos, documents and other files.
- [Bytes and BLE](guides/bytes-ble.md): small binary packets for a nearby device.
- [Request signing](guides/request-signing.md): proving to an API who sent a request.
- [Chat messages](guides/chat-messages.md): encrypting messages under a key both sides already have.
- [Testing](guides/testing.md): running your encryption code in Jest.
- [Migrating from v3](guides/migrating-from-v3.md): reading data that version 3 wrote.

## Which guide

```mermaid
flowchart TD
    A[What do you need?] --> B{Keep data secret?}
    B -- No, prove who sent it --> S[Request signing]
    B -- Yes --> C{Who reads it?}
    C -- Only this app --> D{Does the user type a password?}
    D -- Yes --> V[Password vault]
    D -- No --> K[Device key]
    C -- A server --> N[Backend]
    C -- Other users --> M[Chat messages]
    C -- A nearby device --> P[Bytes and BLE]
```

To prove who sent a request, use [request signing](guides/request-signing.md). To keep data secret, choose by who
reads it: only this app with a password ([password vault](guides/password-vault.md)) or without one
([device key](guides/device-key.md)), a server ([backend](guides/backend.md)), other users
([chat messages](guides/chat-messages.md)) or a nearby device ([bytes and BLE](guides/bytes-ble.md)).

## Terms

- **Key:** the secret bytes that encrypt and decrypt. This library writes keys as hex text, two characters per byte.
- **IV:** a value that makes each encryption different, so the same text never gives the same output twice. It is not
  secret, but it is needed to decrypt.
- **AES-GCM:** encryption that also detects changes. Decrypting changed data, or using a wrong key, fails.

## Common mistakes

| Mistake                                                   | What you see                                                               | Fix                                                                          |
| --------------------------------------------------------- | -------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| Passing a text or base64 string as an AES key (#47)       | `key must be an even-length hex string`, or a wrong key size               | AES keys are hex. Make one with `randomKey(32)`, or derive one with `pbkdf2` |
| Passing a text secret to HMAC without `keyEncoding` (#47) | An error, or, if the secret looks like hex, a signature the server rejects | `{ keyEncoding: 'utf8' }`                                                    |
| Giving `pbkdf2` a length in bytes (#34, #87)              | `length must be an integer between 128 and 8192`                           | `length` is in bits: 256 for a 32-byte key                                   |
| Not storing the IV (#34)                                  | No way to decrypt the data                                                 | Store the IV next to the ciphertext. It is not secret                        |
| Decrypting an image or other binary data as text (#65)    | `decrypt_fail` or `decrypt_gcm_fail`                                       | `{ encoding: 'base64' }` in both directions                                  |
| Passing the IV as base64 (#81)                            | `iv must be an even-length hex string`                                     | IVs are hex. Convert it, as in the [backend guide](guides/backend.md)        |
