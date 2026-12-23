# Files

For apps that encrypt photos, documents, recordings and other files.
[All guides](../README.md)

On this page: [Choose by size](#choose-by-size) · [Small files](#small-files) · [Large files](#large-files) ·
[What to store](#what-to-store) · [What can go wrong](#what-can-go-wrong)

This library has no file or streaming functions. Data passes between JavaScript and native code as one string, so you
read the file as **base64** (binary data written as text) with a file-system library.

The code below assumes these helpers, which you write with that library:

| Helper                                        | Does                                                |
| --------------------------------------------- | --------------------------------------------------- |
| `fileSize(path)`                              | Size in bytes                                       |
| `readBase64(path)`, `writeBase64(path, data)` | Read or replace a whole file                        |
| `readBase64Chunk(path, offset, length)`       | Read up to `length` bytes starting at byte `offset` |
| `appendBase64(path, data)`                    | Add bytes to the end of a file                      |
| `deleteFile(path)`                            | Remove a file                                       |

## Choose by size

```mermaid
flowchart TD
    A[File to encrypt] --> B{More than a few MB?}
    B -- No --> S[One call, whole file]
    B -- Yes --> C[Split into chunks, one call each]
```

In words: encrypt a file of up to a few MB in one call, and split anything larger into chunks.

The example app round-trips 24 MB on both platforms. Memory use while a call runs is several times the input size; on
Android it is in the Java heap, and 24 MB came close to the 192 MB heap limit of the test emulator. On Android a call
that runs out of memory rejects with `out_of_memory`. iOS ends the app instead.

## Small files

AES-GCM encrypts the file and detects any later change. The **IV** is a random value that must be new for every
encryption. It is not secret, but it is needed to decrypt.

```ts
import { decryptGcm, encryptGcm, randomKey } from 'react-native-aes-crypto'

export const encryptSmallFile = async (from: string, to: string, key: string) => {
    const iv = await randomKey(12)
    const cipher = await encryptGcm(await readBase64(from), key, iv, { encoding: 'base64' })
    await writeBase64(to, cipher)
    return iv
}

export const decryptSmallFile = async (from: string, to: string, key: string, iv: string) => {
    const data = await decryptGcm(await readBase64(from), key, iv, { encoding: 'base64' })
    await writeBase64(to, data)
}
```

## Large files

Encrypt each chunk with GCM. Use a new IV per chunk and one random message id per file, and set `aad` (text that must
match at decryption) to `messageId:index:total` on every chunk. This stops chunks being reordered or dropped. Without
the id, chunks from two files encrypted with the same key can be swapped unnoticed.

```ts
export const CHUNK_BYTES = 1024 * 1024

export interface Manifest {
    messageId: string
    total: number
    ivs: string[]
}

export const encryptLargeFile = async (from: string, dir: string, key: string) => {
    const total = Math.max(1, Math.ceil((await fileSize(from)) / CHUNK_BYTES))
    const manifest: Manifest = { messageId: await randomKey(16), total, ivs: [] }
    for (let index = 0; index < total; index++) {
        const chunk = await readBase64Chunk(from, index * CHUNK_BYTES, CHUNK_BYTES)
        const iv = await randomKey(12)
        const aad = `${manifest.messageId}:${index}:${total}`
        const cipher = await encryptGcm(chunk, key, iv, { aad, encoding: 'base64' })
        await writeBase64(`${dir}/${index}`, cipher)
        manifest.ivs.push(iv)
    }
    return manifest
}

export const decryptLargeFile = async (
    dir: string,
    to: string,
    key: string,
    { messageId, total, ivs }: Manifest
) => {
    if (ivs.length !== total) throw new Error('Chunk missing or added')
    await writeBase64(to, '')
    try {
        for (const [index, iv] of ivs.entries()) {
            const aad = `${messageId}:${index}:${total}`
            const cipher = await readBase64(`${dir}/${index}`)
            const data = await decryptGcm(cipher, key, iv, { aad, encoding: 'base64' })
            await appendBase64(to, data)
        }
    } catch (error) {
        // A partly written file looks complete to the rest of the app.
        await deleteFile(to)
        throw error
    }
}
```

Keep the expected `messageId` and `total` somewhere an attacker can't change, or a whole file can be replaced by
another. If the app is stopped during decryption, a partial output file stays behind, so write to a temporary path and
rename it when the call returns.

## What to store

| Value                       | Store it                                                                         | Secret              |
| --------------------------- | -------------------------------------------------------------------------------- | ------------------- |
| Key                         | [Secure storage](device-key.md), or derived from a [password](password-vault.md) | Yes                 |
| Encrypted file or chunks    | File system or server                                                            | No, it is encrypted |
| IV, or the manifest's `ivs` | With the file                                                                    | No                  |
| `messageId` and `total`     | Where an attacker can't change them                                              | No                  |

## What can go wrong

| Symptom                                         | Cause                                 | Fix                                     |
| ----------------------------------------------- | ------------------------------------- | --------------------------------------- |
| `out_of_memory`, or the app closes on iOS       | The file or chunk is too large        | Use chunks, or smaller ones             |
| `decrypt_fail` or `decrypt_gcm_fail` on a photo | The result was read as text (#65)     | `encoding: 'base64'` in both directions |
| A chunk fails with `decrypt_gcm_fail`           | Changed, swapped or from another file | Fetch the file again                    |
| `Chunk missing or added`                        | The manifest does not match           | Fetch the file and manifest again       |

[Previous: backend](backend.md) · [Next: bytes and BLE](bytes-ble.md)
