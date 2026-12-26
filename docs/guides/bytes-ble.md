# Bytes and BLE

For apps that send small binary packets to a nearby device, for example over Bluetooth Low Energy (BLE).
[All guides](../README.md)

On this page: [Packet layout](#packet-layout) · [Packet size](#packet-size) · [Code](#code) ·
[What to store](#what-to-store) · [What can go wrong](#what-can-go-wrong)

The functions take and return strings, so pass bytes as **base64** (binary data written as text).

This guide assumes the app and the device already share a key. Agreeing on one (pairing) is not covered.

## Packet layout

AES-GCM needs a 12-byte **IV**, new for every message, and adds a 16-byte **tag** that detects changes.

| Bytes 0–11           | Next _n_ bytes    | Last 16 bytes     |
| -------------------- | ----------------- | ----------------- |
| IV (sent by you)     | ciphertext        | GCM tag           |
| from `randomKey(12)` | from `encryptGcm` | from `encryptGcm` |

```mermaid
flowchart LR
    D[n bytes of data] --> E[encryptGcm with a new IV]
    E --> P[12 byte IV, n bytes ciphertext, 16 byte tag]
    P --> R[Receiver splits off the IV and decrypts]
```

In words: each packet is the IV, then the ciphertext (the same length as the data), then the tag.

## Packet size

GCM adds 28 bytes to every message. BLE's default packet size (the ATT MTU) is 23 bytes, which leaves 20 bytes of data
per write, so a GCM packet does not fit even with no data. Either:

- negotiate a larger MTU: one write holds the MTU minus 3 bytes, so a packet then has room for the MTU minus 31 bytes
  of data
- or encrypt the whole message once, cut the result into pieces that fit, and join them on the receiver before
  decrypting

## Code

```ts
import { decryptGcm, encryptGcm, randomKey } from 'react-native-aes-crypto'

// Hermes has these, but React Native's type definitions don't declare them.
declare const atob: (data: string) => string
declare const btoa: (data: string) => string

// atob and btoa work on strings that hold one byte per character.
const hexToBinary = (hex: string) =>
    hex.replace(/../g, byte => String.fromCharCode(parseInt(byte, 16)))
const binaryToHex = (binary: string) =>
    Array.from(binary, c => c.charCodeAt(0).toString(16).padStart(2, '0')).join('')

export const sealPacket = async (dataBase64: string, key: string) => {
    const iv = await randomKey(12)
    const cipher = await encryptGcm(dataBase64, key, iv, { encoding: 'base64' })
    return btoa(hexToBinary(iv) + atob(cipher))
}

export const openPacket = (packet: string, key: string) => {
    const binary = atob(packet)
    const iv = binaryToHex(binary.slice(0, 12))
    return decryptGcm(btoa(binary.slice(12)), key, iv, { encoding: 'base64' })
}
```

GCM does not stop an old packet being sent again. For commands such as "unlock", put a counter in the data and have the
receiver reject a counter it has already accepted.

## AES-CTR

Some devices only offer CTR. It adds nothing to the data but the 16-byte IV, but:

- every message still needs a new IV
- it gives no tamper protection: a changed packet decrypts to changed data without an error

> [!WARNING]
> Reusing an IV with the same key, in CTR or GCM, exposes the data.

If you must use CTR, add an HMAC (a keyed checksum, `hmac256`) with a second key over the IV and ciphertext, and check
it before decrypting. That makes the overhead larger than GCM's.

## What to store

| Value                 | Store it                                                                   | Secret |
| --------------------- | -------------------------------------------------------------------------- | ------ |
| Shared key            | [Secure storage](device-key.md) in the app; protected memory on the device | Yes    |
| Last accepted counter | On the receiver                                                            | No     |
| IV                    | Sent in the packet, not stored                                             | No     |

## What can go wrong

| Symptom                                    | Cause                                              | Fix                                       |
| ------------------------------------------ | -------------------------------------------------- | ----------------------------------------- |
| Packet is cut off, then `decrypt_gcm_fail` | Larger than one BLE write                          | Negotiate a larger MTU, or split and join |
| `decrypt_gcm_fail` on whole packets        | Different key, or a different layout on the device | Match the table above                     |
| An old command runs again                  | No counter                                         | Reject counters already seen              |
| Changed data is accepted                   | CTR without an HMAC                                | Use GCM                                   |

[Previous: files](files.md) · [Next: request signing](request-signing.md)
