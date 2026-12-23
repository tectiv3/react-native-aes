# Request signing

For apps that call an API which checks a signature on each request.
[All guides](../README.md)

On this page: [How it works](#how-it-works) · [Secrets and signatures](#secrets-and-signatures) · [App](#app) ·
[Server](#server) · [What to store](#what-to-store) · [What can go wrong](#what-can-go-wrong)

## How it works

An **HMAC** is a checksum that only someone with the secret can compute. The app sends it with the request, and the
server computes it again. This proves who sent the request and that it was not changed. It hides nothing: use HTTPS.

```mermaid
sequenceDiagram
    participant A as App
    participant S as Server
    A->>A: HMAC of timestamp, method, path, body
    A->>S: request, timestamp, signature
    S->>S: is the timestamp recent?
    S->>S: compute the HMAC and compare
    alt matches and recent
        S-->>A: accepted
    else
        S-->>A: rejected
    end
```

In words: the app signs the time, method, path and body; the server rejects old timestamps and signatures that do not
match its own.

The **timestamp** limits replay (someone sending a captured request again) to a short window. To block it fully, sign a
`randomUuid()` value too and have the server refuse one it has seen.

## Secrets and signatures

The secret your API gives you is written in one of three ways. Say which, or the signature will not match.

| The secret is                             | Option                                |
| ----------------------------------------- | ------------------------------------- |
| An ordinary string, such as `sk_live_...` | `{ keyEncoding: 'utf8' }`             |
| Hex                                       | `{ keyEncoding: 'hex' }`, the default |
| Base64                                    | `{ keyEncoding: 'base64' }`           |

Without `keyEncoding`, a text secret that happens to be valid hex, such as `deadbeef`, is accepted as hex and gives a
different signature. No error is raised.

`hmac256` returns hex. Some APIs want base64.

## App

```ts
import { hmac256 } from 'react-native-aes-crypto'

// Hermes has these, but React Native's type definitions don't declare them.
declare const btoa: (data: string) => string

export const signWithTextSecret = (data: string, secret: string) =>
    hmac256(data, secret, { keyEncoding: 'utf8' })

export const signWithHexSecret = (data: string, secret: string) => hmac256(data, secret)

export const signWithBase64Secret = (data: string, secret: string) =>
    hmac256(data, secret, { keyEncoding: 'base64' })

export const hexToBase64 = (hex: string) =>
    btoa(hex.replace(/../g, byte => String.fromCharCode(parseInt(byte, 16))))

/** `body` must be the exact string that is sent: build it once and use it for both. */
export const signRequest = async (
    secret: string,
    { method, path, body }: { method: string; path: string; body: string }
) => {
    const timestamp = String(Math.floor(Date.now() / 1000))
    const data = [timestamp, method, path, body].join('\n')
    return { 'X-Timestamp': timestamp, 'X-Signature': await signWithTextSecret(data, secret) }
}
```

The header names and the signed string are an example. If your API defines its own, follow it.

## Server

Node.js:

```javascript node-verify
import { createHmac, timingSafeEqual } from 'crypto'

const MAX_AGE_SECONDS = 300

export function verify(request, now = Math.floor(Date.now() / 1000)) {
    const { secret, method, path, body, timestamp, signature } = request
    // Written this way so that a timestamp that is not a number is rejected.
    if (!(Math.abs(now - Number(timestamp)) <= MAX_AGE_SECONDS)) return false
    const data = [timestamp, method, path, body].join('\n')
    const expected = createHmac('sha256', secret).update(data).digest()
    const received = Buffer.from(signature, 'hex')
    // A plain === can leak how much of the signature was right through the time it takes.
    return received.length === expected.length && timingSafeEqual(received, expected)
}
```

For a hex or base64 secret, pass `Buffer.from(secret, 'hex')` or `Buffer.from(secret, 'base64')` as the key.

## A secret inside an app is not secret from its user

Anyone with the app can take out a secret built into it, from the package or from memory, and sign any request.

> [!WARNING]
> Never ship a secret that grants more than one user's own access. Do not build one into the app: issue a secret per
> user after login, or let your server call the third-party API.

## What to store

| Value                      | Store it                                    | Secret                           |
| -------------------------- | ------------------------------------------- | -------------------------------- |
| Per-user secret            | [Secure storage](device-key.md)             | Yes, though the user can read it |
| Timestamp and signature    | Sent with the request                       | No                               |
| Used `randomUuid()` values | On the server, for the length of the window | No                               |

## What can go wrong

| Symptom                        | Cause                                                                          | Fix                                     |
| ------------------------------ | ------------------------------------------------------------------------------ | --------------------------------------- |
| Every signature is rejected    | Secret read with the wrong `keyEncoding`                                       | Use the table above                     |
| Some requests are rejected     | The signed body differs from the sent one, for example in spacing or key order | Serialise once                          |
| Rejected on some phones only   | The phone's clock is wrong                                                     | Get the time difference from the server |
| A captured request works again | Within the timestamp window                                                    | Sign and check a unique value           |

[Previous: bytes and BLE](bytes-ble.md) · [Next: chat messages](chat-messages.md)
