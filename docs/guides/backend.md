# Backend

For apps that exchange encrypted data with a server or a browser client.
[All guides](../README.md)

On this page: [Payload layout](#payload-layout) · [The app](#the-app) · [Node.js](#nodejs) ·
[Browser (WebCrypto)](#browser-webcrypto) · [.NET](#net) · [OpenSSL](#openssl) · [What to store](#what-to-store) ·
[What can go wrong](#what-can-go-wrong)

HTTPS already protects data on the way. Encrypt in the app as well when something between the two ends, such as a
proxy, a queue or a database, must not read it.

Both sides need the same key. Do not build it into the app: anyone can take it out. Derive it from a password both
sides know, or have the server create one per user and send it over HTTPS after login.

## Payload layout

AES-GCM adds a 16-byte **tag** that lets the receiver detect changes. `encryptGcm` puts it after the ciphertext. It also
needs an **IV**, a random value that is new for every message and is not secret. These
examples also put the 12-byte IV in front, so one base64 string holds everything:

| Bytes 0–11           | Next _n_ bytes    | Last 16 bytes     |
| -------------------- | ----------------- | ----------------- |
| IV (sent by you)     | ciphertext        | GCM tag           |
| from `randomKey(12)` | from `encryptGcm` | from `encryptGcm` |

```mermaid
sequenceDiagram
    participant A as App
    participant S as Server
    A->>A: new IV, encryptGcm, join IV and result
    A->>S: payload
    S->>S: split, check tag, decrypt
    S->>S: new IV, encrypt the reply
    S-->>A: payload
    A->>A: split, decryptGcm
```

In words: each side makes a new IV for every message it encrypts, sends it in front of the ciphertext, and the other
side splits it off before decrypting.

`aad` (additional authenticated data) is text that is not encrypted or sent here, but must be the same on both sides.
Use it to tie a payload to a user or a request.

## The app

```ts
import {
    decrypt,
    decryptGcm,
    encrypt,
    encryptGcm,
    hmac256,
    pbkdf2,
    randomKey,
} from 'react-native-aes-crypto'

// Hermes has these, but React Native's type definitions don't declare them.
declare const atob: (data: string) => string
declare const btoa: (data: string) => string

// atob and btoa work on strings that hold one byte per character.
const hexToBinary = (hex: string) =>
    hex.replace(/../g, byte => String.fromCharCode(parseInt(byte, 16)))
const binaryToHex = (binary: string) =>
    Array.from(binary, c => c.charCodeAt(0).toString(16).padStart(2, '0')).join('')

export const sealForServer = async (text: string, key: string, aad = '') => {
    const iv = await randomKey(12)
    const cipher = await encryptGcm(text, key, iv, { aad })
    return btoa(hexToBinary(iv) + atob(cipher))
}

export const openFromServer = async (payload: string, key: string, aad = '') => {
    const binary = atob(payload)
    const iv = binaryToHex(binary.slice(0, 12))
    return decryptGcm(btoa(binary.slice(12)), key, iv, { aad })
}

// For APIs that want the tag in its own field.
export const splitTag = (cipher: string) => {
    const binary = atob(cipher)
    return { ciphertext: btoa(binary.slice(0, -16)), tag: btoa(binary.slice(-16)) }
}

export const joinTag = (ciphertext: string, tag: string) => btoa(atob(ciphertext) + atob(tag))

// For servers without GCM: CBC, then an HMAC over the IV and ciphertext so that changes are detected.
export const sealCbc = async (text: string, encKey: string, macKey: string) => {
    const iv = await randomKey(16)
    const cipher = await encrypt(text, encKey, iv, 'aes-256-cbc')
    return { iv, cipher, mac: await hmac256(iv + cipher, macKey) }
}

export const openCbc = async (
    { iv, cipher, mac }: { iv: string; cipher: string; mac: string },
    encKey: string,
    macKey: string
) => {
    if ((await hmac256(iv + cipher, macKey)) !== mac) throw new Error('MAC does not match')
    return decrypt(cipher, encKey, iv, 'aes-256-cbc')
}

// A key from a password, with a random binary salt that the server sends as base64.
export const deriveSharedKey = (password: string, saltBase64: string) =>
    pbkdf2(password, saltBase64, 220000, 256, 'sha512', { saltEncoding: 'base64' })
```

**PBKDF2** turns a password into a key. The **salt** is a random value stored with the user's record. Say
`saltEncoding: 'base64'` or `'hex'` for a binary salt; without it the string is used as text and gives another key.

## Node.js

```javascript node
import {
    createCipheriv,
    createDecipheriv,
    createHmac,
    pbkdf2Sync,
    randomBytes,
    timingSafeEqual,
} from 'crypto'

const gcmName = key => `aes-${key.length * 8}-gcm`

export function openSeparate({ iv, ciphertext, tag }, keyHex, aad = '') {
    const key = Buffer.from(keyHex, 'hex')
    const decipher = createDecipheriv(gcmName(key), key, Buffer.from(iv, 'hex'), {
        authTagLength: 16,
    })
    decipher.setAAD(Buffer.from(aad, 'utf8'))
    decipher.setAuthTag(Buffer.from(tag, 'base64'))
    return Buffer.concat([decipher.update(ciphertext, 'base64'), decipher.final()]).toString('utf8')
}

export function openPayload(payload, keyHex, aad = '') {
    const data = Buffer.from(payload, 'base64')
    const parts = {
        iv: data.subarray(0, 12).toString('hex'),
        ciphertext: data.subarray(12, -16).toString('base64'),
        tag: data.subarray(-16).toString('base64'),
    }
    return openSeparate(parts, keyHex, aad)
}

export function sealPayload(text, keyHex, aad = '') {
    const key = Buffer.from(keyHex, 'hex')
    const iv = randomBytes(12)
    const cipher = createCipheriv(gcmName(key), key, iv, { authTagLength: 16 })
    cipher.setAAD(Buffer.from(aad, 'utf8'))
    const body = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()])
    return Buffer.concat([iv, body, cipher.getAuthTag()]).toString('base64')
}

const macOf = (iv, cipher, macKeyHex) =>
    createHmac('sha256', Buffer.from(macKeyHex, 'hex'))
        .update(iv + cipher)
        .digest()

export function openCbc({ iv, cipher, mac }, encKeyHex, macKeyHex) {
    const expected = macOf(iv, cipher, macKeyHex)
    const received = Buffer.from(mac, 'hex')
    if (received.length !== expected.length || !timingSafeEqual(received, expected)) {
        throw new Error('MAC does not match')
    }
    const decipher = createDecipheriv(
        'aes-256-cbc',
        Buffer.from(encKeyHex, 'hex'),
        Buffer.from(iv, 'hex')
    )
    return decipher.update(cipher, 'base64', 'utf8') + decipher.final('utf8')
}

export function sealCbc(text, encKeyHex, macKeyHex) {
    const iv = randomBytes(16)
    const aes = createCipheriv('aes-256-cbc', Buffer.from(encKeyHex, 'hex'), iv)
    const cipher = aes.update(text, 'utf8', 'base64') + aes.final('base64')
    return {
        iv: iv.toString('hex'),
        cipher,
        mac: macOf(iv.toString('hex'), cipher, macKeyHex).toString('hex'),
    }
}

// For the output of encrypt with 'aes-256-ctr'. CTR does not detect changes: check an HMAC first, as for CBC.
export function decryptCtr(cipher, keyHex, ivHex) {
    const decipher = createDecipheriv(
        'aes-256-ctr',
        Buffer.from(keyHex, 'hex'),
        Buffer.from(ivHex, 'hex')
    )
    return Buffer.concat([decipher.update(cipher, 'base64'), decipher.final()]).toString('utf8')
}

export function deriveKey(password, saltBase64, cost = 220000) {
    return pbkdf2Sync(password, Buffer.from(saltBase64, 'base64'), cost, 32, 'sha512').toString(
        'hex'
    )
}
```

`deriveKey` reads the salt as base64. For a salt stored as hex, as in the README quick start, use
`Buffer.from(salt, 'hex')` there.

## Browser (WebCrypto)

WebCrypto expects the GCM tag at the end of the ciphertext, which is what this library produces. A key that reaches a
browser page can be read by any script running in that page, so send each user only their own key.

```javascript webcrypto
const fromHex = hex => new Uint8Array((hex.match(/../g) ?? []).map(byte => parseInt(byte, 16)))
const toHex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
const fromBase64 = text => Uint8Array.from(atob(text), c => c.charCodeAt(0))
const toBase64 = bytes => btoa(Array.from(bytes, b => String.fromCharCode(b)).join(''))
const utf8 = text => new TextEncoder().encode(text)
const fromUtf8 = bytes => new TextDecoder().decode(bytes)

const importKey = (keyHex, name, usage) =>
    crypto.subtle.importKey('raw', fromHex(keyHex), name, false, [usage])

const gcm = (iv, aad) => ({ name: 'AES-GCM', iv, additionalData: utf8(aad) })

export async function openPayload(payload, keyHex, aad = '') {
    const data = fromBase64(payload)
    const key = await importKey(keyHex, 'AES-GCM', 'decrypt')
    return fromUtf8(
        await crypto.subtle.decrypt(gcm(data.subarray(0, 12), aad), key, data.subarray(12))
    )
}

export async function sealPayload(text, keyHex, aad = '') {
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const key = await importKey(keyHex, 'AES-GCM', 'encrypt')
    const body = new Uint8Array(await crypto.subtle.encrypt(gcm(iv, aad), key, utf8(text)))
    return toBase64([...iv, ...body])
}

const hmacKey = (keyHex, usage) =>
    crypto.subtle.importKey('raw', fromHex(keyHex), { name: 'HMAC', hash: 'SHA-256' }, false, [
        usage,
    ])

export async function openCbc({ iv, cipher, mac }, encKeyHex, macKeyHex) {
    const macKey = await hmacKey(macKeyHex, 'verify')
    if (!(await crypto.subtle.verify('HMAC', macKey, fromHex(mac), utf8(iv + cipher)))) {
        throw new Error('MAC does not match')
    }
    const key = await importKey(encKeyHex, 'AES-CBC', 'decrypt')
    const params = { name: 'AES-CBC', iv: fromHex(iv) }
    return fromUtf8(await crypto.subtle.decrypt(params, key, fromBase64(cipher)))
}

export async function sealCbc(text, encKeyHex, macKeyHex) {
    const iv = crypto.getRandomValues(new Uint8Array(16))
    const key = await importKey(encKeyHex, 'AES-CBC', 'encrypt')
    const body = await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, key, utf8(text))
    const sent = { iv: toHex(iv), cipher: toBase64(new Uint8Array(body)) }
    const macKey = await hmacKey(macKeyHex, 'sign')
    const mac = await crypto.subtle.sign('HMAC', macKey, utf8(sent.iv + sent.cipher))
    return { ...sent, mac: toHex(new Uint8Array(mac)) }
}

export async function decryptCtr(cipher, keyHex, ivHex) {
    const key = await importKey(keyHex, 'AES-CTR', 'decrypt')
    // The whole 16-byte IV counts, as in this library.
    const params = { name: 'AES-CTR', counter: fromHex(ivHex), length: 128 }
    return fromUtf8(await crypto.subtle.decrypt(params, key, fromBase64(cipher)))
}
```

## .NET

For .NET 8 or newer. `AesGcm` takes the tag as a separate argument, so split off the last 16 bytes.

```csharp
using System.Security.Cryptography;
using System.Text;

public static class AppPayload
{
    public static string Open(string payload, string keyHex, string aad = "")
    {
        byte[] data = Convert.FromBase64String(payload);
        var iv = data.AsSpan(0, 12);
        var ciphertext = data.AsSpan(12, data.Length - 28);
        var tag = data.AsSpan(data.Length - 16);
        var plain = new byte[ciphertext.Length];
        using var gcm = new AesGcm(Convert.FromHexString(keyHex), 16);
        gcm.Decrypt(iv, ciphertext, tag, plain, Encoding.UTF8.GetBytes(aad));
        return Encoding.UTF8.GetString(plain);
    }

    public static string Seal(string text, string keyHex, string aad = "")
    {
        byte[] plain = Encoding.UTF8.GetBytes(text);
        var data = new byte[12 + plain.Length + 16];
        RandomNumberGenerator.Fill(data.AsSpan(0, 12));
        using var gcm = new AesGcm(Convert.FromHexString(keyHex), 16);
        gcm.Encrypt(
            data.AsSpan(0, 12),
            plain,
            data.AsSpan(12, plain.Length),
            data.AsSpan(12 + plain.Length),
            Encoding.UTF8.GetBytes(aad));
        return Convert.ToBase64String(data);
    }
}
```

## OpenSSL

The `openssl enc` command does not support GCM, so use the CBC and HMAC form (`sealCbc` and `openCbc` above). The key,
MAC key and IV are the hex strings the app uses. Note that keys given on a command line are visible to other users of
the machine in the process list.

Check and decrypt what the app sent:

```sh
expected=`printf %s "$iv$cipher" | openssl dgst -sha256 -mac HMAC -macopt hexkey:"$macKey" | awk '{print $NF}'`
[ "$expected" = "$mac" ] && printf %s "$cipher" | openssl enc -d -aes-256-cbc -K "$key" -iv "$iv" -base64 -A
```

Encrypt a reply for `openCbc`:

```sh
iv=`openssl rand -hex 16`
cipher=`printf %s "$text" | openssl enc -aes-256-cbc -K "$key" -iv "$iv" -base64 -A`
mac=`printf %s "$iv$cipher" | openssl dgst -sha256 -mac HMAC -macopt hexkey:"$macKey" | awk '{print $NF}'`
```

## Other libraries

Ciphertext is plain AES with the key and IV you chose, so any AES library can read it: AES-CBC with PKCS#7 (also called
PKCS#5) padding or AES-CTR without padding, the raw key and IV bytes decoded from hex, and the ciphertext decoded from
base64.

The passphrase mode of CryptoJS and `openssl enc` (output starting with `Salted__`) is not supported. Derive the key
with PBKDF2 and pass it raw.

## What to store

| Value                             | Store it                                                              | Secret              |
| --------------------------------- | --------------------------------------------------------------------- | ------------------- |
| Encryption key and MAC key        | Server secrets; in the app, [secure storage](device-key.md) or memory | Yes                 |
| Password                          | Nowhere in plain form                                                 | Yes                 |
| Salt and cost                     | With the user's record                                                | No                  |
| Payload, or `iv`, `cipher`, `mac` | Where your data lives                                                 | No, it is encrypted |

## What can go wrong

| Symptom                                            | Cause                                                        | Fix                                         |
| -------------------------------------------------- | ------------------------------------------------------------ | ------------------------------------------- |
| The server cannot verify the tag                   | Different key, IV or `aad`, or the tag was not split off     | Follow the layout above on both sides       |
| Both sides derive different keys from one password | The salt was read as text on one side and bytes on the other | Set `saltEncoding`                          |
| `iv must be an even-length hex string`             | The server sent the IV as base64 (#81)                       | Convert it to hex, as `openFromServer` does |
| A browser client gets different output (#51)       | It used a passphrase mode, or gave the key as text           | Pass raw key bytes, decoded from hex        |
| Changed ciphertext is accepted                     | CBC or CTR without an HMAC check                             | Use GCM, or check the HMAC first            |

[Previous: device key](device-key.md) · [Next: files](files.md)
