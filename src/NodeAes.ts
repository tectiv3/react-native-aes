import {
    createCipheriv,
    createDecipheriv,
    createHash,
    createHmac,
    pbkdf2Sync,
    randomBytes,
    randomUUID,
} from 'crypto'
import type { Spec } from './NativeAes'

// Node implementation of the native module for jest (see /jest.js). It accepts and rejects the same inputs as
// ios/Aes and android/ and rejects with the same codes and messages; src/__tests__ checks it against the shared
// vectors.

const ERRORS = {
    encrypt_fail: 'Encryption failed: invalid key, IV, algorithm, encoding or data',
    decrypt_fail:
        'Decryption failed: invalid key, IV, algorithm or encoding, corrupted data, or plaintext is not valid UTF-8',
    keygen_fail: 'Key derivation failed: invalid parameters',
    hmac_fail: 'HMAC failed: invalid key or text',
    sha1_fail: 'Hash failed: invalid text',
    sha256_fail: 'Hash failed: invalid text',
    sha512_fail: 'Hash failed: invalid text',
    encrypt_gcm_fail: 'GCM encryption failed: invalid key, IV, encoding or data',
    decrypt_gcm_fail:
        'GCM decryption failed: invalid key, IV or encoding, authentication failed, or plaintext is not valid UTF-8',
    random_fail: 'Random key generation failed: invalid length',
} as const

const AES_KEY_BYTES: Record<string, number> = {
    'aes-128-cbc': 16,
    'aes-192-cbc': 24,
    'aes-256-cbc': 32,
    'aes-128-ctr': 16,
    'aes-192-ctr': 24,
    'aes-256-ctr': 32,
}
const GCM_ALGORITHMS = { 16: 'aes-128-gcm', 24: 'aes-192-gcm', 32: 'aes-256-gcm' } as const
const PBKDF2_ALGORITHMS = ['sha1', 'sha256', 'sha512']
const HEX_RE = /^(?:[0-9a-fA-F]{2})*$/
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/
const utf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

function check(condition: boolean): asserts condition {
    if (!condition) throw new Error('invalid input')
}

function hex(value: string): Buffer {
    check(HEX_RE.test(value))
    return Buffer.from(value, 'hex')
}

function base64(value: string): Buffer {
    check(BASE64_RE.test(value))
    return Buffer.from(value, 'base64')
}

function utf8(value: string): Buffer {
    check(!LONE_SURROGATE_RE.test(value))
    return Buffer.from(value, 'utf8')
}

function bytesFrom(value: string, encoding: string): Buffer {
    check(encoding === 'utf8' || encoding === 'hex' || encoding === 'base64')
    return encoding === 'hex' ? hex(value) : encoding === 'base64' ? base64(value) : utf8(value)
}

function plaintextFrom(data: string, encoding: string): Buffer {
    check(encoding === 'utf8' || encoding === 'base64')
    return encoding === 'base64' ? base64(data) : utf8(data)
}

function plaintextTo(bytes: Buffer, encoding: string): string {
    return encoding === 'base64' ? bytes.toString('base64') : utf8Decoder.decode(bytes)
}

function integer(value: number, min: number, max: number): number {
    check(Number.isInteger(value) && value >= min && value <= max)
    return value
}

async function run(code: keyof typeof ERRORS, block: () => string): Promise<string> {
    try {
        return block()
    } catch (cause) {
        throw Object.assign(new Error(ERRORS[code], { cause }), { code })
    }
}

function aes(decrypt: boolean, data: Buffer, key: string, iv: string, algorithm: string): Buffer {
    const keyBytes = hex(key)
    const ivBytes = hex(iv)
    check(keyBytes.length === AES_KEY_BYTES[algorithm] && ivBytes.length === 16)
    if (decrypt && algorithm.endsWith('-cbc')) check(data.length > 0 && data.length % 16 === 0)
    const cipher = decrypt
        ? createDecipheriv(algorithm, keyBytes, ivBytes)
        : createCipheriv(algorithm, keyBytes, ivBytes)
    return Buffer.concat([cipher.update(data), cipher.final()])
}

function gcmParams(key: string, iv: string, aad: string) {
    const keyBytes = hex(key)
    const ivBytes = hex(iv)
    const algorithm = GCM_ALGORITHMS[keyBytes.length as keyof typeof GCM_ALGORITHMS]
    check(algorithm !== undefined && ivBytes.length === 12)
    return { algorithm, keyBytes, ivBytes, aad: utf8(aad) }
}

function hmac(
    algorithm: string,
    data: string,
    encoding: string,
    key: string,
    keyEncoding: string
): string {
    const keyBytes = bytesFrom(key, keyEncoding)
    check(keyBytes.length > 0)
    return createHmac(algorithm, keyBytes).update(bytesFrom(data, encoding)).digest('hex')
}

function digest(algorithm: string, text: string, encoding: string): string {
    return createHash(algorithm).update(bytesFrom(text, encoding)).digest('hex')
}

const NodeAes: Spec = {
    encrypt: (data, key, iv, algorithm, encoding) =>
        run('encrypt_fail', () =>
            aes(false, plaintextFrom(data, encoding), key, iv, algorithm).toString('base64')
        ),
    decrypt: (ciphertext, key, iv, algorithm, encoding) =>
        run('decrypt_fail', () => {
            check(encoding === 'utf8' || encoding === 'base64')
            return plaintextTo(aes(true, base64(ciphertext), key, iv, algorithm), encoding)
        }),
    pbkdf2: (password, salt, saltEncoding, cost, length, algorithm) =>
        run('keygen_fail', () => {
            integer(cost, 1, 2_147_483_647)
            integer(length, 128, 8192)
            check(length % 8 === 0 && PBKDF2_ALGORITHMS.includes(algorithm))
            const saltBytes = bytesFrom(salt, saltEncoding)
            return pbkdf2Sync(utf8(password), saltBytes, cost, length / 8, algorithm).toString(
                'hex'
            )
        }),
    hmac256: (data, encoding, key, keyEncoding) =>
        run('hmac_fail', () => hmac('sha256', data, encoding, key, keyEncoding)),
    hmac512: (data, encoding, key, keyEncoding) =>
        run('hmac_fail', () => hmac('sha512', data, encoding, key, keyEncoding)),
    sha1: (text, encoding) => run('sha1_fail', () => digest('sha1', text, encoding)),
    sha256: (text, encoding) => run('sha256_fail', () => digest('sha256', text, encoding)),
    sha512: (text, encoding) => run('sha512_fail', () => digest('sha512', text, encoding)),
    encryptGcm: (data, key, iv, aad, encoding) =>
        run('encrypt_gcm_fail', () => {
            const plaintext = plaintextFrom(data, encoding)
            const p = gcmParams(key, iv, aad)
            const cipher = createCipheriv(p.algorithm, p.keyBytes, p.ivBytes, { authTagLength: 16 })
            cipher.setAAD(p.aad)
            return Buffer.concat([
                cipher.update(plaintext),
                cipher.final(),
                cipher.getAuthTag(),
            ]).toString('base64')
        }),
    decryptGcm: (ciphertext, key, iv, aad, encoding) =>
        run('decrypt_gcm_fail', () => {
            check(encoding === 'utf8' || encoding === 'base64')
            const combined = base64(ciphertext)
            const p = gcmParams(key, iv, aad)
            check(combined.length >= 16)
            const decipher = createDecipheriv(p.algorithm, p.keyBytes, p.ivBytes, {
                authTagLength: 16,
            })
            decipher.setAAD(p.aad)
            decipher.setAuthTag(combined.subarray(combined.length - 16))
            const plaintext = Buffer.concat([
                decipher.update(combined.subarray(0, combined.length - 16)),
                decipher.final(),
            ])
            return plaintextTo(plaintext, encoding)
        }),
    randomUuid: async () => randomUUID(),
    randomKey: length =>
        run('random_fail', () => randomBytes(integer(length, 1, 1024)).toString('hex')),
}

export default NodeAes
