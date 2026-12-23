import NativeAes, { type Spec } from './NativeAes'

const LINKING_ERROR =
    'The package "react-native-aes-crypto" doesn\'t seem to be linked. Make sure:\n\n' +
    '- You rebuilt the app after installing the package\n' +
    '- You ran "pod install" (iOS)\n' +
    '- The app uses the New Architecture (react-native-aes-crypto 4.x requires it)\n' +
    '- You are not using Expo Go\n'

export type AesAlgorithm =
    | 'aes-128-cbc'
    | 'aes-192-cbc'
    | 'aes-256-cbc'
    | 'aes-128-ctr'
    | 'aes-192-ctr'
    | 'aes-256-ctr'

export type PbkdfAlgorithm = 'sha1' | 'sha256' | 'sha512'

/** How plaintext is passed in and returned: UTF-8 text, or base64 for binary data. */
export type Encoding = 'utf8' | 'base64'

export interface EncodingOptions {
    /** How plaintext is passed in or returned. Default `'utf8'`. */
    encoding?: Encoding
}

export interface GcmOptions extends EncodingOptions {
    /** Additional authenticated data, UTF-8 text. Must be the same for decryption. Default `''`. */
    aad?: string
}

/** How a salt, HMAC key, HMAC data or hash input is written: UTF-8 text, or hex/base64 for bytes. */
export type InputEncoding = 'utf8' | 'hex' | 'base64'

export interface Pbkdf2Options {
    /** Default `'utf8'`: a hex string is then used as text, not as the bytes it stands for. */
    saltEncoding?: InputEncoding
}

export interface HmacOptions {
    /** Encoding of `data`. Default `'utf8'`. */
    encoding?: InputEncoding
    /** Encoding of `key`. Default `'hex'`. Use `'utf8'` for an API secret that is an ordinary string. */
    keyEncoding?: InputEncoding
}

// Limits shared by every platform; the native code enforces the same ones.
const AES_KEY_BYTES: Record<AesAlgorithm, number> = {
    'aes-128-cbc': 16,
    'aes-192-cbc': 24,
    'aes-256-cbc': 32,
    'aes-128-ctr': 16,
    'aes-192-ctr': 24,
    'aes-256-ctr': 32,
}
const AES_IV_BYTES = 16
const GCM_KEY_BYTES = [16, 24, 32]
const GCM_IV_BYTES = 12
const PBKDF2_ALGORITHMS: readonly PbkdfAlgorithm[] = ['sha1', 'sha256', 'sha512']
const PBKDF2_MIN_BITS = 128
const PBKDF2_MAX_BITS = 8192
const PBKDF2_MAX_COST = 2_147_483_647
const RANDOM_KEY_MAX_BYTES = 1024
const ENCODINGS: readonly Encoding[] = ['utf8', 'base64']
const INPUT_ENCODINGS: readonly InputEncoding[] = ['utf8', 'hex', 'base64']

const HEX_RE = /^(?:[0-9a-fA-F]{2})*$/
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
// No lookbehind and no "u" flag: this runs over multi-megabyte strings in Hermes.
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?:[^\uD800-\uDBFF]|^)[\uDC00-\uDFFF]/

function native(): Spec {
    if (!NativeAes) throw new Error(LINKING_ERROR)
    return NativeAes
}

function assertString(name: string, value: unknown): asserts value is string {
    if (typeof value !== 'string') throw new TypeError(`${name} must be a string`)
}

// React Native on iOS drops a leading U+FEFF and replaces unpaired surrogates before native code sees the string.
function assertText(name: string, value: unknown): asserts value is string {
    assertString(name, value)
    if (value.charCodeAt(0) === 0xfeff) {
        throw new Error(`${name} must not start with a byte order mark (U+FEFF); remove it first`)
    }
    if (LONE_SURROGATE_RE.test(value)) {
        throw new Error(`${name} contains an unpaired surrogate, e.g. an emoji cut in half`)
    }
}

function assertOptions(value: unknown): asserts value is object {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
        throw new TypeError('options must be an object')
    }
}

function assertHex(
    name: string,
    value: unknown,
    allowedBytes?: readonly number[]
): asserts value is string {
    assertString(name, value)
    if (!HEX_RE.test(value)) throw new Error(`${name} must be an even-length hex string`)
    if (allowedBytes && !allowedBytes.includes(value.length / 2)) {
        throw new Error(
            `${name} must be ${allowedBytes.join(', ')} bytes (${allowedBytes.map(b => b * 2).join(', ')} hex characters), got ${value.length / 2}`
        )
    }
}

function assertBase64(name: string, value: unknown): asserts value is string {
    assertString(name, value)
    if (!BASE64_RE.test(value))
        throw new Error(`${name} must be standard base64 without whitespace`)
}

function assertInput(name: string, value: unknown, encoding: unknown): asserts value is string {
    if (!INPUT_ENCODINGS.includes(encoding as InputEncoding)) {
        throw new Error(
            `Unsupported encoding "${String(encoding)}" for ${name}. Use: ${INPUT_ENCODINGS.join(', ')}`
        )
    }
    if (encoding === 'hex') assertHex(name, value)
    else if (encoding === 'base64') assertBase64(name, value)
    else assertText(name, value)
}

function assertInteger(
    name: string,
    value: unknown,
    min: number,
    max: number
): asserts value is number {
    if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
        throw new RangeError(`${name} must be an integer between ${min} and ${max}`)
    }
}

function assertPlaintext(data: unknown, encoding: unknown): asserts data is string {
    assertEncoding(encoding)
    if (encoding === 'base64') assertBase64('data', data)
    else assertText('data', data)
}

function assertEncoding(value: unknown): asserts value is Encoding {
    if (!ENCODINGS.includes(value as Encoding)) {
        throw new Error(`Unsupported encoding "${String(value)}". Use: ${ENCODINGS.join(', ')}`)
    }
}

function assertAesAlgorithm(value: unknown): asserts value is AesAlgorithm {
    if (typeof value !== 'string' || !Object.prototype.hasOwnProperty.call(AES_KEY_BYTES, value)) {
        throw new Error(
            `Unsupported algorithm "${String(value)}". Use: ${Object.keys(AES_KEY_BYTES).join(', ')}`
        )
    }
}

/**
 * Encrypts with AES-CBC (PKCS#7) or AES-CTR. Key and IV are hex. Returns base64.
 * @param options.encoding `'utf8'` for text, `'base64'` for binary data.
 */
export async function encrypt(
    data: string,
    key: string,
    iv: string,
    algorithm: AesAlgorithm,
    options: EncodingOptions = {}
): Promise<string> {
    assertOptions(options)
    const { encoding = 'utf8' } = options
    assertPlaintext(data, encoding)
    assertAesAlgorithm(algorithm)
    assertHex('key', key, [AES_KEY_BYTES[algorithm]])
    assertHex('iv', iv, [AES_IV_BYTES])
    return native().encrypt(data, key, iv, algorithm, encoding)
}

/**
 * Decrypts base64 ciphertext produced by `encrypt`.
 * @param options.encoding `'utf8'` rejects if the plaintext is not valid UTF-8; `'base64'` returns the raw bytes as base64.
 */
export async function decrypt(
    ciphertext: string,
    key: string,
    iv: string,
    algorithm: AesAlgorithm,
    options: EncodingOptions = {}
): Promise<string> {
    assertOptions(options)
    const { encoding = 'utf8' } = options
    assertBase64('ciphertext', ciphertext)
    assertAesAlgorithm(algorithm)
    assertHex('key', key, [AES_KEY_BYTES[algorithm]])
    assertHex('iv', iv, [AES_IV_BYTES])
    assertEncoding(encoding)
    return native().decrypt(ciphertext, key, iv, algorithm, encoding)
}

/**
 * PBKDF2 over a UTF-8 password. `length` is in bits (multiple of 8). Returns hex.
 * @param options.saltEncoding `'utf8'` for a text salt, `'hex'` or `'base64'` for bytes.
 */
export async function pbkdf2(
    password: string,
    salt: string,
    cost: number,
    length: number,
    algorithm: PbkdfAlgorithm,
    options: Pbkdf2Options = {}
): Promise<string> {
    assertOptions(options)
    const { saltEncoding = 'utf8' } = options
    assertText('password', password)
    assertInput('salt', salt, saltEncoding)
    assertInteger('cost', cost, 1, PBKDF2_MAX_COST)
    assertInteger('length', length, PBKDF2_MIN_BITS, PBKDF2_MAX_BITS)
    if (length % 8 !== 0) throw new RangeError('length must be a multiple of 8 (bits)')
    if (!PBKDF2_ALGORITHMS.includes(algorithm)) {
        throw new Error(
            `Unsupported algorithm "${String(algorithm)}". Use: ${PBKDF2_ALGORITHMS.join(', ')}`
        )
    }
    return native().pbkdf2(password, salt, saltEncoding, cost, length, algorithm)
}

async function hmac(
    call: 'hmac256' | 'hmac512',
    data: string,
    key: string,
    options: HmacOptions
): Promise<string> {
    assertOptions(options)
    const { encoding = 'utf8', keyEncoding = 'hex' } = options
    assertInput('data', data, encoding)
    assertInput('key', key, keyEncoding)
    if (key.length === 0) throw new Error('key must not be empty')
    return native()[call](data, encoding, key, keyEncoding)
}

/** HMAC-SHA256. By default `data` is UTF-8 text and `key` is hex. Returns hex. */
export async function hmac256(
    data: string,
    key: string,
    options: HmacOptions = {}
): Promise<string> {
    return hmac('hmac256', data, key, options)
}

/** HMAC-SHA512. By default `data` is UTF-8 text and `key` is hex. Returns hex. */
export async function hmac512(
    data: string,
    key: string,
    options: HmacOptions = {}
): Promise<string> {
    return hmac('hmac512', data, key, options)
}

async function hash(
    call: 'sha1' | 'sha256' | 'sha512',
    text: string,
    options: { encoding?: InputEncoding }
): Promise<string> {
    assertOptions(options)
    const { encoding = 'utf8' } = options
    assertInput('text', text, encoding)
    return native()[call](text, encoding)
}

/** @deprecated SHA-1 is broken for collision resistance. Use sha256 or sha512. */
export async function sha1(
    text: string,
    options: { encoding?: InputEncoding } = {}
): Promise<string> {
    return hash('sha1', text, options)
}

export async function sha256(
    text: string,
    options: { encoding?: InputEncoding } = {}
): Promise<string> {
    return hash('sha256', text, options)
}

export async function sha512(
    text: string,
    options: { encoding?: InputEncoding } = {}
): Promise<string> {
    return hash('sha512', text, options)
}

/**
 * AES-GCM with a 12-byte IV and a 128-bit tag. Returns base64 of ciphertext followed by the tag.
 * Never reuse an IV with the same key.
 * @param options.aad Additional authenticated data, UTF-8 text.
 * @param options.encoding `'utf8'` for text, `'base64'` for binary data.
 */
export async function encryptGcm(
    data: string,
    key: string,
    iv: string,
    options: GcmOptions = {}
): Promise<string> {
    assertOptions(options)
    const { aad = '', encoding = 'utf8' } = options
    assertPlaintext(data, encoding)
    assertHex('key', key, GCM_KEY_BYTES)
    assertHex('iv', iv, [GCM_IV_BYTES])
    assertText('aad', aad)
    return native().encryptGcm(data, key, iv, aad, encoding)
}

/**
 * Decrypts `encryptGcm` output. Rejects if authentication fails.
 * @param options.encoding `'utf8'` rejects if the plaintext is not valid UTF-8; `'base64'` returns the raw bytes as base64.
 */
export async function decryptGcm(
    ciphertext: string,
    key: string,
    iv: string,
    options: GcmOptions = {}
): Promise<string> {
    assertOptions(options)
    const { aad = '', encoding = 'utf8' } = options
    assertBase64('ciphertext', ciphertext)
    assertHex('key', key, GCM_KEY_BYTES)
    assertHex('iv', iv, [GCM_IV_BYTES])
    assertText('aad', aad)
    assertEncoding(encoding)
    return native().decryptGcm(ciphertext, key, iv, aad, encoding)
}

/** Random version 4 UUID, lowercase. */
export async function randomUuid(): Promise<string> {
    return native().randomUuid()
}

/** @param length Number of random bytes (not bits). Returns hex of `length * 2` characters. */
export async function randomKey(length: number): Promise<string> {
    assertInteger('length', length, 1, RANDOM_KEY_MAX_BYTES)
    return native().randomKey(length)
}

/** Same validated functions as the named exports, for `import Aes from 'react-native-aes-crypto'`. */
const Aes = Object.freeze({
    encrypt,
    decrypt,
    pbkdf2,
    hmac256,
    hmac512,
    sha1,
    sha256,
    sha512,
    encryptGcm,
    decryptGcm,
    randomUuid,
    randomKey,
})

export default Aes
