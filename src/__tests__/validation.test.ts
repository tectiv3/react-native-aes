import { createHmac } from 'crypto'
import { NativeModules } from 'react-native'
import {
    encrypt,
    decrypt,
    pbkdf2,
    hmac256,
    hmac512,
    sha1,
    sha256,
    sha512,
    randomKey,
    encryptGcm,
    decryptGcm,
} from '../index'

const native = NativeModules.Aes
const KEY128 = '00'.repeat(16)
const KEY192 = '00'.repeat(24)
const KEY256 = '00'.repeat(32)
const IV16 = '00'.repeat(16)
const IV12 = '00'.repeat(12)

beforeEach(() => {
    jest.clearAllMocks()
})

describe('validation failures reject instead of throwing synchronously', () => {
    it('returns a rejected promise', async () => {
        let promise: Promise<string> | undefined
        expect(() => {
            promise = encrypt('data', 'zz', IV16, 'aes-256-cbc')
        }).not.toThrow()
        await expect(promise).rejects.toThrow('hex')
    })
})

describe('encrypt / decrypt', () => {
    it('accepts empty plaintext', async () => {
        await expect(encrypt('', KEY256, IV16, 'aes-256-cbc')).resolves.toBe(
            'H3iP5thsMXVJaX+/DAf6Qw=='
        )
        expect(native.encrypt).toHaveBeenCalledWith('', KEY256, IV16, 'aes-256-cbc', 'utf8')
    })

    it.each([
        ['aes-128-cbc', KEY256],
        ['aes-192-ctr', KEY128],
        ['aes-256-cbc', KEY192],
        ['aes-256-ctr', KEY128],
    ] as const)('rejects %s with a key of the wrong size', async (algorithm, key) => {
        await expect(encrypt('data', key, IV16, algorithm)).rejects.toThrow('key must be')
        await expect(decrypt('AAAA', key, IV16, algorithm)).rejects.toThrow('key must be')
        expect(native.encrypt).not.toHaveBeenCalled()
        expect(native.decrypt).not.toHaveBeenCalled()
    })

    it.each(['', '00'.repeat(8), '00'.repeat(15), '00'.repeat(17)])('rejects IV %p', async iv => {
        await expect(encrypt('data', KEY256, iv, 'aes-256-cbc')).rejects.toThrow(
            'iv must be 16 bytes'
        )
    })

    it.each(['abc', 'zz'.repeat(32), '0x' + '00'.repeat(31), ' ' + '00'.repeat(32)])(
        'rejects non-hex or odd-length key %p',
        async key => {
            await expect(encrypt('data', key, IV16, 'aes-256-cbc')).rejects.toThrow(
                'even-length hex'
            )
        }
    )

    it('accepts upper-case hex', async () => {
        await expect(
            encrypt('data', 'AB'.repeat(32), 'CD'.repeat(16), 'aes-256-cbc')
        ).resolves.toEqual(expect.any(String))
    })

    it('rejects an unsupported algorithm', async () => {
        await expect(encrypt('data', KEY256, IV16, 'aes-256-ecb' as never)).rejects.toThrow(
            'Unsupported algorithm'
        )
        await expect(encrypt('data', KEY256, IV16, 'toString' as never)).rejects.toThrow(
            'Unsupported algorithm'
        )
    })

    it.each(['', 'AAAA', 'AAA=', 'AA==', 'AAAAAAA='])(
        'passes base64 %p to native',
        async ciphertext => {
            await decrypt(ciphertext, KEY256, IV16, 'aes-256-ctr', { encoding: 'base64' })
            expect(native.decrypt).toHaveBeenCalledWith(
                ciphertext,
                KEY256,
                IV16,
                'aes-256-ctr',
                'base64'
            )
        }
    )

    it.each(['AAA', 'A===', 'AA AA', 'AAAA\n', 'AA-_', 'deadbeef!', '=AAA'])(
        'rejects malformed base64 %p',
        async ciphertext => {
            await expect(decrypt(ciphertext, KEY256, IV16, 'aes-256-cbc')).rejects.toThrow('base64')
            expect(native.decrypt).not.toHaveBeenCalled()
        }
    )

    it('rejects non-string data', async () => {
        await expect(encrypt(undefined as never, KEY256, IV16, 'aes-256-cbc')).rejects.toThrow(
            TypeError
        )
    })

    it.each(['hex', 'utf-8', 'UTF8', 'binary', null])('rejects encoding %p', async encoding => {
        await expect(
            encrypt('data', KEY256, IV16, 'aes-256-cbc', { encoding: encoding as never })
        ).rejects.toThrow('Unsupported encoding')
        await expect(
            decrypt('AAAA', KEY256, IV16, 'aes-256-cbc', { encoding: encoding as never })
        ).rejects.toThrow('Unsupported encoding')
        expect(native.encrypt).not.toHaveBeenCalled()
        expect(native.decrypt).not.toHaveBeenCalled()
    })

    it.each(['not base64', 'AAA', 'AA-_'])('rejects base64 data %p', async data => {
        await expect(
            encrypt(data, KEY256, IV16, 'aes-256-cbc', { encoding: 'base64' })
        ).rejects.toThrow('data must be standard base64')
        expect(native.encrypt).not.toHaveBeenCalled()
    })
})

describe('pbkdf2', () => {
    it('accepts an empty password', async () => {
        await expect(pbkdf2('', 'salt', 1, 256, 'sha256')).resolves.toMatch(/^[0-9a-f]{64}$/)
    })

    it('accepts an empty salt', async () => {
        await expect(pbkdf2('pass', '', 1000, 256, 'sha256')).resolves.toMatch(/^[0-9a-f]{64}$/)
    })

    it('rejects an odd-length hex salt', async () => {
        await expect(
            pbkdf2('pass', 'abc', 1000, 256, 'sha256', { saltEncoding: 'hex' })
        ).rejects.toThrow('salt must be an even-length hex string')
        expect(native.pbkdf2).not.toHaveBeenCalled()
    })

    it.each([0, -1, 1.5, NaN, Infinity, 2 ** 31])('rejects cost %p', async cost => {
        await expect(pbkdf2('pass', 'salt', cost, 256, 'sha256')).rejects.toThrow(RangeError)
    })

    it.each([64, 120, 8200, 257, 1.5])('rejects length %p', async length => {
        await expect(pbkdf2('pass', 'salt', 1000, length, 'sha256')).rejects.toThrow(RangeError)
    })

    it.each([128, 136, 8192])('accepts length %p', async length => {
        await expect(pbkdf2('pass', 'salt', 1, length, 'sha512')).resolves.toHaveLength(length / 4)
    })

    it('rejects an unsupported algorithm', async () => {
        await expect(pbkdf2('pass', 'salt', 1000, 256, 'md5' as never)).rejects.toThrow(
            'Unsupported algorithm'
        )
    })
})

describe('hmac', () => {
    it('accepts empty data', async () => {
        await expect(hmac256('', 'ab')).resolves.toHaveLength(64)
        await expect(hmac512('', 'ab')).resolves.toHaveLength(128)
    })

    it('rejects an empty key', async () => {
        await expect(hmac256('data', '')).rejects.toThrow('key must not be empty')
        await expect(hmac512('data', '')).rejects.toThrow('key must not be empty')
    })

    it.each(['not-hex!', 'xyz', 'abc'])('rejects key %p', async key => {
        await expect(hmac256('data', key)).rejects.toThrow('even-length hex')
        await expect(hmac512('data', key)).rejects.toThrow('even-length hex')
    })

    it('rejects an unsupported key encoding', async () => {
        const options = { keyEncoding: 'latin1' as never }
        await expect(hmac256('data', 'ab', options)).rejects.toThrow('Unsupported encoding')
        await expect(hmac512('data', 'ab', options)).rejects.toThrow('Unsupported encoding')
        expect(native.hmac256).not.toHaveBeenCalled()
    })

    it('uses a text key as it is', async () => {
        const expected = createHmac('sha256', 'whsec_abc=').update('data').digest('hex')
        await expect(hmac256('data', 'whsec_abc=', { keyEncoding: 'utf8' })).resolves.toBe(expected)
    })
})

describe('hashes', () => {
    it('accept empty input', async () => {
        await expect(sha1('')).resolves.toBe('da39a3ee5e6b4b0d3255bfef95601890afd80709')
        await expect(sha256('')).resolves.toBe(
            'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
        )
        await expect(sha512('')).resolves.toHaveLength(128)
    })

    it('reject non-string input', async () => {
        await expect(sha256(null as never)).rejects.toThrow(TypeError)
    })
})

describe('gcm', () => {
    it.each([KEY128, KEY192, KEY256])('accepts key %p', async key => {
        await expect(encryptGcm('data', key, IV12)).resolves.toEqual(expect.any(String))
    })

    it.each(['', '00'.repeat(8), '00'.repeat(20)])('rejects key %p', async key => {
        await expect(encryptGcm('data', key, IV12)).rejects.toThrow('key must be 16, 24, 32 bytes')
        await expect(decryptGcm('AAAA', key, IV12)).rejects.toThrow('key must be 16, 24, 32 bytes')
    })

    it.each(['aabb', '00'.repeat(16), ''])('rejects IV %p', async iv => {
        await expect(encryptGcm('data', KEY256, iv)).rejects.toThrow('iv must be 12 bytes')
        await expect(decryptGcm('AAAA', KEY256, iv)).rejects.toThrow('iv must be 12 bytes')
    })

    it('accepts empty plaintext', async () => {
        const cipher = await encryptGcm('', KEY256, IV12)
        await expect(decryptGcm(cipher, KEY256, IV12)).resolves.toBe('')
    })

    it('rejects malformed ciphertext', async () => {
        await expect(decryptGcm('not base64', KEY256, IV12)).rejects.toThrow('base64')
    })
})

describe('randomKey', () => {
    it.each([0, -1, 1.5, 1025, NaN])('rejects length %p', async length => {
        await expect(randomKey(length)).rejects.toThrow(RangeError)
    })

    it.each([1, 16, 1024])('accepts length %p', async length => {
        await expect(randomKey(length)).resolves.toMatch(new RegExp(`^[0-9a-f]{${length * 2}}$`))
    })
})

describe('options', () => {
    // Before 4.0.0 the fourth argument of encryptGcm was the aad, so an encoding passed there was used silently.
    it.each(['base64', 'utf8', 'header', null, 1, []])(
        'rejects %p instead of an object',
        async options => {
            const bad = options as never
            const message = 'options must be an object'
            await expect(encrypt('data', KEY256, IV16, 'aes-256-cbc', bad)).rejects.toThrow(message)
            await expect(decrypt('AAAA', KEY256, IV16, 'aes-256-cbc', bad)).rejects.toThrow(message)
            await expect(encryptGcm('data', KEY256, IV12, bad)).rejects.toThrow(message)
            await expect(decryptGcm('AAAA', KEY256, IV12, bad)).rejects.toThrow(message)
            expect(native.encryptGcm).not.toHaveBeenCalled()
        }
    )

    it('passes aad and encoding to native', async () => {
        await encryptGcm('AAAA', KEY256, IV12, { aad: 'header', encoding: 'base64' })
        expect(native.encryptGcm).toHaveBeenCalledWith('AAAA', KEY256, IV12, 'header', 'base64')
    })
})

describe('text that React Native would change on iOS', () => {
    const calls: [string, (text: string) => Promise<string>][] = [
        ['encrypt data', t => encrypt(t, KEY256, IV16, 'aes-256-cbc')],
        ['encryptGcm data', t => encryptGcm(t, KEY256, IV12)],
        ['encryptGcm aad', t => encryptGcm('x', KEY256, IV12, { aad: t })],
        ['decryptGcm aad', t => decryptGcm('A'.repeat(24), KEY256, IV12, { aad: t })],
        ['pbkdf2 password', t => pbkdf2(t, 'salt', 1, 256, 'sha256')],
        ['pbkdf2 salt', t => pbkdf2('pass', t, 1, 256, 'sha256')],
        ['hmac256 data', t => hmac256(t, 'ab')],
        ['hmac512 data', t => hmac512(t, 'ab')],
        ['sha1', sha1],
        ['sha256', sha256],
        ['sha512', sha512],
    ]

    it.each(calls)('%s rejects unpaired surrogates', async (_, call) => {
        for (const text of ['a\ud83d', '\ude00a', '\ud83d\ud83d\ude00']) {
            await expect(call(text)).rejects.toThrow('unpaired surrogate')
        }
    })

    it.each(calls)('%s rejects a leading byte order mark', async (_, call) => {
        await expect(call('\ufeffa')).rejects.toThrow('byte order mark')
    })

    it('accepts emoji and a byte order mark that is not first', async () => {
        await expect(sha256('🙂🙂 a\ufeffb')).resolves.toHaveLength(64)
    })
})
