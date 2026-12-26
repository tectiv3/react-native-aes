import { NativeModules } from 'react-native'
import Aes, {
    encrypt,
    decrypt,
    pbkdf2,
    encryptGcm,
    decryptGcm,
    randomKey,
    randomUuid,
} from '../index'

const native = NativeModules.Aes

beforeEach(() => {
    jest.clearAllMocks()
})

describe('README example', () => {
    // The README's quick start, with a low PBKDF2 cost.
    const deriveKey = (password: string, salt: string) =>
        pbkdf2(password, salt, 1000, 256, 'sha512', { saltEncoding: 'hex' })

    const seal = async (text: string, password: string) => {
        const salt = await randomKey(16)
        const iv = await randomKey(12)
        const cipher = await encryptGcm(text, await deriveKey(password, salt), iv)
        return { salt, iv, cipher }
    }

    const open = async (sealed: { salt: string; iv: string; cipher: string }, password: string) =>
        decryptGcm(sealed.cipher, await deriveKey(password, sealed.salt), sealed.iv)

    it('opens what it sealed', async () => {
        const sealed = await seal('Hello, World!', 'correct horse battery staple')
        await expect(open(sealed, 'correct horse battery staple')).resolves.toBe('Hello, World!')
    })

    it('rejects a wrong password', async () => {
        const sealed = await seal('Hello, World!', 'correct horse battery staple')
        await expect(open(sealed, 'Tr0ub4dor&3')).rejects.toMatchObject({
            code: 'decrypt_gcm_fail',
        })
    })

    it('round-trips binary data as base64', async () => {
        const key = await randomKey(32)
        const iv = await randomKey(12)
        const bytes = Buffer.from(await randomKey(1024), 'hex').toString('base64')
        const cipher = await encryptGcm(bytes, key, iv, { aad: 'file.jpg', encoding: 'base64' })
        await expect(
            decryptGcm(cipher, key, iv, { aad: 'file.jpg', encoding: 'base64' })
        ).resolves.toBe(bytes)
    })
})

describe('defaults', () => {
    const key = 'aa'.repeat(32)

    it('encoding defaults to utf8', async () => {
        const cipher = await encrypt('text', key, 'bb'.repeat(16), 'aes-256-ctr')
        await decrypt(cipher, key, 'bb'.repeat(16), 'aes-256-ctr')
        expect(native.encrypt).toHaveBeenCalledWith(
            'text',
            key,
            'bb'.repeat(16),
            'aes-256-ctr',
            'utf8'
        )
        expect(native.decrypt).toHaveBeenCalledWith(
            cipher,
            key,
            'bb'.repeat(16),
            'aes-256-ctr',
            'utf8'
        )
    })

    it('GCM aad defaults to empty and encoding to utf8', async () => {
        const cipher = await encryptGcm('text', key, 'bb'.repeat(12))
        await decryptGcm(cipher, key, 'bb'.repeat(12))
        expect(native.encryptGcm).toHaveBeenCalledWith('text', key, 'bb'.repeat(12), '', 'utf8')
        expect(native.decryptGcm).toHaveBeenCalledWith(cipher, key, 'bb'.repeat(12), '', 'utf8')
    })
})

describe('randomUuid', () => {
    it('is a lowercase version 4 UUID', async () => {
        await expect(randomUuid()).resolves.toMatch(
            /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
        )
    })
})

describe('default export', () => {
    it('exposes the same validated functions as the named exports', async () => {
        expect(Aes.encrypt).toBe(encrypt)
        expect(Aes.randomKey).toBe(randomKey)
        await expect(Aes.randomKey(0)).rejects.toThrow(RangeError)
        expect(native.randomKey).not.toHaveBeenCalled()
    })

    it('can be spied on', async () => {
        const spy = jest.spyOn(Aes, 'encrypt').mockResolvedValue('stubbed')
        await expect(Aes.encrypt('text', '', '', 'aes-256-cbc')).resolves.toBe('stubbed')
        spy.mockRestore()
        expect(Aes.encrypt).toBe(encrypt)
    })
})
