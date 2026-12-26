import { createDecipheriv, pbkdf2Sync } from 'crypto'
import { readFileSync } from 'fs'
import { join } from 'path'
import { TurboModuleRegistry } from 'react-native'
import { decryptGcm, encrypt, encryptGcm, pbkdf2, randomKey } from '../index'

// Regressions for GitHub issues that are not about crypto output; those are in test/vectors (names end in "(#NN)").

const root = join(__dirname, '..', '..')
const read = (path: string) => readFileSync(join(root, path), 'utf8')

describe('#89 #95 #96: module is null', () => {
    it('rejects with a linking error that says what to check', async () => {
        let api: typeof import('../index') | undefined
        jest.isolateModules(() => {
            jest.doMock('../NativeAes', () => ({ __esModule: true, default: null }))
            api = require('../index')
        })
        await expect(api!.randomKey(16)).rejects.toThrow(
            /doesn't seem to be linked[\s\S]*pod install/
        )
    })
})

describe('#47: key passed as base64 or text instead of hex', () => {
    it('says the key must be hex', async () => {
        const base64Key = Buffer.from('k'.repeat(32)).toString('base64')
        await expect(encrypt('text', base64Key, '00'.repeat(16), 'aes-256-cbc')).rejects.toThrow(
            'key must be an even-length hex string'
        )
    })
})

describe('#48 #51 #54 #62: decrypting on a server', () => {
    // guides.test.ts runs the backend guide's code; Node uses OpenSSL, whose PKCS#7 padding is what Java calls PKCS5Padding.
    it('Node decrypts AES-CBC output', async () => {
        const key = await randomKey(32)
        const iv = await randomKey(16)
        const cipher = await encrypt('Hello, server ✓', key, iv, 'aes-256-cbc')

        const decipher = createDecipheriv(
            'aes-256-cbc',
            Buffer.from(key, 'hex'),
            Buffer.from(iv, 'hex')
        )
        const plain = decipher.update(cipher, 'base64', 'utf8') + decipher.final('utf8')
        expect(plain).toBe('Hello, server ✓')
    })

    it('Node decrypts AES-GCM output', async () => {
        const key = await randomKey(32)
        const iv = await randomKey(12)
        const cipher = await encryptGcm('Hello, server ✓', key, iv, { aad: 'user-42' })

        const data = Buffer.from(cipher, 'base64')
        const decipher = createDecipheriv(
            'aes-256-gcm',
            Buffer.from(key, 'hex'),
            Buffer.from(iv, 'hex')
        )
        decipher.setAAD(Buffer.from('user-42', 'utf8'))
        decipher.setAuthTag(data.subarray(-16))
        const plain = Buffer.concat([decipher.update(data.subarray(0, -16)), decipher.final()])
        expect(plain.toString('utf8')).toBe('Hello, server ✓')
    })

    it('Node opens what the quick start sealed with a password', async () => {
        const password = 'correct horse ✓'
        const salt = await randomKey(16)
        const iv = await randomKey(12)
        const appKey = await pbkdf2(password, salt, 220000, 256, 'sha512', { saltEncoding: 'hex' })
        const cipher = await encryptGcm('Hello, server ✓', appKey, iv)

        const key = pbkdf2Sync(password, Buffer.from(salt, 'hex'), 220000, 32, 'sha512')
        const data = Buffer.from(cipher, 'base64')
        const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'hex'))
        decipher.setAuthTag(data.subarray(-16))
        const plain = Buffer.concat([decipher.update(data.subarray(0, -16)), decipher.final()])
        expect(plain.toString('utf8')).toBe('Hello, server ✓')
    })
})

describe('#42: jest mock', () => {
    it('react-native-aes-crypto/jest runs real crypto without the native module', async () => {
        jest.mocked(TurboModuleRegistry.get).mockClear()
        let mock: typeof import('../index') | undefined
        jest.isolateModules(() => {
            mock = require('../../jest')
        })
        const key = await mock!.randomKey(32)
        const iv = await mock!.randomKey(12)
        const cipher = await mock!.encryptGcm('mocked', key, iv)
        await expect(decryptGcm(cipher, key, iv)).resolves.toBe('mocked')
        await expect(mock!.decryptGcm(cipher, key, '00'.repeat(12))).rejects.toMatchObject({
            code: 'decrypt_gcm_fail',
        })
        expect(mock!.default.encrypt).toBe(mock!.encrypt)
        expect(TurboModuleRegistry.get).not.toHaveBeenCalled()
    })
})

describe('#92 #98: module and package names agree everywhere', () => {
    it('Android namespace, codegen package and Kotlin package are the same', () => {
        const codegen = JSON.parse(read('package.json')).codegenConfig
        const pkg = codegen.android.javaPackageName
        expect(read('android/build.gradle')).toContain(`namespace = "${pkg}"`)
        expect(read('android/src/main/java/com/tectiv3/aes/AesPackage.kt')).toMatch(
            new RegExp(`^package ${pkg.replace(/\./g, '\\.')}$`, 'm')
        )
        expect(read('android/src/main/AndroidManifest.xml')).not.toContain('package=')
    })

    it('JS, iOS and codegen use the module name "Aes"', () => {
        const codegen = JSON.parse(read('package.json')).codegenConfig
        expect(codegen.ios.modulesProvider).toEqual({ Aes: 'Aes' })
        expect(read('src/NativeAes.ts')).toContain("TurboModuleRegistry.get<Spec>('Aes')")
        expect(read('ios/Aes/Aes.mm')).toContain('@interface Aes : NSObject <NativeAesSpec>')
    })
})
