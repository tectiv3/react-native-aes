import { readFileSync } from 'fs'
import { join } from 'path'

// The JS layer, iOS and Android each enforce the same limits and report the same errors; this keeps them in sync.
const root = join(__dirname, '..', '..')
const read = (path: string) => readFileSync(join(root, path), 'utf8')

const indexTs = read('src/index.ts')
const aesMm = read('ios/Aes/Aes.mm')
const aesCryptM = read('ios/Aes/lib/AesCrypt.m')
const aesModuleKt = read('android/src/main/java/com/tectiv3/aes/AesModule.kt')
const aesCryptoKt = read('android/src/main/java/com/tectiv3/aes/AesCrypto.kt')
const nodeAesTs = read('src/NodeAes.ts')

function number(source: string, pattern: RegExp): number {
    const match = source.match(pattern)
    if (!match?.[1]) throw new Error(`pattern ${pattern} not found`)
    return Number(match[1].replace(/_/g, ''))
}

function iosErrors(): Map<string, string> {
    return new Map([...aesMm.matchAll(/@"(\w+_fail)",\s*@"([^"]+)"/g)].map(m => [m[1]!, m[2]!]))
}

function androidErrors(): Map<string, string> {
    return new Map([...aesModuleKt.matchAll(/"(\w+_fail)" to "([^"]+)"/g)].map(m => [m[1]!, m[2]!]))
}

function jestMockErrors(): Map<string, string> {
    return new Map([...nodeAesTs.matchAll(/(\w+_fail):\s*'([^']+)'/g)].map(m => [m[1]!, m[2]!]))
}

describe('native error codes and messages', () => {
    it('are identical on iOS and Android', () => {
        const ios = iosErrors()
        const android = androidErrors()
        expect(ios.size).toBeGreaterThanOrEqual(10)
        for (const [code, message] of ios) {
            expect([code, android.get(code)]).toEqual([code, message])
        }
        // randomUuid cannot fail on iOS, so only Android has a code for it.
        expect([...android.keys()].filter(code => !ios.has(code))).toEqual(['uuid_fail'])
    })

    it('are the same in the jest mock', () => {
        expect(jestMockErrors()).toEqual(iosErrors())
    })

    it('match the expectations in the shared test vectors', () => {
        const ios = iosErrors()
        const { checks } = JSON.parse(read('test/vectors/vectors.json')) as {
            checks: { name: string; nativeError?: { code: string; message: string } }[]
        }
        const expected = checks.filter(c => c.nativeError)
        expect(expected.length).toBeGreaterThan(0)
        for (const check of expected) {
            expect([check.name, ios.get(check.nativeError!.code)]).toEqual([
                check.name,
                check.nativeError!.message,
            ])
        }
    })
})

describe('limits', () => {
    it.each([
        [
            'PBKDF2 minimum bits',
            /PBKDF2_MIN_BITS = (\d+)/,
            /kPbkdf2MinBits = (\d+)/,
            /PBKDF2_MIN_BITS = (\d+)/,
        ],
        [
            'PBKDF2 maximum bits',
            /PBKDF2_MAX_BITS = (\d+)/,
            /kPbkdf2MaxBits = (\d+)/,
            /PBKDF2_MAX_BITS = (\d+)/,
        ],
        [
            'randomKey maximum bytes',
            /RANDOM_KEY_MAX_BYTES = (\d+)/,
            /kRandomKeyMaxBytes = (\d+)/,
            /RANDOM_KEY_MAX_BYTES = (\d+)/,
        ],
        ['GCM IV bytes', /GCM_IV_BYTES = (\d+)/, /kGcmIvBytes = (\d+)/, /GCM_IV_BYTES = (\d+)/],
    ])('%s', (_, js, ios, android) => {
        const value = number(indexTs, js)
        expect(number(aesCryptM, ios)).toBe(value)
        expect(number(aesCryptoKt, android)).toBe(value)
    })

    it('PBKDF2 maximum cost fits a signed 32-bit integer on all platforms', () => {
        const max = number(indexTs, /PBKDF2_MAX_COST = ([\d_]+)/)
        expect(max).toBe(2 ** 31 - 1)
        expect(number(aesCryptM, /kPbkdf2MaxCost = (\d+)/)).toBe(max)
    })
})

describe('threading', () => {
    it('uses serial queues, with a separate one for PBKDF2', () => {
        expect(aesModuleKt).not.toContain('newCachedThreadPool')
        expect(aesModuleKt).toMatch(/"keygen_fail", pbkdf2Executor/)
        expect(aesMm).toMatch(/run\(_pbkdf2Queue, @"keygen_fail"/)
        expect(aesMm.match(/DISPATCH_QUEUE_SERIAL_WITH_AUTORELEASE_POOL/g)).toHaveLength(2)
    })
})
