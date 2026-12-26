import { createHmac } from 'crypto'
import { existsSync, readdirSync, readFileSync } from 'fs'
import { dirname, join, relative, resolve } from 'path'
import ts from 'typescript'
import * as library from '../index'

// The guides' own code is compiled and run here, so a guide can't drift from the library.

const root = join(__dirname, '..', '..')
const read = (path: string) => readFileSync(join(root, path), 'utf8')

const guidesDir = 'docs/guides'
const guides = existsSync(join(root, guidesDir))
    ? readdirSync(join(root, guidesDir))
          .filter(name => name.endsWith('.md'))
          .map(name => `${guidesDir}/${name}`)
    : []
const pages = ['README.md', 'docs/README.md', ...guides].filter(path =>
    existsSync(join(root, path))
)

const FENCE_RE = /^(`{3,}|~{3,})[ \t]*([^\n]*)\n([\s\S]*?)^\1[ \t]*$/gm

const blocks = (page: string) =>
    Array.from(read(page).matchAll(FENCE_RE), match => ({
        info: match[2]!.trim(),
        code: match[3]!,
    }))

const prose = (page: string) => read(page).replace(FENCE_RE, '')

const isTypeScript = (info: string) => info === 'ts' || info === 'typescript'

const slugs = (page: string) => {
    const seen = new Map<string, number>()
    return Array.from(prose(page).matchAll(/^#{1,6} +(.+)$/gm), match => {
        const slug = match[1]!
            .toLowerCase()
            .replace(/[^\p{L}\p{N}\s_-]/gu, '')
            .trim()
            .replace(/\s/g, '-')
        const count = seen.get(slug) ?? 0
        seen.set(slug, count + 1)
        return count ? `${slug}-${count}` : slug
    })
}

const links = (page: string) =>
    Array.from(
        prose(page)
            .replace(/`[^`\n]*`/g, '')
            .matchAll(/\]\(([^)\s]+)\)/g),
        match => match[1]!
    ).filter(target => !/^[a-z]+:/i.test(target))

const targetOf = (page: string, link: string) => {
    const [path = '', anchor] = link.split('#')
    const file = path ? relative(root, resolve(root, dirname(page), path)) : page
    return { file, anchor }
}

describe('links', () => {
    it('finds the guides', () => {
        expect(guides.length).toBeGreaterThan(0)
    })

    it.each(pages)('%s has no broken links or anchors', page => {
        const broken = links(page).filter(link => {
            const { file, anchor } = targetOf(page, link)
            if (file.startsWith('docs/plans') || !existsSync(join(root, file))) return true
            return anchor !== undefined && !slugs(file).includes(anchor)
        })
        expect(broken).toEqual([])
    })

    const linkedFrom = (page: string) => links(page).map(link => targetOf(page, link).file)

    it.each(guides)('%s is linked from the index and links back', guide => {
        expect(linkedFrom('docs/README.md')).toContain(guide)
        expect(linkedFrom(guide)).toContain('docs/README.md')
    })
})

// Names that stand for the reader's own app in the snippets.
const AMBIENT = `
declare const body: string
declare const secret: string
declare const password: string
declare const saltBase64: string
declare const jpegBase64: string
declare const key: string
declare const iv: string
declare const gcmIv: string

declare function fileSize(path: string): Promise<number>
declare function readBase64(path: string): Promise<string>
declare function readBase64Chunk(path: string, offset: number, length: number): Promise<string>
declare function writeBase64(path: string, data: string): Promise<void>
declare function appendBase64(path: string, data: string): Promise<void>
declare function deleteFile(path: string): Promise<void>

declare module 'react-native-keychain' {
    export enum ACCESSIBLE {
        WHEN_UNLOCKED_THIS_DEVICE_ONLY = 'AccessibleWhenUnlockedThisDeviceOnly',
    }
    export function setGenericPassword(
        username: string,
        password: string,
        options?: { service?: string; accessible?: ACCESSIBLE }
    ): Promise<false | object>
    export function getGenericPassword(options?: {
        service?: string
    }): Promise<false | { username: string; password: string }>
}
`

const moduleOf = (page: string) =>
    blocks(page)
        .filter(block => isTypeScript(block.info))
        .map(block => block.code)
        .join('\n')

// README snippets are independent and repeat names, and some leave out the import.
const withImports = (code: string) => {
    const missing = Object.keys(library).filter(
        name =>
            name !== 'default' &&
            new RegExp(`(?<![.\\w])${name}\\(`).test(code) &&
            !new RegExp(`import[^}]*\\b${name}\\b[^}]*} from`).test(code)
    )
    if (!missing.length) return code
    return `import { ${missing.join(', ')} } from 'react-native-aes-crypto'\n${code}`
}

describe('TypeScript blocks type-check', () => {
    const virtualDir = join(root, 'src', '__tests__', '__guides__')
    const sources = new Map<string, string>([[join(virtualDir, 'ambient.d.ts'), AMBIENT]])
    const modules: { name: string; file: string; isSnippet: boolean }[] = []

    const addModule = (name: string, code: string, isSnippet = false) => {
        const file = join(virtualDir, `${name.replace(/\W+/g, '-')}.ts`)
        sources.set(file, `${code}\nexport {}\n`)
        modules.push({ name, file, isSnippet })
    }

    blocks('README.md')
        .filter(block => isTypeScript(block.info))
        .forEach((block, index) =>
            addModule(`README.md block ${index + 1}`, withImports(block.code), true)
        )
    for (const page of pages.filter(page => page !== 'README.md')) {
        const code = moduleOf(page)
        if (code) addModule(page, code)
    }

    let diagnose: (module: (typeof modules)[number]) => string[]

    beforeAll(() => {
        const config = ts.parseJsonConfigFileContent(
            ts.readConfigFile(join(root, 'tsconfig.json'), ts.sys.readFile).config,
            ts.sys,
            root
        )
        const options = { ...config.options, noEmit: true }
        const host = ts.createCompilerHost(options)
        const { fileExists, readFile, getSourceFile } = host
        host.fileExists = file => sources.has(file) || fileExists(file)
        host.readFile = file => sources.get(file) ?? readFile(file)
        host.getSourceFile = (file, languageVersion, ...rest) => {
            const source = sources.get(file)
            return source === undefined
                ? getSourceFile(file, languageVersion, ...rest)
                : ts.createSourceFile(file, source, languageVersion)
        }
        const program = ts.createProgram([...sources.keys()], options, host)
        const all = ts.getPreEmitDiagnostics(program)

        diagnose = ({ file, isSnippet }) =>
            all
                .filter(d => !d.file || d.file.fileName === file || !sources.has(d.file.fileName))
                // A README snippet shows one call and need not use the result.
                .filter(d => !(isSnippet && d.code === 6133))
                .map(d => {
                    const at = d.file?.getLineAndCharacterOfPosition(d.start ?? 0)
                    const message = ts.flattenDiagnosticMessageText(d.messageText, '\n')
                    return at ? `line ${at.line + 1}: ${message}` : message
                })
    })

    it.each(modules.map(module => [module.name, module] as const))('%s', (_name, module) => {
        expect(diagnose(module)).toEqual([])
    })
})

// Runs code taken from a page. `imports` supplies what it imports besides Node's own modules.
const evaluate = (
    code: string,
    imports: Record<string, unknown> = {},
    globals: Record<string, unknown> = {}
) => {
    const { outputText } = ts.transpileModule(code, {
        compilerOptions: {
            module: ts.ModuleKind.CommonJS,
            target: ts.ScriptTarget.ES2022,
            esModuleInterop: true,
        },
    })
    // What a page exports is only known when it runs.
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const module = { exports: {} as Record<string, any> }
    const load = (name: string) => imports[name] ?? require(name)
    new Function('require', 'module', 'exports', ...Object.keys(globals), outputText)(
        load,
        module,
        module.exports,
        ...Object.values(globals)
    )
    return module.exports
}

// The mock the package ships, as an app's jest setup would load it.
const mock: typeof library & { __esModule: true } = require('../../jest')

// The guides use production PBKDF2 costs, which would make this file slow.
const fastMock = {
    ...mock,
    __esModule: true,
    default: mock.default,
    pbkdf2: (...[password, salt, cost, ...rest]: Parameters<typeof library.pbkdf2>) =>
        mock.pbkdf2(password, salt, Math.min(cost, 1000), ...rest),
}

const runGuide = (name: string, globals: Record<string, unknown> = {}, imports = {}) =>
    evaluate(
        moduleOf(`${guidesDir}/${name}.md`),
        { 'react-native-aes-crypto': fastMock, ...imports },
        globals
    )

const serverCode = (kind: 'node' | 'webcrypto' | 'node-verify') =>
    evaluate(
        blocks(`${guidesDir}/${kind === 'node-verify' ? 'request-signing' : 'backend'}.md`)
            .filter(block => block.info === `javascript ${kind}`)
            .map(block => block.code)
            .join('\n')
    )

const gcmFailure = { code: 'decrypt_gcm_fail' }

const memoryFiles = () => {
    const files = new Map<string, Buffer>()
    const get = (path: string) => {
        const data = files.get(path)
        if (!data) throw new Error(`No file ${path}`)
        return data
    }
    return {
        files,
        globals: {
            fileSize: async (path: string) => get(path).length,
            readBase64: async (path: string) => get(path).toString('base64'),
            readBase64Chunk: async (path: string, offset: number, length: number) =>
                get(path)
                    .subarray(offset, offset + length)
                    .toString('base64'),
            writeBase64: async (path: string, data: string) => {
                files.set(path, Buffer.from(data, 'base64'))
            },
            appendBase64: async (path: string, data: string) => {
                const old = files.get(path) ?? Buffer.alloc(0)
                files.set(path, Buffer.concat([old, Buffer.from(data, 'base64')]))
            },
            deleteFile: async (path: string) => {
                files.delete(path)
            },
        },
    }
}

describe('password vault', () => {
    const app = () => runGuide('password-vault')

    it('unlocks, and reads a note', async () => {
        const { createVault, unlockVault, sealNote, openNote } = app()
        const { vault, dataKey } = await createVault('correct horse')
        const note = await sealNote(dataKey, 'note-1', 'text ✓')

        const unlocked = await unlockVault(JSON.parse(JSON.stringify(vault)), 'correct horse')
        expect(unlocked).toBe(dataKey)
        await expect(openNote(unlocked, note)).resolves.toBe('text ✓')
    })

    it('returns null for a wrong password', async () => {
        const { createVault, unlockVault } = app()
        const { vault } = await createVault('correct horse')
        await expect(unlockVault(vault, 'wrong')).resolves.toBeNull()
    })

    it('changes the password without touching the notes', async () => {
        const { createVault, unlockVault, changePassword, sealNote, openNote } = app()
        const { vault, dataKey } = await createVault('old')
        const note = await sealNote(dataKey, 'note-1', 'text')

        await expect(changePassword(vault, 'wrong', 'new')).resolves.toBeNull()
        const changed = await changePassword(vault, 'old', 'new')
        await expect(unlockVault(changed, 'old')).resolves.toBeNull()
        await expect(openNote(await unlockVault(changed, 'new'), note)).resolves.toBe('text')
    })

    it('refuses an unknown version and a note moved to another id', async () => {
        const { createVault, unlockVault, sealNote, openNote } = app()
        const { vault, dataKey } = await createVault('pw')
        await expect(unlockVault({ ...vault, version: 2 }, 'pw')).rejects.toThrow('version 2')
        const note = await sealNote(dataKey, 'note-1', 'text')
        await expect(openNote(dataKey, { ...note, id: 'note-2' })).rejects.toMatchObject(gcmFailure)
    })
})

describe('device key', () => {
    const keychain = (entries = new Map<string, string>()) => ({
        ACCESSIBLE: { WHEN_UNLOCKED_THIS_DEVICE_ONLY: 'device-only' },
        getGenericPassword: async ({ service }: { service: string }) => {
            const password = entries.get(service)
            return password === undefined ? false : { username: service, password }
        },
        setGenericPassword: async (_name: string, value: string, o: { service: string }) => {
            entries.set(o.service, value)
            return {}
        },
    })
    const app = (entries?: Map<string, string>) =>
        runGuide('device-key', {}, { 'react-native-keychain': keychain(entries) })

    it('keeps one key and reads records with it', async () => {
        const entries = new Map<string, string>()
        const { openKey, sealRecord, openRecord } = app(entries)
        const key = await openKey(false)
        const record = await sealRecord(key, 'record-1', 'text')

        await expect(openKey(true)).resolves.toBe(key)
        await expect(openRecord(key, record)).resolves.toBe('text')
        await expect(openRecord(key, { ...record, id: 'record-2' })).rejects.toMatchObject(
            gcmFailure
        )
    })

    it('reports a lost key instead of replacing it', async () => {
        const entries = new Map<string, string>()
        const { openKey, KeyLostError } = app(entries)
        await expect(openKey(true)).rejects.toThrow(KeyLostError)
        expect(entries.size).toBe(0)
    })
})

describe('backend', () => {
    const app = () => runGuide('backend')
    const text = 'Hello, server ✓'
    const aad = 'user-42'

    it.each(['node', 'webcrypto'] as const)('%s reads and writes GCM payloads', async kind => {
        const { sealForServer, openFromServer } = app()
        const server = serverCode(kind)
        const key = await mock.randomKey(32)

        const sent = await sealForServer(text, key, aad)
        await expect(Promise.resolve(server.openPayload(sent, key, aad))).resolves.toBe(text)
        const reply = await server.sealPayload(text, key, aad)
        await expect(openFromServer(reply, key, aad)).resolves.toBe(text)
        await expect(openFromServer(reply, key, 'user-43')).rejects.toMatchObject(gcmFailure)
    })

    it('splits and joins the tag', async () => {
        const { splitTag, joinTag } = app()
        const server = serverCode('node')
        const key = await mock.randomKey(32)
        const iv = await mock.randomKey(12)
        const cipher = await mock.encryptGcm(text, key, iv)

        const parts = splitTag(cipher)
        expect(Buffer.from(parts.tag, 'base64')).toHaveLength(16)
        expect(server.openSeparate({ iv, ...parts }, key)).toBe(text)
        expect(joinTag(parts.ciphertext, parts.tag)).toBe(cipher)
    })

    it.each(['node', 'webcrypto'] as const)('%s handles CBC with HMAC and CTR', async kind => {
        const { sealCbc, openCbc } = app()
        const server = serverCode(kind)
        const encKey = await mock.randomKey(32)
        const macKey = await mock.randomKey(32)

        const sent = await sealCbc(text, encKey, macKey)
        await expect(Promise.resolve(server.openCbc(sent, encKey, macKey))).resolves.toBe(text)
        const reply = await server.sealCbc(text, encKey, macKey)
        await expect(openCbc(reply, encKey, macKey)).resolves.toBe(text)
        await expect(openCbc({ ...reply, iv: sent.iv }, encKey, macKey)).rejects.toThrow('MAC')
        await expect(
            Promise.resolve().then(() => server.openCbc({ ...sent, iv: reply.iv }, encKey, macKey))
        ).rejects.toThrow('MAC')

        const iv = await mock.randomKey(16)
        const ctr = await mock.encrypt(text, encKey, iv, 'aes-256-ctr')
        await expect(Promise.resolve(server.decryptCtr(ctr, encKey, iv))).resolves.toBe(text)
    })

    it('derives the same key from a binary salt', async () => {
        const { deriveSharedKey } = app()
        const salt = Buffer.from(await mock.randomKey(16), 'hex').toString('base64')
        expect(serverCode('node').deriveKey('pässword', salt, 1000)).toBe(
            await deriveSharedKey('pässword', salt)
        )
    })
})

describe('files', () => {
    const key = 'ab'.repeat(32)
    const run = () => {
        const fs = memoryFiles()
        return { ...fs, app: runGuide('files', fs.globals) }
    }

    it('round-trips a small file', async () => {
        const { files, app } = run()
        files.set('in', Buffer.from([0, 255, 1, 254]))
        const iv = await app.encryptSmallFile('in', 'sealed', key)
        await app.decryptSmallFile('sealed', 'out', key, iv)
        expect(files.get('out')).toEqual(files.get('in'))
    })

    const chunked = async () => {
        const { files, app } = run()
        const data = Buffer.alloc(app.CHUNK_BYTES * 2 + 5, 7)
        data.write('second chunk', app.CHUNK_BYTES)
        files.set('in', data)
        const manifest = await app.encryptLargeFile('in', 'parts', key)
        return { files, app, data, manifest }
    }

    it('round-trips a large file in chunks', async () => {
        const { files, app, data, manifest } = await chunked()
        expect(manifest.total).toBe(3)
        await app.decryptLargeFile('parts', 'out', key, manifest)
        expect(files.get('out')!.equals(data)).toBe(true)
    })

    it('rejects swapped chunks and leaves no output', async () => {
        const { files, app, manifest } = await chunked()
        const [first, second] = [files.get('parts/0')!, files.get('parts/1')!]
        files.set('parts/0', second)
        files.set('parts/1', first)
        const ivs = [manifest.ivs[1], manifest.ivs[0], manifest.ivs[2]]
        await expect(
            app.decryptLargeFile('parts', 'out', key, { ...manifest, ivs })
        ).rejects.toMatchObject(gcmFailure)
        expect(files.has('out')).toBe(false)
    })

    it('rejects a missing chunk', async () => {
        const { app, manifest } = await chunked()
        const short = { ...manifest, ivs: manifest.ivs.slice(0, -1) }
        await expect(app.decryptLargeFile('parts', 'out', key, short)).rejects.toThrow('Chunk')
    })
})

describe('bytes and BLE', () => {
    it('adds 28 bytes and rejects a changed packet', async () => {
        const { sealPacket, openPacket } = runGuide('bytes-ble')
        const key = await mock.randomKey(32)
        const data = Buffer.from([1, 2, 3, 4, 5])
        const packet = Buffer.from(await sealPacket(data.toString('base64'), key), 'base64')

        expect(packet).toHaveLength(data.length + 28)
        await expect(openPacket(packet.toString('base64'), key)).resolves.toBe(
            data.toString('base64')
        )
        packet[12]! ^= 1
        await expect(openPacket(packet.toString('base64'), key)).rejects.toMatchObject(gcmFailure)
    })
})

describe('request signing', () => {
    const request = { method: 'POST', path: '/orders', body: '{"id":1}' }

    it('is accepted by the server until it is old or changed', async () => {
        const { signRequest } = runGuide('request-signing')
        const { verify } = serverCode('node-verify')
        const secret = 'sk_live_text'
        const headers = await signRequest(secret, request)
        const received = {
            ...request,
            secret,
            timestamp: headers['X-Timestamp'],
            signature: headers['X-Signature'],
        }
        const now = Number(received.timestamp)

        expect(verify(received, now)).toBe(true)
        expect(verify(received, now + 301)).toBe(false)
        expect(verify({ ...received, body: '{"id":2}' }, now)).toBe(false)
        expect(verify({ ...received, signature: '' }, now)).toBe(false)
        expect(verify({ ...received, timestamp: 'soon' }, now)).toBe(false)
    })

    it('reads each form of secret, and gives hex or base64', async () => {
        const app = runGuide('request-signing')
        const secret = 'deadbeef'
        const expected = (key: string | Buffer) => createHmac('sha256', key).update('data')

        await expect(app.signWithTextSecret('data', secret)).resolves.toBe(
            expected(secret).digest('hex')
        )
        await expect(app.signWithHexSecret('data', secret)).resolves.toBe(
            expected(Buffer.from(secret, 'hex')).digest('hex')
        )
        await expect(app.signWithBase64Secret('data', secret)).resolves.toBe(
            expected(Buffer.from(secret, 'base64')).digest('hex')
        )
        expect(app.hexToBase64(expected(secret).digest('hex'))).toBe(
            expected(secret).digest('base64')
        )
        // The trap the guide warns about: a text secret that looks like hex, read with the default.
        await expect(mock.hmac256('data', secret)).resolves.not.toBe(expected(secret).digest('hex'))
    })
})

describe('chat messages', () => {
    const header = { conversationId: 'c1', senderId: 'alice', number: 1 }

    it('opens a message once', async () => {
        const { sealMessage, openMessage } = runGuide('chat-messages')
        const key = await mock.randomKey(32)
        const message = await sealMessage(key, header, 'hi ✓')
        const lastSeen = new Map<string, number>()

        await expect(openMessage(key, message, lastSeen)).resolves.toBe('hi ✓')
        await expect(openMessage(key, message, lastSeen)).rejects.toThrow('Replayed')
    })

    it.each([{ senderId: 'bob' }, { conversationId: 'c2' }, { number: 2 }])(
        'rejects a changed %p and does not count it',
        async change => {
            const { sealMessage, openMessage } = runGuide('chat-messages')
            const key = await mock.randomKey(32)
            const message = await sealMessage(key, header, 'hi')
            const lastSeen = new Map<string, number>()

            await expect(
                openMessage(key, { ...message, ...change }, lastSeen)
            ).rejects.toMatchObject(gcmFailure)
            expect(lastSeen.size).toBe(0)
        }
    )
})

describe('testing guide', () => {
    // Its code is a test file, so evaluating it here registers and runs its tests.
    const jestWithoutMock = {
        mock: () => undefined,
        spyOn: jest.spyOn.bind(jest),
        restoreAllMocks: () => jest.restoreAllMocks(),
    }
    evaluate(
        moduleOf(`${guidesDir}/testing.md`),
        { 'react-native-aes-crypto': mock },
        { jest: jestWithoutMock }
    )
})

describe('migrating from v3', () => {
    const app = () => runGuide('migrating-from-v3')

    it('reads v3 iOS CTR output', async () => {
        const { v3IosCtrToBase64 } = app()
        expect(v3IosCtrToBase64('fb00ff')).toBe('+wD/')
    })

    it('strips v3 Android CTR padding', async () => {
        const { stripV3AndroidCtrPadding } = app()
        const key = await mock.randomKey(32)
        const iv = await mock.randomKey(16)
        // v3 Android ran PKCS#7 padding before CTR.
        for (const text of ['', 'hello', 'sixteen bytes!!!']) {
            const pad = 16 - (text.length % 16)
            const cipher = await mock.encrypt(
                text + String.fromCharCode(pad).repeat(pad),
                key,
                iv,
                'aes-256-ctr'
            )
            const plain = await mock.decrypt(cipher, key, iv, 'aes-256-ctr')
            expect(stripV3AndroidCtrPadding(plain)).toBe(text)
        }
    })
})
