# Testing

For testing code that uses this library, with Jest.
[All guides](../README.md)

Native code does not run in Jest. The package ships a **mock** (a stand-in) that does real encryption in Node, with the
same input checks and the same error codes as the app. Tests therefore catch a wrong key or a bad IV.

## Code

The `jest.mock` line can also go in your Jest setup file, so it applies to every test.

```ts
import Aes from 'react-native-aes-crypto'

jest.mock('react-native-aes-crypto', () => require('react-native-aes-crypto/jest'))

// The code under test, normally imported from your app.
const seal = async (text: string, key: string) => {
    const iv = await Aes.randomKey(12)
    return { iv, cipher: await Aes.encryptGcm(text, key, iv) }
}

const open = ({ iv, cipher }: { iv: string; cipher: string }, key: string) =>
    Aes.decryptGcm(cipher, key, iv)

describe('notes', () => {
    afterEach(() => jest.restoreAllMocks())

    it('opens what it sealed', async () => {
        const key = await Aes.randomKey(32)
        await expect(open(await seal('text', key), key)).resolves.toBe('text')
    })

    it('rejects a wrong key', async () => {
        const sealed = await seal('text', await Aes.randomKey(32))
        await expect(open(sealed, await Aes.randomKey(32))).rejects.toMatchObject({
            code: 'decrypt_gcm_fail',
        })
    })

    it('uses a new IV each time', async () => {
        const randomKey = jest.spyOn(Aes, 'randomKey')
        const key = 'ab'.repeat(32)
        const first = await seal('text', key)
        const second = await seal('text', key)
        expect(first.iv).not.toBe(second.iv)
        expect(randomKey).toHaveBeenCalledTimes(2)
    })

    it('passes on a failure', async () => {
        jest.spyOn(Aes, 'encryptGcm').mockRejectedValueOnce(new Error('no memory'))
        await expect(seal('text', 'ab'.repeat(32))).rejects.toThrow('no memory')
    })
})
```

`jest.spyOn` records or replaces one function. Spy on the default export (`Aes`), as here: it affects code that calls
`Aes.encryptGcm`, not code that imported `encryptGcm` by name.

To make a failure happen for real instead of replacing a function, give a wrong key, IV or `aad`, or change one
character of the ciphertext.

## What to store

Nothing. Use keys made in the test, never production keys.

| Value                  | Store it         | Secret                       |
| ---------------------- | ---------------- | ---------------------------- |
| Test keys and fixtures | In the test code | No, so they must not be real |

## What can go wrong

| Symptom                                     | Cause                                 | Fix                                             |
| ------------------------------------------- | ------------------------------------- | ----------------------------------------------- |
| `The package ... doesn't seem to be linked` | The mock is not set up                | Add the `jest.mock` line                        |
| A spy is never called                       | The code imports the function by name | Spy on the default export and call through it   |
| Tests are slow                              | PBKDF2 with a production cost         | Make the cost a parameter and lower it in tests |

[Previous: chat messages](chat-messages.md) · [Next: migrating from v3](migrating-from-v3.md)
