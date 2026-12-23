# Device key

For apps that encrypt local records without asking the user for a password.
[All guides](../README.md)

On this page: [Where each secret lives](#where-each-secret-lives) · [Code](#code) ·
[When the key is lost](#when-the-key-is-lost) · [What to store](#what-to-store) · [What can go wrong](#what-can-go-wrong)

## Where each secret lives

The app makes one random key and gives it to the operating system to keep: the **Keychain** on iOS, and on Android a
store protected by the **Keystore**. A secure-storage library gives React Native access to both. Your records stay in
your own database, encrypted with AES-GCM. Each record gets an **IV**, a new random value that is stored with it and is not
secret.

```mermaid
flowchart LR
    subgraph Secure[Keychain or Keystore]
        K[Record key]
    end
    subgraph Memory[App memory, while running]
        M[Record key and decrypted records]
    end
    subgraph Database[App database or files]
        R[Encrypted records with IVs]
    end
    K -- read at startup --> M
    M -- encrypt --> R
    R -- decrypt --> M
```

In words: the key is kept in secure storage and read into memory, and the database only ever holds encrypted records
and their IVs.

## Code

This uses [react-native-keychain](https://oblador.github.io/react-native-keychain/). Any secure-storage library that
stores a string will do; change `secureStore` to match it.

```ts
import * as Keychain from 'react-native-keychain'
import { decryptGcm, encryptGcm, randomKey } from 'react-native-aes-crypto'

const secureStore = {
    async get(name: string): Promise<string | null> {
        const entry = await Keychain.getGenericPassword({ service: name })
        return entry ? entry.password : null
    },
    async set(name: string, value: string): Promise<void> {
        await Keychain.setGenericPassword(name, value, {
            service: name,
            // iOS only: the key does not move to another phone.
            accessible: Keychain.ACCESSIBLE.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
        })
    },
}

const KEY_NAME = 'record-key'

export class KeyLostError extends Error {}

/**
 * Call once at startup. `hasRecords` says whether the database already holds encrypted records: if it does and there is
 * no key, a new key could not read them.
 */
export const openKey = async (hasRecords: boolean): Promise<string> => {
    const stored = await secureStore.get(KEY_NAME)
    if (stored) return stored
    if (hasRecords) throw new KeyLostError('The key for the stored records is gone')
    const key = await randomKey(32)
    await secureStore.set(KEY_NAME, key)
    return key
}

export interface SealedRecord {
    id: string
    iv: string
    cipher: string
}

// The id is passed as `aad`: it is not encrypted, but decryption fails if the ciphertext is moved to another record.
export const sealRecord = async (key: string, id: string, value: string) => {
    const iv = await randomKey(12)
    const cipher = await encryptGcm(value, key, iv, { aad: id })
    return { id, iv, cipher }
}

export const openRecord = (key: string, record: SealedRecord) =>
    decryptGcm(record.cipher, key, record.iv, { aad: record.id })
```

## When the key is lost

Plan for this before release. Whatever is encrypted with a lost key is gone.

| Event                               | iOS                                                                        | Android                           |
| ----------------------------------- | -------------------------------------------------------------------------- | --------------------------------- |
| App uninstalled and installed again | The key can still be there. Apple does not promise either way              | The key is erased                 |
| New phone, restored from a backup   | With the option above, the key is not there                                | The key is not part of the backup |
| Biometrics or passcode changed      | Matters only if you require them to read the key: it can become unreadable | The same                          |

A backup can bring your database to a new phone without the key. On Android it can also bring the secure-storage entry,
which can no longer be decrypted there: reading it then fails every time, and `openKey` passes that error on instead of
throwing `KeyLostError`. Exclude the entry from backups if your library allows it, and treat an error that remains while
the phone is unlocked as a lost key.

Handle a lost key by removing the unreadable records and fetching the data again from your server, or by telling the
user it cannot be recovered.

> [!WARNING]
> Keep the only copy of important data somewhere else too. Never treat data encrypted with a device key as a backup.

If data must survive a new phone, use a [password vault](password-vault.md), or keep the original on a server.

## What to store

| Value                               | Store it            | Secret              |
| ----------------------------------- | ------------------- | ------------------- |
| Record key                          | Secure storage only | Yes                 |
| `id`, `iv`, `cipher` of each record | Database or files   | No, it is encrypted |

## What can go wrong

| Symptom                                  | Cause                                                                                            | Fix                                                          |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------ |
| `KeyLostError`                           | Reinstall, new phone, or secure storage was cleared                                              | Discard the records and fetch them again                     |
| Reading the key throws once              | The device is locked, or the user cancelled a prompt                                             | Retry. Do not write a new key over it                        |
| Reading the key always throws            | The entry cannot be decrypted, for example because a backup restored it without its Keystore key | Treat it as `KeyLostError`: remove the entry and the records |
| All records fail with `decrypt_gcm_fail` | A second key replaced the first                                                                  | Create the key in one place, and call `openKey` once         |
| One record fails with `decrypt_gcm_fail` | It was changed, or copied under another id                                                       | Restore that record                                          |

[Previous: password vault](password-vault.md) · [Next: backend](backend.md)
