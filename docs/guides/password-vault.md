# Password vault

For apps that keep notes or other secrets which open with a password the user types.
[All guides](../README.md)

On this page: [How it works](#how-it-works) · [Code](#code) · [What to store](#what-to-store) ·
[What can go wrong](#what-can-go-wrong)

## How it works

PBKDF2 turns a password into a key, slowly on purpose, so that guessing passwords is expensive. It also takes a
**salt**, a random value that makes the same password give a different key for each user.

The password key does not encrypt your notes. It encrypts a random **data key**, and the data key encrypts the notes.
Changing the password then re-encrypts one key instead of every note. The stored, encrypted data key is called the
**wrapped key**.

The encryption is **AES-GCM**, which also detects changes: decrypting changed data, or using a wrong key, fails. Each
encryption takes a new **IV**, a random value that is stored with the result and is not secret.

```mermaid
flowchart TD
    P[Password, typed by the user] --> K[PBKDF2 with salt and cost]
    K --> PK[Password key, never stored]
    PK -- decrypts --> W[Wrapped data key, stored]
    W --> DK[Data key, in memory only]
    DK -- encrypts and decrypts --> N[Notes, stored]
```

In words: the password and salt give the password key, the password key decrypts the stored data key, and the data key
encrypts and decrypts the notes.

```mermaid
sequenceDiagram
    participant U as User
    participant A as App
    participant S as Storage
    U->>A: types the password
    A->>S: read the vault
    S-->>A: version, salt, cost, wrapped key
    A->>A: PBKDF2 gives the password key
    A->>A: AES-GCM decrypts the data key
    alt password is correct
        A-->>U: notes open
    else password is wrong
        A-->>U: ask again
    end
```

To unlock, the app reads the vault, derives the password key and decrypts the data key. A wrong password makes that
decryption fail.

## Code

```ts
import { decryptGcm, encryptGcm, pbkdf2, randomKey } from 'react-native-aes-crypto'

const VERSION = 1
const COST = 220000

export interface Vault {
    version: number
    kdf: { cost: number; salt: string }
    wrappedKey: { iv: string; cipher: string }
}

export interface Note {
    id: string
    iv: string
    cipher: string
}

const derivePasswordKey = (password: string, { salt, cost }: Vault['kdf']) =>
    pbkdf2(password, salt, cost, 256, 'sha512', { saltEncoding: 'hex' })

const wrap = async (dataKey: string, password: string): Promise<Vault> => {
    const kdf = { cost: COST, salt: await randomKey(16) }
    const iv = await randomKey(12)
    const cipher = await encryptGcm(dataKey, await derivePasswordKey(password, kdf), iv)
    return { version: VERSION, kdf, wrappedKey: { iv, cipher } }
}

export const createVault = async (password: string) => {
    const dataKey = await randomKey(32)
    return { vault: await wrap(dataKey, password), dataKey }
}

/** Resolves with the data key, or null if the password is wrong. */
export const unlockVault = async (vault: Vault, password: string): Promise<string | null> => {
    if (vault.version !== VERSION) throw new Error(`Unknown vault version ${vault.version}`)
    const passwordKey = await derivePasswordKey(password, vault.kdf)
    try {
        return await decryptGcm(vault.wrappedKey.cipher, passwordKey, vault.wrappedKey.iv)
    } catch (error) {
        if ((error as { code?: string }).code === 'decrypt_gcm_fail') return null
        throw error
    }
}

/** Resolves with the new vault to store, or null if the old password is wrong. Notes stay as they are. */
export const changePassword = async (vault: Vault, oldPassword: string, newPassword: string) => {
    const dataKey = await unlockVault(vault, oldPassword)
    return dataKey === null ? null : wrap(dataKey, newPassword)
}

// The id is passed as `aad`: it is not encrypted, but decryption fails if it differs.
export const sealNote = async (dataKey: string, id: string, text: string): Promise<Note> => {
    const iv = await randomKey(12)
    return { id, iv, cipher: await encryptGcm(text, dataKey, iv, { aad: id }) }
}

export const openNote = (dataKey: string, note: Note) =>
    decryptGcm(note.cipher, dataKey, note.iv, { aad: note.id })
```

`unlockVault` takes a while, because PBKDF2 does. Call it once, keep the data key in memory while the vault is open,
and drop it when the user locks the app.

> [!WARNING]
> A forgotten password cannot be recovered. Without it, nothing can decrypt the data key or the notes. Tell the user
> before they choose one.

## What to store

| Value                                   | Store it           | Secret              |
| --------------------------------------- | ------------------ | ------------------- |
| `version`                               | In the vault       | No                  |
| `kdf.cost` and `kdf.salt`               | In the vault       | No                  |
| `wrappedKey.iv` and `wrappedKey.cipher` | In the vault       | No, it is encrypted |
| `id`, `iv`, `cipher` of each note       | With your data     | No, it is encrypted |
| Password                                | Never              | Yes                 |
| Password key and data key               | Never, memory only | Yes                 |

Anyone who copies the vault can try passwords against it, so a weak password stays weak.

## What can go wrong

| Symptom                                           | Cause                                                                               | Fix                                                                  |
| ------------------------------------------------- | ----------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| `unlockVault` returns null for the right password | The vault was changed or damaged, or the password differs (for example in capitals) | Restore the vault from a backup                                      |
| `openNote` fails with `decrypt_gcm_fail`          | Wrong data key, or the note was changed or moved to another id                      | Keep `id`, `iv` and `cipher` together                                |
| All notes are unreadable after a password change  | A new data key was created instead of wrapping the old one                          | Use `changePassword`, not `createVault`                              |
| The old password still works on an old copy       | A copy of the old vault holds the same data key                                     | If the key may be known, create a new vault and re-encrypt the notes |
| Old vaults stop opening after you raise the cost  | The new cost was used instead of the stored one                                     | Read the cost from the vault, as above                               |

[Previous: all guides](../README.md) · [Next: device key](device-key.md)
