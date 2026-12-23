# Chat messages

For apps that encrypt messages between users who already share a key.
[All guides](../README.md)

On this page: [What this covers](#what-this-covers) · [Message flow](#message-flow) · [Code](#code) ·
[What to store](#what-to-store) · [What can go wrong](#what-can-go-wrong)

## What this covers

This shows how to protect each message once both sides have a key. **Key exchange** (getting that key to them safely)
and **forward secrecy** (old messages staying safe after a key leaks) are out of scope.

For real end-to-end chat, do not build your own from these parts. Use a maintained implementation of an established
protocol: Signal's Double Ratchet for two people, or MLS (RFC 9420) for groups.

## Message flow

```mermaid
sequenceDiagram
    participant A as Alice
    participant S as Server
    participant B as Bob
    A->>A: new IV, encrypt with sender, conversation and number as aad
    A->>S: sender, conversation, number, IV, ciphertext
    S->>B: the same
    B->>B: decrypt, checking the aad
    B->>B: is the number higher than the last one?
    alt yes
        B->>B: show the message
    else no
        B->>B: reject as a replay
    end
```

In words: the sender encrypts each message with a new **IV** (a random value, sent openly) and binds the sender, conversation and message number to it.
The receiver decrypts, then rejects a number it has already passed.

`aad` (additional authenticated data) is text that is sent openly but cannot be changed: decryption fails if it
differs. Without it, a server could move a message to another conversation or change who it appears to be from.

## Code

```ts
import { decryptGcm, encryptGcm, randomKey } from 'react-native-aes-crypto'

export interface Header {
    conversationId: string
    senderId: string
    /** Starts at 1 and grows with each message of this sender in this conversation. */
    number: number
}

export interface Message extends Header {
    iv: string
    cipher: string
}

// JSON keeps the fields apart: joined with a separator, two different headers could give the same text.
const aadOf = ({ conversationId, senderId, number }: Header) =>
    JSON.stringify([conversationId, senderId, number])

export const sealMessage = async (key: string, header: Header, text: string): Promise<Message> => {
    const iv = await randomKey(12)
    const cipher = await encryptGcm(text, key, iv, { aad: aadOf(header) })
    return { ...header, iv, cipher }
}

export const openMessage = async (key: string, message: Message, lastSeen: Map<string, number>) => {
    const text = await decryptGcm(message.cipher, key, message.iv, { aad: aadOf(message) })
    // Checked after decrypting, so a forged number cannot block real messages.
    const sender = JSON.stringify([message.conversationId, message.senderId])
    if (message.number <= (lastSeen.get(sender) ?? 0)) {
        throw new Error('Replayed or late message')
    }
    lastSeen.set(sender, message.number)
    return text
}
```

This rejects messages that arrive late. If your transport reorders them, sort by number before opening, or keep the
set of numbers seen. A gap in the numbers means a message was held back or lost.

With one key per conversation, everyone who has the key can write a message naming any sender. The `aad` stops
outsiders and the server from changing it, not other members.

## What to store

| Value                                  | Store it                             | Secret                       |
| -------------------------------------- | ------------------------------------ | ---------------------------- |
| Conversation key                       | [Secure storage](device-key.md)      | Yes                          |
| `conversationId`, `senderId`, `number` | Sent openly with the message         | No, but the server sees them |
| `iv`, `cipher`                         | Sent with the message                | No, it is encrypted          |
| Last number seen per sender            | On each device, kept across restarts | No                           |
| Own last number sent                   | On each device, kept across restarts | No                           |

## What can go wrong

| Symptom                                     | Cause                                                            | Fix                              |
| ------------------------------------------- | ---------------------------------------------------------------- | -------------------------------- |
| `decrypt_gcm_fail`                          | Wrong key, or the message or its header was changed              | Do not show it                   |
| `Replayed or late message` for new messages | The sender's counter restarted                                   | Keep the counter across restarts |
| Old messages are accepted after a restart   | `lastSeen` was not saved                                         | Save it                          |
| The same IV used twice                      | An IV was fixed or derived from the message number after a reset | Always `randomKey(12)`           |

[Previous: request signing](request-signing.md) · [Next: testing](testing.md)
