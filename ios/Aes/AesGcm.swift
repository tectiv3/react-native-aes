import CryptoKit
import Foundation

@objc(AesGcm)
public final class AesGcm: NSObject {
    static let tagLength = 16

    /// Returns ciphertext followed by the 16-byte tag, or nil on failure.
    @objc(sealPlaintext:key:iv:aad:)
    public static func seal(_ plaintext: Data, key: Data, iv: Data, aad: Data) -> Data? {
        guard let nonce = try? AES.GCM.Nonce(data: iv),
              let box = try? AES.GCM.seal(plaintext, using: SymmetricKey(data: key), nonce: nonce, authenticating: aad)
        else { return nil }
        return box.ciphertext + box.tag
    }

    /// Returns the plaintext, or nil if the input is malformed or authentication fails.
    @objc(openCombined:key:iv:aad:)
    public static func open(_ combined: Data, key: Data, iv: Data, aad: Data) -> Data? {
        guard combined.count >= tagLength, let nonce = try? AES.GCM.Nonce(data: iv) else { return nil }
        let split = combined.index(combined.endIndex, offsetBy: -tagLength)
        guard let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: combined[..<split], tag: combined[split...]),
              let plaintext = try? AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
        else { return nil }
        return plaintext
    }
}
