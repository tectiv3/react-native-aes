package com.tectiv3.aes

import android.util.Base64
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Platform-neutral crypto used by [AesModule]. Every function throws on invalid input instead of returning a partial result. */
internal object AesCrypto {
    // Keep in sync with the limits in src/index.ts and ios/Aes/lib/AesCrypt.m.
    private const val PBKDF2_MIN_BITS = 128
    private const val PBKDF2_MAX_BITS = 8192
    private const val RANDOM_KEY_MAX_BYTES = 1024
    private const val AES_BLOCK_BYTES = 16
    private const val AES_IV_BYTES = AES_BLOCK_BYTES
    private const val GCM_IV_BYTES = 12
    private const val GCM_TAG_BITS = 128

    private val AES_KEY_BYTES = mapOf(
        "aes-128-cbc" to 16, "aes-192-cbc" to 24, "aes-256-cbc" to 32,
        "aes-128-ctr" to 16, "aes-192-ctr" to 24, "aes-256-ctr" to 32,
    )
    private val GCM_KEY_BYTES = setOf(16, 24, 32)
    private val HEX_DIGITS = "0123456789abcdef".toCharArray()
    private val random = SecureRandom()

    fun encrypt(data: String, hexKey: String, hexIv: String, algorithm: String, encoding: String): String {
        val plaintext = plaintextFrom(data, encoding)
        val cipher = aesCipher(Cipher.ENCRYPT_MODE, hexKey, hexIv, algorithm)
        return toBase64(cipher.doFinal(plaintext))
    }

    fun decrypt(ciphertext: String, hexKey: String, hexIv: String, algorithm: String, encoding: String): String {
        requireEncoding(encoding)
        val data = fromBase64(ciphertext, "ciphertext")
        val cipher = aesCipher(Cipher.DECRYPT_MODE, hexKey, hexIv, algorithm)
        // Providers differ on empty input; padded CBC ciphertext is always at least one block.
        require(algorithm.endsWith("-ctr") || (data.isNotEmpty() && data.size % AES_BLOCK_BYTES == 0)) {
            "ciphertext length must be a non-zero multiple of 16 bytes for CBC"
        }
        return plaintextTo(cipher.doFinal(data), encoding)
    }

    fun encryptGcm(data: String, hexKey: String, hexIv: String, aad: String, encoding: String): String {
        val plaintext = plaintextFrom(data, encoding)
        val cipher = gcmCipher(Cipher.ENCRYPT_MODE, hexKey, hexIv, aad)
        return toBase64(cipher.doFinal(plaintext))
    }

    fun decryptGcm(ciphertext: String, hexKey: String, hexIv: String, aad: String, encoding: String): String {
        requireEncoding(encoding)
        val data = fromBase64(ciphertext, "ciphertext")
        val cipher = gcmCipher(Cipher.DECRYPT_MODE, hexKey, hexIv, aad)
        return plaintextTo(cipher.doFinal(data), encoding)
    }

    /** RFC 8018 PBKDF2 over JCA HMAC; `SecretKeyFactory` PBKDF2WithHmacSHA256/512 is not available below API 26. */
    fun pbkdf2(password: String, salt: String, saltEncoding: String, cost: Int, lengthBits: Int, algorithm: String): String {
        require(lengthBits in PBKDF2_MIN_BITS..PBKDF2_MAX_BITS && lengthBits % 8 == 0) {
            "length must be a multiple of 8 between $PBKDF2_MIN_BITS and $PBKDF2_MAX_BITS bits, got $lengthBits"
        }
        require(cost >= 1) { "cost must be a positive integer, got $cost" }
        val macName = when (algorithm) {
            "sha1" -> "HmacSHA1"
            "sha256" -> "HmacSHA256"
            "sha512" -> "HmacSHA512"
            else -> throw IllegalArgumentException("Unsupported PBKDF2 algorithm: $algorithm")
        }
        val saltBytes = bytesFrom(salt, saltEncoding, "salt")

        // SecretKeySpec rejects an empty key. HMAC zero-pads short keys to the block size, so one zero byte is equivalent.
        val passwordBytes = utf8(password).takeIf { it.isNotEmpty() } ?: ByteArray(1)
        val mac = Mac.getInstance(macName)
        mac.init(SecretKeySpec(passwordBytes, macName))

        val derived = ByteArray(lengthBits / 8)
        val hLen = mac.macLength
        var offset = 0
        var blockIndex = 1
        while (offset < derived.size) {
            mac.update(saltBytes)
            mac.update(ByteBuffer.allocate(4).putInt(blockIndex).array())
            var u = mac.doFinal()
            val t = u.copyOf()
            for (i in 1 until cost) {
                u = mac.doFinal(u)
                for (j in t.indices) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
            }
            val n = minOf(hLen, derived.size - offset)
            System.arraycopy(t, 0, derived, offset, n)
            offset += n
            blockIndex++
        }
        return toHex(derived)
    }

    fun hmac(data: String, encoding: String, key: String, keyEncoding: String, macName: String): String {
        val keyBytes = bytesFrom(key, keyEncoding, "key")
        require(keyBytes.isNotEmpty()) { "key must not be empty" }
        val mac = Mac.getInstance(macName)
        mac.init(SecretKeySpec(keyBytes, macName))
        return toHex(mac.doFinal(bytesFrom(data, encoding, "data")))
    }

    fun digest(text: String, encoding: String, algorithm: String): String =
        toHex(MessageDigest.getInstance(algorithm).digest(bytesFrom(text, encoding, "text")))

    fun randomUuid(): String = UUID.randomUUID().toString().lowercase(Locale.ROOT)

    fun randomKey(length: Int): String {
        require(length in 1..RANDOM_KEY_MAX_BYTES) { "length must be between 1 and $RANDOM_KEY_MAX_BYTES bytes, got $length" }
        val bytes = ByteArray(length)
        random.nextBytes(bytes)
        return toHex(bytes)
    }

    private fun aesCipher(mode: Int, hexKey: String, hexIv: String, algorithm: String): Cipher {
        val keyBytes = AES_KEY_BYTES[algorithm]
            ?: throw IllegalArgumentException("Unsupported algorithm: $algorithm")
        val key = fromHex(hexKey, "key")
        val iv = fromHex(hexIv, "iv")
        require(key.size == keyBytes) { "key must be $keyBytes bytes for $algorithm, got ${key.size}" }
        require(iv.size == AES_IV_BYTES) { "iv must be $AES_IV_BYTES bytes, got ${iv.size}" }
        val transformation = if (algorithm.endsWith("-ctr")) "AES/CTR/NoPadding" else "AES/CBC/PKCS5Padding"
        return Cipher.getInstance(transformation).apply {
            init(mode, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        }
    }

    private fun gcmCipher(mode: Int, hexKey: String, hexIv: String, aad: String): Cipher {
        val key = fromHex(hexKey, "key")
        val iv = fromHex(hexIv, "iv")
        require(key.size in GCM_KEY_BYTES) { "key must be 16, 24 or 32 bytes, got ${key.size}" }
        require(iv.size == GCM_IV_BYTES) { "iv must be $GCM_IV_BYTES bytes, got ${iv.size}" }
        val aadBytes = utf8(aad)
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            if (aadBytes.isNotEmpty()) updateAAD(aadBytes)
        }
    }

    private fun fromHex(hex: String, name: String): ByteArray {
        require(hex.length % 2 == 0) { "$name must be an even-length hex string" }
        return ByteArray(hex.length / 2) { i ->
            val hi = Character.digit(hex[i * 2], 16)
            val lo = Character.digit(hex[i * 2 + 1], 16)
            require(hi >= 0 && lo >= 0 && hex[i * 2].code < 128 && hex[i * 2 + 1].code < 128) {
                "$name must be an even-length hex string"
            }
            ((hi shl 4) or lo).toByte()
        }
    }

    // Salts, HMAC keys, HMAC data and hash input are UTF-8 text, hex or base64.
    private fun bytesFrom(text: String, encoding: String, name: String): ByteArray = when (encoding) {
        "utf8" -> utf8(text)
        "hex" -> fromHex(text, name)
        "base64" -> fromBase64(text, name)
        else -> throw IllegalArgumentException("unsupported encoding for $name: $encoding")
    }

    // Plaintext is UTF-8 text or base64 of binary data, selected by the "encoding" argument.
    private fun requireEncoding(encoding: String) =
        require(encoding == "utf8" || encoding == "base64") { "unsupported encoding: $encoding" }

    private fun plaintextFrom(data: String, encoding: String): ByteArray {
        requireEncoding(encoding)
        return if (encoding == "base64") fromBase64(data, "data") else utf8(data)
    }

    private fun plaintextTo(bytes: ByteArray, encoding: String): String =
        if (encoding == "base64") toBase64(bytes) else fromUtf8(bytes)

    // Not Base64.encodeToString: with it, 24 MB inputs ran out of memory in debug builds with a 192 MB heap. Base64 is
    // ASCII, so decoding the bytes as ISO-8859-1 gives the same string.
    private fun toBase64(bytes: ByteArray): String = String(Base64.encode(bytes, Base64.NO_WRAP), Charsets.ISO_8859_1)

    // android.util.Base64 skips characters outside the alphabet, so the input is validated first. Not with a regex:
    // Android's ICU regex engine fails on inputs of a few megabytes.
    private fun fromBase64(text: String, name: String): ByteArray {
        require(isBase64(text)) { "$name must be standard base64 without whitespace" }
        return Base64.decode(text, Base64.NO_WRAP)
    }

    private fun isBase64(text: String): Boolean {
        if (text.length % 4 != 0) return false
        val padding = if (text.endsWith("==")) 2 else if (text.endsWith("=")) 1 else 0
        for (i in 0 until text.length - padding) {
            val c = text[i]
            if (c !in 'A'..'Z' && c !in 'a'..'z' && c !in '0'..'9' && c != '+' && c != '/') return false
        }
        return true
    }

    // String.toByteArray and String(bytes) substitute replacement characters instead of failing.
    private fun utf8(text: String): ByteArray = try {
        val buffer = Charsets.UTF_8.newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .encode(CharBuffer.wrap(text))
        ByteArray(buffer.remaining()).also { buffer.get(it) }
    } catch (e: CharacterCodingException) {
        throw IllegalArgumentException("input is not valid UTF-16 text", e)
    }

    private fun fromUtf8(bytes: ByteArray): String = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()
    } catch (e: CharacterCodingException) {
        throw IllegalArgumentException("decrypted data is not valid UTF-8", e)
    }

    private fun toHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = HEX_DIGITS[v ushr 4]
            out[i * 2 + 1] = HEX_DIGITS[v and 0x0F]
        }
        return String(out)
    }
}
