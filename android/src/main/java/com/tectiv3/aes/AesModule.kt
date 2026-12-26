package com.tectiv3.aes

import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

class AesModule(reactContext: ReactApplicationContext) : NativeAesSpec(reactContext) {

    companion object {
        private val ERROR_MESSAGES = mapOf(
            "encrypt_fail" to "Encryption failed: invalid key, IV, algorithm, encoding or data",
            "decrypt_fail" to "Decryption failed: invalid key, IV, algorithm or encoding, corrupted data, or plaintext is not valid UTF-8",
            "keygen_fail" to "Key derivation failed: invalid parameters",
            "hmac_fail" to "HMAC failed: invalid key or text",
            "sha1_fail" to "Hash failed: invalid text",
            "sha256_fail" to "Hash failed: invalid text",
            "sha512_fail" to "Hash failed: invalid text",
            "encrypt_gcm_fail" to "GCM encryption failed: invalid key, IV, encoding or data",
            "decrypt_gcm_fail" to "GCM decryption failed: invalid key, IV or encoding, authentication failed, or plaintext is not valid UTF-8",
            "random_fail" to "Random key generation failed: invalid length",
            "uuid_fail" to "UUID generation failed",
        )
    }

    // Serial, so results arrive in call order. PBKDF2 can run for seconds and must not hold up other calls.
    private val dataExecutor = serialExecutor("aes-data")
    private val pbkdf2Executor = serialExecutor("aes-pbkdf2")

    private fun serialExecutor(name: String): ExecutorService =
        Executors.newSingleThreadExecutor { Thread(it, name).apply { isDaemon = true } }

    override fun invalidate() {
        dataExecutor.shutdown()
        pbkdf2Executor.shutdown()
        super.invalidate()
    }

    // Rejects with the same code and message as iOS (Aes.mm); the specific cause stays attached for native logs.
    // Throwable, not Exception: an OutOfMemoryError on large input must reject, not kill the thread and the app.
    private fun execute(promise: Promise, code: String, executor: ExecutorService = dataExecutor, block: () -> String) {
        executor.execute {
            try {
                promise.resolve(block())
            } catch (e: OutOfMemoryError) {
                // Its own code, so apps don't report a large file as a wrong password.
                promise.reject("out_of_memory", "Not enough memory for an input of this size", e)
            } catch (e: Throwable) {
                promise.reject(code, ERROR_MESSAGES[code] ?: code, e)
            }
        }
    }

    override fun encrypt(data: String, key: String, iv: String, algorithm: String, encoding: String, promise: Promise) =
        execute(promise, "encrypt_fail") { AesCrypto.encrypt(data, key, iv, algorithm, encoding) }

    override fun decrypt(ciphertext: String, key: String, iv: String, algorithm: String, encoding: String, promise: Promise) =
        execute(promise, "decrypt_fail") { AesCrypto.decrypt(ciphertext, key, iv, algorithm, encoding) }

    override fun pbkdf2(
        password: String,
        salt: String,
        saltEncoding: String,
        cost: Double,
        length: Double,
        algorithm: String,
        promise: Promise,
    ) = execute(promise, "keygen_fail", pbkdf2Executor) {
        AesCrypto.pbkdf2(password, salt, saltEncoding, toInt(cost, "cost"), toInt(length, "length"), algorithm)
    }

    override fun hmac256(data: String, encoding: String, key: String, keyEncoding: String, promise: Promise) =
        execute(promise, "hmac_fail") { AesCrypto.hmac(data, encoding, key, keyEncoding, "HmacSHA256") }

    override fun hmac512(data: String, encoding: String, key: String, keyEncoding: String, promise: Promise) =
        execute(promise, "hmac_fail") { AesCrypto.hmac(data, encoding, key, keyEncoding, "HmacSHA512") }

    override fun sha1(text: String, encoding: String, promise: Promise) =
        execute(promise, "sha1_fail") { AesCrypto.digest(text, encoding, "SHA-1") }

    override fun sha256(text: String, encoding: String, promise: Promise) =
        execute(promise, "sha256_fail") { AesCrypto.digest(text, encoding, "SHA-256") }

    override fun sha512(text: String, encoding: String, promise: Promise) =
        execute(promise, "sha512_fail") { AesCrypto.digest(text, encoding, "SHA-512") }

    override fun encryptGcm(data: String, key: String, iv: String, aad: String, encoding: String, promise: Promise) =
        execute(promise, "encrypt_gcm_fail") { AesCrypto.encryptGcm(data, key, iv, aad, encoding) }

    override fun decryptGcm(ciphertext: String, key: String, iv: String, aad: String, encoding: String, promise: Promise) =
        execute(promise, "decrypt_gcm_fail") { AesCrypto.decryptGcm(ciphertext, key, iv, aad, encoding) }

    override fun randomUuid(promise: Promise) =
        execute(promise, "uuid_fail") { AesCrypto.randomUuid() }

    override fun randomKey(length: Double, promise: Promise) =
        execute(promise, "random_fail") { AesCrypto.randomKey(toInt(length, "length")) }

    private fun toInt(value: Double, name: String): Int {
        // Double.toInt() saturates and maps NaN to 0, which would turn invalid input into a valid-looking value.
        require(!value.isNaN() && value == Math.floor(value) && value >= Int.MIN_VALUE && value <= Int.MAX_VALUE) {
            "$name must be an integer, got $value"
        }
        return value.toInt()
    }
}
