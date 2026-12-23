package android.util

// JVM stand-in for the two android.util.Base64 calls AesCrypto makes; flags are ignored (NO_WRAP semantics).
object Base64 {
    const val NO_WRAP = 2
    @JvmStatic fun encode(input: ByteArray, flags: Int): ByteArray = java.util.Base64.getEncoder().encode(input)
    @JvmStatic fun decode(str: String, flags: Int): ByteArray = java.util.Base64.getDecoder().decode(str)
}
