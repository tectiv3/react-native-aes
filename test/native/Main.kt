// Drives android/src/main/java/com/tectiv3/aes/AesCrypto.kt with the line protocol from vectors.py.
package com.tectiv3.aes

import java.util.Base64

private fun str(f: List<String>, i: Int) = String(Base64.getDecoder().decode(f[i].substring(2)), Charsets.UTF_8)

// Mirrors AesModule.toInt.
private fun int(f: List<String>, i: Int): Int {
    val v = f[i].substring(2).toDouble()
    require(!v.isNaN() && v == Math.floor(v) && v >= Int.MIN_VALUE && v <= Int.MAX_VALUE)
    return v.toInt()
}

fun main() {
    generateSequence(::readLine).filter { it.isNotEmpty() }.forEach { line ->
        val f = line.split("\t")
        val r = runCatching {
            when (f[1]) {
                "encrypt" -> AesCrypto.encrypt(str(f, 2), str(f, 3), str(f, 4), str(f, 5), str(f, 6))
                "decrypt" -> AesCrypto.decrypt(str(f, 2), str(f, 3), str(f, 4), str(f, 5), str(f, 6))
                "encryptGcm" -> AesCrypto.encryptGcm(str(f, 2), str(f, 3), str(f, 4), str(f, 5), str(f, 6))
                "decryptGcm" -> AesCrypto.decryptGcm(str(f, 2), str(f, 3), str(f, 4), str(f, 5), str(f, 6))
                "pbkdf2" -> AesCrypto.pbkdf2(str(f, 2), str(f, 3), str(f, 4), int(f, 5), int(f, 6), str(f, 7))
                "hmac256" -> AesCrypto.hmac(str(f, 2), str(f, 3), str(f, 4), str(f, 5), "HmacSHA256")
                "hmac512" -> AesCrypto.hmac(str(f, 2), str(f, 3), str(f, 4), str(f, 5), "HmacSHA512")
                "sha1" -> AesCrypto.digest(str(f, 2), str(f, 3), "SHA-1")
                "sha256" -> AesCrypto.digest(str(f, 2), str(f, 3), "SHA-256")
                "sha512" -> AesCrypto.digest(str(f, 2), str(f, 3), "SHA-512")
                "randomKey" -> AesCrypto.randomKey(int(f, 2))
                "randomUuid" -> AesCrypto.randomUuid()
                else -> error("unknown call ${f[1]}")
            }
        }
        r.fold(
            { println("${f[0]}\tOK\t${Base64.getEncoder().encodeToString(it.toByteArray(Charsets.UTF_8))}") },
            { println("${f[0]}\tERR\t${it.javaClass.simpleName}: ${it.message?.replace('\t', ' ')?.replace('\n', ' ')}") },
        )
    }
}
