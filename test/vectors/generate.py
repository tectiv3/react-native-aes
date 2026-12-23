"""Reference results for the native crypto code. Every check expects the same result on iOS and Android.
"(#NN)" in a check name is the GitHub issue it guards against.

Regenerate: uv run --with cryptography python -I test/vectors/generate.py > test/vectors/vectors.json
"""

import base64
import hashlib
import hmac
import json
import sys

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def hx(n, start=0):
    return bytes((start + i) & 0xFF for i in range(n)).hex()


K16, K24, K32 = hx(16), hx(24), hx(32)
KEYS = {128: K16, 192: K24, 256: K32}
IV = hx(16, 0x40)
GIV = hx(12, 0x80)
MSG = "The quick brown fox jumps over the lazy dog 0123456789 é中🙂"
BOM_MSG = "﻿hello"

b64 = lambda b: base64.b64encode(b).decode()
ok = lambda v: {"resolve": v}
REJECT = {"reject": True}


def cbc_raw(key_hex, iv_hex, raw, decrypt=False):
    c = Cipher(algorithms.AES(bytes.fromhex(key_hex)), modes.CBC(bytes.fromhex(iv_hex)))
    if decrypt:
        d = c.decryptor()
        return d.update(raw) + d.finalize()
    p = padding.PKCS7(128).padder()
    e = c.encryptor()
    return e.update(p.update(raw) + p.finalize()) + e.finalize()


def ctr_raw(key_hex, iv_hex, raw):
    e = Cipher(algorithms.AES(bytes.fromhex(key_hex)), modes.CTR(bytes.fromhex(iv_hex))).encryptor()
    return e.update(raw) + e.finalize()


def gcm(key_hex, iv_hex, pt, aad):
    return AESGCM(bytes.fromhex(key_hex)).encrypt(bytes.fromhex(iv_hex), pt.encode(), aad.encode() or None)


checks = []
PLAINTEXT_CALLS = ("encrypt", "decrypt", "encryptGcm", "decryptGcm")


def add(group, name, call, args, expect):
    if call in PLAINTEXT_CALLS and len(args) == 4:
        args = [*args, "utf8"]
    if call == "pbkdf2" and len(args) == 5:
        args = [*args[:2], "utf8", *args[2:]]
    if call in ("hmac256", "hmac512") and len(args) == 2:
        args = [args[0], "utf8", args[1], "hex"]
    if call in ("sha1", "sha256", "sha512") and len(args) == 1:
        args = [args[0], "utf8"]
    checks.append({"group": group, "name": name, "call": call, "args": args, "expect": expect})


# --- AES-CBC / AES-CTR
for bits, key in KEYS.items():
    for mode, fn in (("cbc", cbc_raw), ("ctr", ctr_raw)):
        alg = f"aes-{bits}-{mode}"
        ct = b64(fn(key, IV, MSG.encode()))
        add("aes", f"encrypt {alg} (#16 #25)", "encrypt", [MSG, key, IV, alg], ok(ct))
        add("aes", f"decrypt {alg} (#20 #36)", "decrypt", [ct, key, IV, alg], ok(MSG))

long_msg = "x" * 40
carry_iv = "00" * 8 + "ff" * 8
add("aes", "ctr 128-bit counter carry", "encrypt", [long_msg, K32, carry_iv, "aes-256-ctr"],
    ok(b64(ctr_raw(K32, carry_iv, long_msg.encode()))))
add("aes", "ctr counter wraps at 2^128", "encrypt", [long_msg, K32, "ff" * 16, "aes-256-ctr"],
    ok(b64(ctr_raw(K32, "ff" * 16, long_msg.encode()))))
add("aes", "cbc empty plaintext", "encrypt", ["", K32, IV, "aes-256-cbc"], ok(b64(cbc_raw(K32, IV, b""))))
add("aes", "ctr empty plaintext", "encrypt", ["", K32, IV, "aes-256-ctr"], ok(""))
add("aes", "ctr decrypt empty", "decrypt", ["", K32, IV, "aes-256-ctr"], ok(""))
add("aes", "cbc decrypt empty -> reject", "decrypt", ["", K32, IV, "aes-256-cbc"], REJECT)
add("aes", "leading BOM kept", "decrypt", [b64(cbc_raw(K32, IV, BOM_MSG.encode())), K32, IV, "aes-256-cbc"], ok(BOM_MSG))
add("aes", "plaintext not UTF-8 -> reject (#65)", "decrypt", [b64(cbc_raw(K32, IV, b"\xc3\x28")), K32, IV, "aes-256-cbc"], REJECT)


def bad_padding_key():
    ct = cbc_raw(K32, IV, MSG.encode())
    for i in range(1, 256):
        k = hx(32, i)
        pt = cbc_raw(k, IV, ct, decrypt=True)
        try:
            u = padding.PKCS7(128).unpadder()
            u.update(pt) + u.finalize()
        except ValueError:
            return b64(ct), k
    sys.exit("no wrong key with invalid padding found")


ct, wrong = bad_padding_key()
add("aes", "cbc wrong key -> reject", "decrypt", [ct, wrong, IV, "aes-256-cbc"], REJECT)

# --- AES-GCM
for bits, key in KEYS.items():
    ct = b64(gcm(key, GIV, MSG, "header"))
    add("gcm", f"encryptGcm {bits} aad", "encryptGcm", [MSG, key, GIV, "header"], ok(ct))
    add("gcm", f"decryptGcm {bits} aad", "decryptGcm", [ct, key, GIV, "header"], ok(MSG))
ct = b64(gcm(K32, GIV, MSG, ""))
add("gcm", "encryptGcm no aad", "encryptGcm", [MSG, K32, GIV, ""], ok(ct))
add("gcm", "decryptGcm no aad", "decryptGcm", [ct, K32, GIV, ""], ok(MSG))
add("gcm", "encryptGcm empty plaintext", "encryptGcm", ["", K32, GIV, ""], ok(b64(gcm(K32, GIV, "", ""))))
add("gcm", "decryptGcm empty plaintext", "decryptGcm", [b64(gcm(K32, GIV, "", "")), K32, GIV, ""], ok(""))
raw = bytearray(gcm(K32, GIV, MSG, "header"))
raw[0] ^= 1
add("gcm", "tampered ciphertext -> reject", "decryptGcm", [b64(bytes(raw)), K32, GIV, "header"], REJECT)
raw = bytearray(gcm(K32, GIV, MSG, "header"))
raw[-1] ^= 1
add("gcm", "tampered tag -> reject", "decryptGcm", [b64(bytes(raw)), K32, GIV, "header"], REJECT)
add("gcm", "wrong aad -> reject", "decryptGcm", [b64(gcm(K32, GIV, MSG, "header")), K32, GIV, "other"], REJECT)
add("gcm", "shorter than tag -> reject", "decryptGcm", [b64(b"\0" * 15), K32, GIV, ""], REJECT)
add("gcm", "16-byte IV -> reject", "encryptGcm", [MSG, K32, IV, ""], REJECT)
add("gcm", "20-byte key -> reject", "encryptGcm", [MSG, hx(20), GIV, ""], REJECT)

# --- PBKDF2
for h in ("sha1", "sha256", "sha512"):
    add("pbkdf2", f"pbkdf2 {h} 1000/256 (#41)", "pbkdf2", ["password", "salt", 1000, 256, h],
        ok(hashlib.pbkdf2_hmac(h, b"password", b"salt", 1000, 32).hex()))
add("pbkdf2", "pbkdf2 136 bits", "pbkdf2", ["password", "salt", 2, 136, "sha256"],
    ok(hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 2, 17).hex()))
add("pbkdf2", "pbkdf2 8192 bits multi-block", "pbkdf2", ["password", "salt", 3, 8192, "sha1"],
    ok(hashlib.pbkdf2_hmac("sha1", b"password", b"salt", 3, 1024).hex()))
add("pbkdf2", "pbkdf2 empty password", "pbkdf2", ["", "salt", 10, 256, "sha256"],
    ok(hashlib.pbkdf2_hmac("sha256", b"", b"salt", 10, 32).hex()))
add("pbkdf2", "pbkdf2 unicode", "pbkdf2", ["pässwörd🙂", "sälz", 5, 512, "sha512"],
    ok(hashlib.pbkdf2_hmac("sha512", "pässwörd🙂".encode(), "sälz".encode(), 5, 64).hex()))
add("pbkdf2", "cost 0 -> reject", "pbkdf2", ["password", "salt", 0, 256, "sha256"], REJECT)
add("pbkdf2", "cost 1.5 -> reject", "pbkdf2", ["password", "salt", 1.5, 256, "sha256"], REJECT)
add("pbkdf2", "length 120 -> reject", "pbkdf2", ["password", "salt", 1, 120, "sha256"], REJECT)
add("pbkdf2", "length 130 -> reject", "pbkdf2", ["password", "salt", 1, 130, "sha256"], REJECT)
add("pbkdf2", "length 8200 -> reject", "pbkdf2", ["password", "salt", 1, 8200, "sha256"], REJECT)
SALT = bytes.fromhex("ff00c328") + bytes(range(12))
SALT_KEY = ok(hashlib.pbkdf2_hmac("sha256", b"password", SALT, 1000, 32).hex())
add("pbkdf2", "pbkdf2 empty salt", "pbkdf2", ["password", "", 1000, 256, "sha256"],
    ok(hashlib.pbkdf2_hmac("sha256", b"password", b"", 1000, 32).hex()))
add("pbkdf2", "pbkdf2 binary salt as hex", "pbkdf2", ["password", SALT.hex(), "hex", 1000, 256, "sha256"], SALT_KEY)
add("pbkdf2", "pbkdf2 binary salt as base64", "pbkdf2", ["password", b64(SALT), "base64", 1000, 256, "sha256"], SALT_KEY)
add("pbkdf2", "pbkdf2 odd hex salt -> reject", "pbkdf2", ["password", "abc", "hex", 1, 256, "sha256"], REJECT)
add("pbkdf2", "pbkdf2 unknown salt encoding -> reject", "pbkdf2", ["password", "salt", "latin1", 1, 256, "sha256"], REJECT)
add("pbkdf2", "md5 -> reject", "pbkdf2", ["password", "salt", 1, 256, "md5"], REJECT)

# --- HMAC / digests
for name, h in (("hmac256", "sha256"), ("hmac512", "sha512")):
    add("hash", name, name, [MSG, K32], ok(hmac.new(bytes.fromhex(K32), MSG.encode(), h).hexdigest()))
    add("hash", f"{name} empty data", name, ["", K32], ok(hmac.new(bytes.fromhex(K32), b"", h).hexdigest()))
    add("hash", f"{name} 200-byte key", name, [MSG, hx(200)], ok(hmac.new(bytes.fromhex(hx(200)), MSG.encode(), h).hexdigest()))
    add("hash", f"{name} empty key -> reject", name, [MSG, ""], REJECT)
    add("hash", f"{name} odd key -> reject", name, [MSG, "abc"], REJECT)
for h in ("sha1", "sha256", "sha512"):
    add("hash", f"{h} (#30)", h, [MSG], ok(hashlib.new(h, MSG.encode()).hexdigest()))
    add("hash", f"{h} empty", h, [""], ok(hashlib.new(h, b"").hexdigest()))
RAW = b"\xff\xfe\x00binary"
for name, h in (("hmac256", "sha256"), ("hmac512", "sha512")):
    mac = lambda key, data: ok(hmac.new(key, data, h).hexdigest())
    add("hash", f"{name} text key (#47)", name, [MSG, "utf8", "whsec_abc=", "utf8"], mac(b"whsec_abc=", MSG.encode()))
    add("hash", f"{name} base64 key", name, [MSG, "utf8", b64(RAW), "base64"], mac(RAW, MSG.encode()))
    add("hash", f"{name} binary data as base64", name, [b64(RAW), "base64", K32, "hex"], mac(bytes.fromhex(K32), RAW))
    add("hash", f"{name} binary data as hex", name, [RAW.hex(), "hex", K32, "hex"], mac(bytes.fromhex(K32), RAW))
    add("hash", f"{name} unknown encoding -> reject", name, [MSG, "latin1", K32, "hex"], REJECT)
for h in ("sha1", "sha256", "sha512"):
    add("hash", f"{h} binary as base64", h, [b64(RAW), "base64"], ok(hashlib.new(h, RAW).hexdigest()))
    add("hash", f"{h} unknown encoding -> reject", h, [MSG, "latin1"], REJECT)

# --- Strict input decoding
add("strict", "odd-length key", "encrypt", [MSG, K32[:-1], IV, "aes-256-cbc"], REJECT)
add("strict", "non-hex key (#47)", "encrypt", [MSG, "zz" + K32[2:], IV, "aes-256-cbc"], REJECT)
add("strict", "fullwidth digit in key", "encrypt", [MSG, "０" + K32[1:], IV, "aes-256-cbc"], REJECT)
add("strict", "uppercase hex key ok", "encrypt", [MSG, K32.upper(), IV, "aes-256-cbc"], ok(b64(cbc_raw(K32, IV, MSG.encode()))))
add("strict", "16B key for aes-256-cbc (#101)", "encrypt", [MSG, K16, IV, "aes-256-cbc"], REJECT)
add("strict", "32B key for aes-128-ctr (#61 #63)", "encrypt", [MSG, K32, IV, "aes-128-ctr"], REJECT)
add("strict", "15B IV (#101)", "encrypt", [MSG, K32, hx(15), "aes-256-cbc"], REJECT)
# #70: a hex key and IV passed as hex of their hex text, so twice the length; v3 decrypted to "".
add("strict", "64B key and 32B IV -> reject (#70)", "decrypt", [b64(cbc_raw(K32, IV, MSG.encode())), K32.encode().hex(), IV.encode().hex(), "aes-256-cbc"], REJECT)
add("strict", "uppercase algorithm", "encrypt", [MSG, K32, IV, "AES-256-CBC"], REJECT)
add("strict", "unknown algorithm", "encrypt", [MSG, K32, IV, "aes-256-ecb"], REJECT)
ct = b64(cbc_raw(K32, IV, MSG.encode()))
add("strict", "base64 with newline", "decrypt", [ct[:20] + "\n" + ct[20:], K32, IV, "aes-256-cbc"], REJECT)
add("strict", "base64 without padding", "decrypt", [ct.rstrip("="), K32, IV, "aes-256-cbc"], REJECT)
add("strict", "base64 invalid chars", "decrypt", ["!!!!", K32, IV, "aes-256-cbc"], REJECT)
ct_plus_slash = b64(cbc_raw(K32, IV, b"base64url 6"))
assert "+" in ct_plus_slash and "/" in ct_plus_slash
add("strict", "base64url alphabet", "decrypt",
    [ct_plus_slash.replace("+", "-").replace("/", "_"), K32, IV, "aes-256-cbc"], REJECT)

# --- Binary plaintext as base64 (#65 #77)
JPEG = bytes.fromhex("ffd8ffe000104a46494600010100000100010000ffdb004300") + bytes(range(256))
ct = b64(cbc_raw(K32, IV, JPEG))
add("base64", "encrypt binary cbc (#77)", "encrypt", [b64(JPEG), K32, IV, "aes-256-cbc", "base64"], ok(ct))
add("base64", "decrypt binary cbc (#65)", "decrypt", [ct, K32, IV, "aes-256-cbc", "base64"], ok(b64(JPEG)))
add("base64", "decrypt binary as utf8 -> reject (#65)", "decrypt", [ct, K32, IV, "aes-256-cbc", "utf8"], REJECT)
ct = b64(ctr_raw(K16, IV, JPEG))
add("base64", "encrypt binary ctr (#77)", "encrypt", [b64(JPEG), K16, IV, "aes-128-ctr", "base64"], ok(ct))
add("base64", "decrypt binary ctr (#77)", "decrypt", [ct, K16, IV, "aes-128-ctr", "base64"], ok(b64(JPEG)))
ct = b64(AESGCM(bytes.fromhex(K32)).encrypt(bytes.fromhex(GIV), JPEG, b"header"))
add("base64", "encryptGcm binary", "encryptGcm", [b64(JPEG), K32, GIV, "header", "base64"], ok(ct))
add("base64", "decryptGcm binary", "decryptGcm", [ct, K32, GIV, "header", "base64"], ok(b64(JPEG)))
# #16: the reporter's key, IV and plaintext bytes, and the first block an online AES tool produced.
K16_16, IV_16, PT_16 = "30393837363534333231717765727479", "17996d093d28ddb3ba695a2e6f58562e", bytes.fromhex("31323334353637383930616263646566")
ct16 = cbc_raw(K16_16, IV_16, PT_16)
assert ct16[:16].hex() == "3eb43e37c20aff4c5872cc0d04d81314"
add("base64", "hex plaintext bytes match other tools (#16)", "encrypt", [b64(PT_16), K16_16, IV_16, "aes-128-cbc", "base64"], ok(b64(ct16)))
add("base64", "text decrypted as base64", "decrypt", [b64(cbc_raw(K32, IV, MSG.encode())), K32, IV, "aes-256-cbc", "base64"],
    ok(b64(MSG.encode())))
add("base64", "empty binary", "encrypt", ["", K32, IV, "aes-256-cbc", "base64"], ok(b64(cbc_raw(K32, IV, b""))))
add("base64", "malformed base64 data -> reject", "encrypt", ["AAA", K32, IV, "aes-256-cbc", "base64"], REJECT)
add("base64", "encryptGcm malformed base64 -> reject", "encryptGcm", ["A===", K32, GIV, "", "base64"], REJECT)
add("base64", "unknown encoding -> reject", "encrypt", [MSG, K32, IV, "aes-256-cbc", "hex"], REJECT)
add("base64", "decrypt unknown encoding -> reject", "decrypt", [b64(cbc_raw(K32, IV, MSG.encode())), K32, IV, "aes-256-cbc", "latin1"],
    REJECT)
add("base64", "decryptGcm unknown encoding -> reject", "decryptGcm", [ct, K32, GIV, "header", "utf-8"], REJECT)

# --- Random
add("random", "randomKey(16)", "randomKey", [16], {"match": "^[0-9a-f]{32}$"})
add("random", "randomKey(1024)", "randomKey", [1024], {"match": "^[0-9a-f]{2048}$"})
add("random", "randomKey(0) -> reject", "randomKey", [0], REJECT)
add("random", "randomKey(1025) -> reject", "randomKey", [1025], REJECT)
add("random", "randomKey(1.5) -> reject", "randomKey", [1.5], REJECT)
add("random", "randomUuid lowercase v4", "randomUuid", [], {"match": "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"})

# Rejections from the native module use one fixed code and message per method, identical on iOS (Aes.mm) and
# Android (AesModule.kt); src/__tests__/native-consistency.test.ts checks the two tables against each other.
NATIVE_ERRORS = {
    "encrypt": ("encrypt_fail", "Encryption failed: invalid key, IV, algorithm, encoding or data"),
    "decrypt": ("decrypt_fail", "Decryption failed: invalid key, IV, algorithm or encoding, corrupted data, or plaintext is not valid UTF-8"),
    "pbkdf2": ("keygen_fail", "Key derivation failed: invalid parameters"),
    "hmac256": ("hmac_fail", "HMAC failed: invalid key or text"),
    "hmac512": ("hmac_fail", "HMAC failed: invalid key or text"),
    "sha1": ("sha1_fail", "Hash failed: invalid text"),
    "sha256": ("sha256_fail", "Hash failed: invalid text"),
    "sha512": ("sha512_fail", "Hash failed: invalid text"),
    "encryptGcm": ("encrypt_gcm_fail", "GCM encryption failed: invalid key, IV, encoding or data"),
    "decryptGcm": ("decrypt_gcm_fail", "GCM decryption failed: invalid key, IV or encoding, authentication failed, or plaintext is not valid UTF-8"),
    "randomKey": ("random_fail", "Random key generation failed: invalid length"),
}
for c in checks:
    if "reject" in c["expect"]:
        code, message = NATIVE_ERRORS[c["call"]]
        c["nativeError"] = {"code": code, "message": message}

names = [c["name"] for c in checks]
assert len(names) == len(set(names)), "duplicate check names"
json.dump({"checks": checks}, sys.stdout, indent=1, ensure_ascii=False)
sys.stdout.write("\n")
