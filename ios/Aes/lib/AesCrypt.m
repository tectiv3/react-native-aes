//
//  AesCrypt.m
//
//  Created by tectiv3 on 10/02/17.
//  Copyright © 2017 tectiv3. All rights reserved.
//

#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonDigest.h>
#import <CommonCrypto/CommonHMAC.h>
#import <CommonCrypto/CommonKeyDerivation.h>
#import <Security/SecRandom.h>

#if __has_include(<react_native_aes/react_native_aes-Swift.h>)
#import <react_native_aes/react_native_aes-Swift.h>
#else
#import "react_native_aes-Swift.h"
#endif

#import "AesCrypt.h"

// Keep in sync with the limits in src/index.ts.
static const NSInteger kPbkdf2MinBits = 128;
static const NSInteger kPbkdf2MaxBits = 8192;
static const NSInteger kPbkdf2MaxCost = 2147483647;
static const NSInteger kRandomKeyMaxBytes = 1024;
static const NSUInteger kGcmIvBytes = 12;

@implementation AesCrypt

#pragma mark - Encoding

+ (NSString *)toHex:(NSData *)data {
    static const char digits[] = "0123456789abcdef";
    const uint8_t *bytes = data.bytes;
    NSMutableString *hex = [NSMutableString stringWithCapacity:data.length * 2];
    for (NSUInteger i = 0; i < data.length; i++) {
        [hex appendFormat:@"%c%c", digits[bytes[i] >> 4], digits[bytes[i] & 0x0f]];
    }
    return hex;
}

static int hexNibble(unichar c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

+ (nullable NSData *)fromHex:(NSString *)string {
    if (string.length % 2 != 0) return nil;
    NSUInteger count = string.length / 2;
    NSMutableData *data = [NSMutableData dataWithLength:count];
    uint8_t *bytes = data.mutableBytes;
    for (NSUInteger i = 0; i < count; i++) {
        int hi = hexNibble([string characterAtIndex:i * 2]);
        int lo = hexNibble([string characterAtIndex:i * 2 + 1]);
        if (hi < 0 || lo < 0) return nil;
        bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    return data;
}

+ (nullable NSData *)fromBase64:(NSString *)string {
    // Without the length check NSData accepts unpadded input that Android rejects.
    if (string.length % 4 != 0) return nil;
    return [[NSData alloc] initWithBase64EncodedString:string options:0];
}

+ (nullable NSData *)utf8:(NSString *)string {
    // nil for strings with unpaired surrogates, which have no UTF-8 encoding.
    return [string dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO];
}

+ (nullable NSString *)stringFromUtf8:(nullable NSData *)data {
    if (data == nil) return nil;
    // Foundation silently drops a leading UTF-8 BOM; Android keeps it as U+FEFF, so it is decoded separately here.
    static const uint8_t bom[] = {0xef, 0xbb, 0xbf};
    BOOL hasBom = data.length >= sizeof(bom) && memcmp(data.bytes, bom, sizeof(bom)) == 0;
    NSUInteger offset = hasBom ? sizeof(bom) : 0;
    NSString *string = [[NSString alloc] initWithBytes:(const uint8_t *)data.bytes + offset
                                                length:data.length - offset
                                              encoding:NSUTF8StringEncoding];
    if (string == nil || !hasBom) return string;
    return [@"﻿" stringByAppendingString:string];
}

// Salts, HMAC keys, HMAC data and hash input are UTF-8 text, hex or base64.
+ (nullable NSData *)bytesFrom:(NSString *)string encoding:(NSString *)encoding {
    if ([encoding isEqualToString:@"utf8"]) return [self utf8:string];
    if ([encoding isEqualToString:@"hex"]) return [self fromHex:string];
    if ([encoding isEqualToString:@"base64"]) return [self fromBase64:string];
    return nil;
}

// Plaintext is UTF-8 text or base64 of binary data, selected by the "encoding" argument.
+ (nullable NSData *)plaintextFrom:(NSString *)string encoding:(NSString *)encoding {
    if ([encoding isEqualToString:@"utf8"]) return [self utf8:string];
    if ([encoding isEqualToString:@"base64"]) return [self fromBase64:string];
    return nil;
}

+ (nullable NSString *)plaintextTo:(nullable NSData *)data encoding:(NSString *)encoding {
    if (data == nil) return nil;
    if ([encoding isEqualToString:@"utf8"]) return [self stringFromUtf8:data];
    if ([encoding isEqualToString:@"base64"]) return [data base64EncodedStringWithOptions:0];
    return nil;
}

#pragma mark - AES-CBC / AES-CTR

+ (size_t)keyLengthForAlgorithm:(NSString *)algorithm isCtr:(BOOL *)isCtr {
    static NSDictionary<NSString *, NSNumber *> *keyLengths;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        keyLengths = @{
            @"aes-128-cbc": @(kCCKeySizeAES128),
            @"aes-192-cbc": @(kCCKeySizeAES192),
            @"aes-256-cbc": @(kCCKeySizeAES256),
            @"aes-128-ctr": @(kCCKeySizeAES128),
            @"aes-192-ctr": @(kCCKeySizeAES192),
            @"aes-256-ctr": @(kCCKeySizeAES256),
        };
    });
    NSNumber *length = keyLengths[algorithm];
    *isCtr = [algorithm hasSuffix:@"-ctr"];
    return length.unsignedIntegerValue;
}

+ (nullable NSData *)aesCbc:(CCOperation)operation data:(NSData *)data key:(NSData *)key iv:(NSData *)iv {
    // CCCrypt "decrypts" empty input to empty output; padded CBC ciphertext is always at least one block.
    if (operation == kCCDecrypt && (data.length == 0 || data.length % kCCBlockSizeAES128 != 0)) return nil;
    size_t moved = 0;
    NSMutableData *buffer = [NSMutableData dataWithLength:data.length + kCCBlockSizeAES128];
    CCCryptorStatus status = CCCrypt(operation, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                     key.bytes, key.length, iv.bytes,
                                     data.bytes, data.length,
                                     buffer.mutableBytes, buffer.length, &moved);
    if (status != kCCSuccess) return nil;
    buffer.length = moved;
    return buffer;
}

// CommonCrypto's kCCModeCTR wraps the low 64 bits of the counter without carrying into the high 64 bits, so the counter
// blocks are built here with a full 128-bit big-endian increment to match Android, OpenSSL and WebCrypto.
+ (nullable NSData *)aesCtr:(NSData *)data key:(NSData *)key iv:(NSData *)iv {
    if (data.length == 0) return [NSData data];

    size_t blocks = (data.length + kCCBlockSizeAES128 - 1) / kCCBlockSizeAES128;
    NSMutableData *counters = [NSMutableData dataWithLength:blocks * kCCBlockSizeAES128];
    uint8_t counter[kCCBlockSizeAES128];
    memcpy(counter, iv.bytes, kCCBlockSizeAES128);
    uint8_t *out = counters.mutableBytes;
    for (size_t i = 0; i < blocks; i++) {
        memcpy(out + i * kCCBlockSizeAES128, counter, kCCBlockSizeAES128);
        for (int j = kCCBlockSizeAES128 - 1; j >= 0 && ++counter[j] == 0; j--) {
        }
    }

    NSMutableData *keystream = [NSMutableData dataWithLength:counters.length];
    size_t moved = 0;
    CCCryptorStatus status = CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode,
                                     key.bytes, key.length, NULL,
                                     counters.bytes, counters.length,
                                     keystream.mutableBytes, keystream.length, &moved);
    if (status != kCCSuccess || moved != keystream.length) return nil;

    NSMutableData *result = [NSMutableData dataWithLength:data.length];
    const uint8_t *input = data.bytes;
    const uint8_t *stream = keystream.bytes;
    uint8_t *output = result.mutableBytes;
    for (NSUInteger i = 0; i < data.length; i++) {
        output[i] = input[i] ^ stream[i];
    }
    return result;
}

+ (nullable NSData *)aes:(CCOperation)operation data:(NSData *)data key:(NSString *)key iv:(NSString *)iv algorithm:(NSString *)algorithm {
    BOOL isCtr = NO;
    size_t keyLength = [self keyLengthForAlgorithm:algorithm isCtr:&isCtr];
    NSData *keyData = [self fromHex:key];
    NSData *ivData = [self fromHex:iv];
    if (keyLength == 0 || keyData.length != keyLength || ivData.length != kCCBlockSizeAES128) return nil;
    return isCtr ? [self aesCtr:data key:keyData iv:ivData] : [self aesCbc:operation data:data key:keyData iv:ivData];
}

+ (nullable NSString *)encrypt:(NSString *)clearText key:(NSString *)key iv:(NSString *)iv algorithm:(NSString *)algorithm encoding:(NSString *)encoding {
    NSData *plain = [self plaintextFrom:clearText encoding:encoding];
    if (plain == nil) return nil;
    return [[self aes:kCCEncrypt data:plain key:key iv:iv algorithm:algorithm] base64EncodedStringWithOptions:0];
}

+ (nullable NSString *)decrypt:(NSString *)cipherText key:(NSString *)key iv:(NSString *)iv algorithm:(NSString *)algorithm encoding:(NSString *)encoding {
    NSData *cipher = [self fromBase64:cipherText];
    if (cipher == nil) return nil;
    return [self plaintextTo:[self aes:kCCDecrypt data:cipher key:key iv:iv algorithm:algorithm] encoding:encoding];
}

#pragma mark - AES-GCM

+ (BOOL)isGcmKey:(NSData *)key iv:(NSData *)iv {
    return (key.length == kCCKeySizeAES128 || key.length == kCCKeySizeAES192 || key.length == kCCKeySizeAES256) &&
           iv.length == kGcmIvBytes;
}

+ (nullable NSString *)encryptGcm:(NSString *)clearText key:(NSString *)key iv:(NSString *)iv aad:(NSString *)aad encoding:(NSString *)encoding {
    NSData *keyData = [self fromHex:key];
    NSData *ivData = [self fromHex:iv];
    NSData *aadData = [self utf8:aad];
    NSData *plain = [self plaintextFrom:clearText encoding:encoding];
    if (plain == nil || aadData == nil || ![self isGcmKey:keyData iv:ivData]) return nil;
    return [[AesGcm sealPlaintext:plain key:keyData iv:ivData aad:aadData] base64EncodedStringWithOptions:0];
}

+ (nullable NSString *)decryptGcm:(NSString *)cipherText key:(NSString *)key iv:(NSString *)iv aad:(NSString *)aad encoding:(NSString *)encoding {
    NSData *keyData = [self fromHex:key];
    NSData *ivData = [self fromHex:iv];
    NSData *aadData = [self utf8:aad];
    NSData *combined = [self fromBase64:cipherText];
    if (combined == nil || aadData == nil || ![self isGcmKey:keyData iv:ivData]) return nil;
    return [self plaintextTo:[AesGcm openCombined:combined key:keyData iv:ivData aad:aadData] encoding:encoding];
}

#pragma mark - PBKDF2, HMAC, digests

+ (nullable NSString *)pbkdf2:(NSString *)password salt:(NSString *)salt saltEncoding:(NSString *)saltEncoding cost:(NSInteger)cost length:(NSInteger)length algorithm:(NSString *)algorithm {
    if (length < kPbkdf2MinBits || length > kPbkdf2MaxBits || length % 8 != 0) return nil;
    if (cost < 1 || cost > kPbkdf2MaxCost) return nil;

    CCPseudoRandomAlgorithm prf;
    if ([algorithm isEqualToString:@"sha1"]) {
        prf = kCCPRFHmacAlgSHA1;
    } else if ([algorithm isEqualToString:@"sha256"]) {
        prf = kCCPRFHmacAlgSHA256;
    } else if ([algorithm isEqualToString:@"sha512"]) {
        prf = kCCPRFHmacAlgSHA512;
    } else {
        return nil;
    }

    NSData *passwordData = [self utf8:password];
    NSData *saltData = [self bytesFrom:salt encoding:saltEncoding];
    if (passwordData == nil || saltData == nil) return nil;

    NSMutableData *derived = [NSMutableData dataWithLength:(NSUInteger)length / 8];
    // An empty NSData may have NULL bytes, which CCKeyDerivationPBKDF rejects even with a zero length.
    const char *passwordBytes = passwordData.length > 0 ? passwordData.bytes : "";
    const uint8_t *saltBytes = saltData.length > 0 ? saltData.bytes : (const uint8_t *)"";
    int status = CCKeyDerivationPBKDF(kCCPBKDF2,
                                      passwordBytes, passwordData.length,
                                      saltBytes, saltData.length,
                                      prf, (unsigned int)cost,
                                      derived.mutableBytes, derived.length);
    if (status != kCCSuccess) return nil;
    return [self toHex:derived];
}

+ (nullable NSString *)hmac:(CCHmacAlgorithm)algorithm
                       length:(size_t)digestLength
                        input:(NSString *)input
                     encoding:(NSString *)encoding
                          key:(NSString *)key
                  keyEncoding:(NSString *)keyEncoding {
    NSData *keyData = [self bytesFrom:key encoding:keyEncoding];
    NSData *inputData = [self bytesFrom:input encoding:encoding];
    if (keyData.length == 0 || inputData == nil) return nil;
    NSMutableData *digest = [NSMutableData dataWithLength:digestLength];
    CCHmac(algorithm, keyData.bytes, keyData.length, inputData.bytes, inputData.length, digest.mutableBytes);
    return [self toHex:digest];
}

+ (nullable NSString *)hmac256:(NSString *)input encoding:(NSString *)encoding key:(NSString *)key keyEncoding:(NSString *)keyEncoding {
    return [self hmac:kCCHmacAlgSHA256 length:CC_SHA256_DIGEST_LENGTH input:input encoding:encoding key:key keyEncoding:keyEncoding];
}

+ (nullable NSString *)hmac512:(NSString *)input encoding:(NSString *)encoding key:(NSString *)key keyEncoding:(NSString *)keyEncoding {
    return [self hmac:kCCHmacAlgSHA512 length:CC_SHA512_DIGEST_LENGTH input:input encoding:encoding key:key keyEncoding:keyEncoding];
}

+ (nullable NSString *)sha1:(NSString *)input encoding:(NSString *)encoding {
    NSData *inputData = [self bytesFrom:input encoding:encoding];
    if (inputData == nil) return nil;
    NSMutableData *digest = [NSMutableData dataWithLength:CC_SHA1_DIGEST_LENGTH];
    CC_SHA1(inputData.bytes, (CC_LONG)inputData.length, digest.mutableBytes);
    return [self toHex:digest];
}

+ (nullable NSString *)sha256:(NSString *)input encoding:(NSString *)encoding {
    NSData *inputData = [self bytesFrom:input encoding:encoding];
    if (inputData == nil) return nil;
    NSMutableData *digest = [NSMutableData dataWithLength:CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(inputData.bytes, (CC_LONG)inputData.length, digest.mutableBytes);
    return [self toHex:digest];
}

+ (nullable NSString *)sha512:(NSString *)input encoding:(NSString *)encoding {
    NSData *inputData = [self bytesFrom:input encoding:encoding];
    if (inputData == nil) return nil;
    NSMutableData *digest = [NSMutableData dataWithLength:CC_SHA512_DIGEST_LENGTH];
    CC_SHA512(inputData.bytes, (CC_LONG)inputData.length, digest.mutableBytes);
    return [self toHex:digest];
}

#pragma mark - Random

+ (NSString *)randomUuid {
    return [NSUUID UUID].UUIDString.lowercaseString;
}

+ (nullable NSString *)randomKey:(NSInteger)length {
    if (length < 1 || length > kRandomKeyMaxBytes) return nil;
    NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)length];
    if (SecRandomCopyBytes(kSecRandomDefault, (size_t)length, data.mutableBytes) != errSecSuccess) return nil;
    return [self toHex:data];
}

@end
