#import <RNAesSpec/RNAesSpec.h>

#import "AesCrypt.h"

// Declared here rather than in a public header: the pod's module is imported by AesGcm.swift, and Swift cannot
// import the C++ codegen header that the protocol comes from.
@interface Aes : NSObject <NativeAesSpec>
@end

#include <cmath>

// Doubles from JS are range-checked before conversion because casting NaN or an out-of-range double is undefined.
static BOOL integerInRange(double value, NSInteger min, NSInteger max, NSInteger *out) {
    if (!(value >= (double)min && value <= (double)max) || std::trunc(value) != value) return NO;
    *out = (NSInteger)value;
    return YES;
}

static void settle(NSString *result, NSString *code, NSString *message,
                   RCTPromiseResolveBlock resolve, RCTPromiseRejectBlock reject) {
    if (result == nil) {
        reject(code, message, nil);
    } else {
        resolve(result);
    }
}

// Codes and messages are identical on Android (AesModule.kt); keep them in sync.
@implementation Aes

RCT_EXPORT_MODULE()

+ (BOOL)requiresMainQueueSetup {
    return NO;
}

- (void)encrypt:(NSString *)data key:(NSString *)key iv:(NSString *)iv algorithm:(NSString *)algorithm
       encoding:(NSString *)encoding resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    settle([AesCrypt encrypt:data key:key iv:iv algorithm:algorithm encoding:encoding],
           @"encrypt_fail", @"Encryption failed: invalid key, IV, algorithm, encoding or data", resolve, reject);
}

- (void)decrypt:(NSString *)ciphertext key:(NSString *)key iv:(NSString *)iv algorithm:(NSString *)algorithm
       encoding:(NSString *)encoding resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    settle([AesCrypt decrypt:ciphertext key:key iv:iv algorithm:algorithm encoding:encoding],
           @"decrypt_fail", @"Decryption failed: invalid key, IV, algorithm or encoding, corrupted data, or plaintext is not valid UTF-8",
           resolve, reject);
}

- (void)pbkdf2:(NSString *)password salt:(NSString *)salt saltEncoding:(NSString *)saltEncoding cost:(double)cost
        length:(double)length algorithm:(NSString *)algorithm resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    NSInteger costValue = 0;
    NSInteger lengthValue = 0;
    NSString *result = nil;
    if (integerInRange(cost, 1, NSIntegerMax, &costValue) && integerInRange(length, 1, NSIntegerMax, &lengthValue)) {
        result = [AesCrypt pbkdf2:password salt:salt saltEncoding:saltEncoding cost:costValue length:lengthValue algorithm:algorithm];
    }
    settle(result, @"keygen_fail", @"Key derivation failed: invalid parameters", resolve, reject);
}

- (void)hmac256:(NSString *)data encoding:(NSString *)encoding key:(NSString *)key keyEncoding:(NSString *)keyEncoding
        resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    settle([AesCrypt hmac256:data encoding:encoding key:key keyEncoding:keyEncoding],
           @"hmac_fail", @"HMAC failed: invalid key or text", resolve, reject);
}

- (void)hmac512:(NSString *)data encoding:(NSString *)encoding key:(NSString *)key keyEncoding:(NSString *)keyEncoding
        resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    settle([AesCrypt hmac512:data encoding:encoding key:key keyEncoding:keyEncoding],
           @"hmac_fail", @"HMAC failed: invalid key or text", resolve, reject);
}

- (void)sha1:(NSString *)text encoding:(NSString *)encoding
     resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    settle([AesCrypt sha1:text encoding:encoding], @"sha1_fail", @"Hash failed: invalid text", resolve, reject);
}

- (void)sha256:(NSString *)text encoding:(NSString *)encoding
     resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    settle([AesCrypt sha256:text encoding:encoding], @"sha256_fail", @"Hash failed: invalid text", resolve, reject);
}

- (void)sha512:(NSString *)text encoding:(NSString *)encoding
     resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    settle([AesCrypt sha512:text encoding:encoding], @"sha512_fail", @"Hash failed: invalid text", resolve, reject);
}

- (void)encryptGcm:(NSString *)data key:(NSString *)key iv:(NSString *)iv aad:(NSString *)aad
          encoding:(NSString *)encoding resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    settle([AesCrypt encryptGcm:data key:key iv:iv aad:aad encoding:encoding],
           @"encrypt_gcm_fail", @"GCM encryption failed: invalid key, IV, encoding or data", resolve, reject);
}

- (void)decryptGcm:(NSString *)ciphertext key:(NSString *)key iv:(NSString *)iv aad:(NSString *)aad
          encoding:(NSString *)encoding resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    settle([AesCrypt decryptGcm:ciphertext key:key iv:iv aad:aad encoding:encoding],
           @"decrypt_gcm_fail", @"GCM decryption failed: invalid key, IV or encoding, authentication failed, or plaintext is not valid UTF-8",
           resolve, reject);
}

- (void)randomUuid:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    resolve([AesCrypt randomUuid]);
}

- (void)randomKey:(double)length resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    NSInteger lengthValue = 0;
    NSString *result = integerInRange(length, 1, NSIntegerMax, &lengthValue) ? [AesCrypt randomKey:lengthValue] : nil;
    settle(result, @"random_fail", @"Random key generation failed: invalid length", resolve, reject);
}

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:
    (const facebook::react::ObjCTurboModule::InitParams &)params {
    return std::make_shared<facebook::react::NativeAesSpecJSI>(params);
}

@end
