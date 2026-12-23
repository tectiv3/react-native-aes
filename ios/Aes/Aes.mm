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

typedef NSString *_Nullable (^AesWork)(void);

static void run(dispatch_queue_t queue, NSString *code, NSString *message,
                RCTPromiseResolveBlock resolve, RCTPromiseRejectBlock reject, AesWork work) {
    dispatch_async(queue, ^{
        NSString *result = work();
        if (result == nil) {
            reject(code, message, nil);
        } else {
            resolve(result);
        }
    });
}

// Codes and messages are identical on Android (AesModule.kt); keep them in sync.
@implementation Aes {
    // Serial, so results arrive in call order. PBKDF2 can run for seconds and must not hold up other calls. Without
    // these, calls would run on the queue React Native shares between modules.
    dispatch_queue_t _dataQueue;
    dispatch_queue_t _pbkdf2Queue;
}

- (instancetype)init {
    if (self = [super init]) {
        // The autorelease pool frees each call's buffers when it ends (#67).
        _dataQueue = dispatch_queue_create("com.tectiv3.aes.data", DISPATCH_QUEUE_SERIAL_WITH_AUTORELEASE_POOL);
        _pbkdf2Queue = dispatch_queue_create("com.tectiv3.aes.pbkdf2", DISPATCH_QUEUE_SERIAL_WITH_AUTORELEASE_POOL);
    }
    return self;
}

RCT_EXPORT_MODULE()

+ (BOOL)requiresMainQueueSetup {
    return NO;
}

- (void)encrypt:(NSString *)data key:(NSString *)key iv:(NSString *)iv algorithm:(NSString *)algorithm
       encoding:(NSString *)encoding resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    run(_dataQueue, @"encrypt_fail", @"Encryption failed: invalid key, IV, algorithm, encoding or data", resolve, reject, ^{
        return [AesCrypt encrypt:data key:key iv:iv algorithm:algorithm encoding:encoding];
    });
}

- (void)decrypt:(NSString *)ciphertext key:(NSString *)key iv:(NSString *)iv algorithm:(NSString *)algorithm
       encoding:(NSString *)encoding resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    run(_dataQueue, @"decrypt_fail", @"Decryption failed: invalid key, IV, algorithm or encoding, corrupted data, or plaintext is not valid UTF-8", resolve, reject, ^{
        return [AesCrypt decrypt:ciphertext key:key iv:iv algorithm:algorithm encoding:encoding];
    });
}

- (void)pbkdf2:(NSString *)password salt:(NSString *)salt saltEncoding:(NSString *)saltEncoding cost:(double)cost
        length:(double)length algorithm:(NSString *)algorithm resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    run(_pbkdf2Queue, @"keygen_fail", @"Key derivation failed: invalid parameters", resolve, reject, ^NSString *{
        NSInteger costValue = 0, lengthValue = 0;
        if (!integerInRange(cost, 1, NSIntegerMax, &costValue) || !integerInRange(length, 1, NSIntegerMax, &lengthValue)) return nil;
        return [AesCrypt pbkdf2:password salt:salt saltEncoding:saltEncoding cost:costValue length:lengthValue algorithm:algorithm];
    });
}

- (void)hmac256:(NSString *)data encoding:(NSString *)encoding key:(NSString *)key keyEncoding:(NSString *)keyEncoding
        resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    run(_dataQueue, @"hmac_fail", @"HMAC failed: invalid key or text", resolve, reject, ^{
        return [AesCrypt hmac256:data encoding:encoding key:key keyEncoding:keyEncoding];
    });
}

- (void)hmac512:(NSString *)data encoding:(NSString *)encoding key:(NSString *)key keyEncoding:(NSString *)keyEncoding
        resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    run(_dataQueue, @"hmac_fail", @"HMAC failed: invalid key or text", resolve, reject, ^{
        return [AesCrypt hmac512:data encoding:encoding key:key keyEncoding:keyEncoding];
    });
}

- (void)sha1:(NSString *)text encoding:(NSString *)encoding
     resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    run(_dataQueue, @"sha1_fail", @"Hash failed: invalid text", resolve, reject, ^{
        return [AesCrypt sha1:text encoding:encoding];
    });
}

- (void)sha256:(NSString *)text encoding:(NSString *)encoding
     resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    run(_dataQueue, @"sha256_fail", @"Hash failed: invalid text", resolve, reject, ^{
        return [AesCrypt sha256:text encoding:encoding];
    });
}

- (void)sha512:(NSString *)text encoding:(NSString *)encoding
     resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    run(_dataQueue, @"sha512_fail", @"Hash failed: invalid text", resolve, reject, ^{
        return [AesCrypt sha512:text encoding:encoding];
    });
}

- (void)encryptGcm:(NSString *)data key:(NSString *)key iv:(NSString *)iv aad:(NSString *)aad
          encoding:(NSString *)encoding resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    run(_dataQueue, @"encrypt_gcm_fail", @"GCM encryption failed: invalid key, IV, encoding or data", resolve, reject, ^{
        return [AesCrypt encryptGcm:data key:key iv:iv aad:aad encoding:encoding];
    });
}

- (void)decryptGcm:(NSString *)ciphertext key:(NSString *)key iv:(NSString *)iv aad:(NSString *)aad
          encoding:(NSString *)encoding resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    run(_dataQueue, @"decrypt_gcm_fail", @"GCM decryption failed: invalid key, IV or encoding, authentication failed, or plaintext is not valid UTF-8", resolve, reject, ^{
        return [AesCrypt decryptGcm:ciphertext key:key iv:iv aad:aad encoding:encoding];
    });
}

- (void)randomUuid:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    dispatch_async(_dataQueue, ^{
        resolve([AesCrypt randomUuid]);
    });
}

- (void)randomKey:(double)length resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
    run(_dataQueue, @"random_fail", @"Random key generation failed: invalid length", resolve, reject, ^NSString *{
        NSInteger lengthValue = 0;
        if (!integerInRange(length, 1, NSIntegerMax, &lengthValue)) return nil;
        return [AesCrypt randomKey:lengthValue];
    });
}

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:
    (const facebook::react::ObjCTurboModule::InitParams &)params {
    return std::make_shared<facebook::react::NativeAesSpecJSI>(params);
}

@end
