//
//  AesCrypt.h
//
//  Created by tectiv3 on 10/02/17.
//  Copyright © 2017 tectiv3. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Every method returns nil on invalid input or failure; none of them return a partial or empty result in that case.
@interface AesCrypt : NSObject
+ (nullable NSString *)encrypt:(NSString *)clearText key:(NSString *)key iv:(NSString *)iv algorithm:(NSString *)algorithm encoding:(NSString *)encoding;
+ (nullable NSString *)decrypt:(NSString *)cipherText key:(NSString *)key iv:(NSString *)iv algorithm:(NSString *)algorithm encoding:(NSString *)encoding;
+ (nullable NSString *)pbkdf2:(NSString *)password salt:(NSString *)salt saltEncoding:(NSString *)saltEncoding cost:(NSInteger)cost length:(NSInteger)length algorithm:(NSString *)algorithm;
+ (nullable NSString *)hmac256:(NSString *)input encoding:(NSString *)encoding key:(NSString *)key keyEncoding:(NSString *)keyEncoding;
+ (nullable NSString *)hmac512:(NSString *)input encoding:(NSString *)encoding key:(NSString *)key keyEncoding:(NSString *)keyEncoding;
+ (nullable NSString *)sha1:(NSString *)input encoding:(NSString *)encoding;
+ (nullable NSString *)sha256:(NSString *)input encoding:(NSString *)encoding;
+ (nullable NSString *)sha512:(NSString *)input encoding:(NSString *)encoding;
+ (nullable NSString *)encryptGcm:(NSString *)clearText key:(NSString *)key iv:(NSString *)iv aad:(NSString *)aad encoding:(NSString *)encoding;
+ (nullable NSString *)decryptGcm:(NSString *)cipherText key:(NSString *)key iv:(NSString *)iv aad:(NSString *)aad encoding:(NSString *)encoding;
+ (NSString *)randomUuid;
+ (nullable NSString *)randomKey:(NSInteger)length;
@end

NS_ASSUME_NONNULL_END
