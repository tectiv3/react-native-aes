// Drives ios/Aes/lib/AesCrypt.m with the line protocol from vectors.py.
#import <Foundation/Foundation.h>
#include <math.h>
#import "AesCrypt.h"

static NSString *arg(NSArray<NSString *> *f, NSUInteger i) {
    NSData *d = [[NSData alloc] initWithBase64EncodedString:[f[i] substringFromIndex:2] options:0];
    return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
}

// Mirrors integerInRange in Aes.mm.
static BOOL num(NSArray<NSString *> *f, NSUInteger i, NSInteger *out) {
    double v = [[f[i] substringFromIndex:2] doubleValue];
    if (!(v >= 1 && v <= (double)NSIntegerMax) || trunc(v) != v) return NO;
    *out = (NSInteger)v;
    return YES;
}

int main(void) {
    @autoreleasepool {
        NSData *input = [[NSFileHandle fileHandleWithStandardInput] readDataToEndOfFile];
        NSString *text = [[NSString alloc] initWithData:input encoding:NSUTF8StringEncoding];
        for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
            if (line.length == 0) continue;
            NSArray<NSString *> *f = [line componentsSeparatedByString:@"\t"];
            NSString *call = f[1];
            NSString *r = nil;
            NSInteger a = 0, b = 0;
            if ([call isEqualToString:@"encrypt"]) r = [AesCrypt encrypt:arg(f, 2) key:arg(f, 3) iv:arg(f, 4) algorithm:arg(f, 5) encoding:arg(f, 6)];
            else if ([call isEqualToString:@"decrypt"]) r = [AesCrypt decrypt:arg(f, 2) key:arg(f, 3) iv:arg(f, 4) algorithm:arg(f, 5) encoding:arg(f, 6)];
            else if ([call isEqualToString:@"encryptGcm"]) r = [AesCrypt encryptGcm:arg(f, 2) key:arg(f, 3) iv:arg(f, 4) aad:arg(f, 5) encoding:arg(f, 6)];
            else if ([call isEqualToString:@"decryptGcm"]) r = [AesCrypt decryptGcm:arg(f, 2) key:arg(f, 3) iv:arg(f, 4) aad:arg(f, 5) encoding:arg(f, 6)];
            else if ([call isEqualToString:@"pbkdf2"]) r = num(f, 5, &a) && num(f, 6, &b) ? [AesCrypt pbkdf2:arg(f, 2) salt:arg(f, 3) saltEncoding:arg(f, 4) cost:a length:b algorithm:arg(f, 7)] : nil;
            else if ([call isEqualToString:@"hmac256"]) r = [AesCrypt hmac256:arg(f, 2) encoding:arg(f, 3) key:arg(f, 4) keyEncoding:arg(f, 5)];
            else if ([call isEqualToString:@"hmac512"]) r = [AesCrypt hmac512:arg(f, 2) encoding:arg(f, 3) key:arg(f, 4) keyEncoding:arg(f, 5)];
            else if ([call isEqualToString:@"sha1"]) r = [AesCrypt sha1:arg(f, 2) encoding:arg(f, 3)];
            else if ([call isEqualToString:@"sha256"]) r = [AesCrypt sha256:arg(f, 2) encoding:arg(f, 3)];
            else if ([call isEqualToString:@"sha512"]) r = [AesCrypt sha512:arg(f, 2) encoding:arg(f, 3)];
            else if ([call isEqualToString:@"randomKey"]) r = num(f, 2, &a) ? [AesCrypt randomKey:a] : nil;
            else if ([call isEqualToString:@"randomUuid"]) r = [AesCrypt randomUuid];
            if (r == nil) {
                printf("%s\tERR\tnil\n", f[0].UTF8String);
            } else {
                NSString *enc = [[r dataUsingEncoding:NSUTF8StringEncoding] base64EncodedStringWithOptions:0];
                printf("%s\tOK\t%s\n", f[0].UTF8String, enc.UTF8String);
            }
        }
    }
    return 0;
}
