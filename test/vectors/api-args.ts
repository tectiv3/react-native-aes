// vectors.json holds arguments in the order the native module takes them. The public API takes options objects.
export function toApiArgs(call: string, args: unknown[]): unknown[] {
    switch (call) {
        case 'encrypt':
        case 'decrypt':
            return [...args.slice(0, 4), { encoding: args[4] }]
        case 'encryptGcm':
        case 'decryptGcm':
            return [...args.slice(0, 3), { aad: args[3], encoding: args[4] }]
        case 'pbkdf2':
            return [args[0], args[1], ...args.slice(3), { saltEncoding: args[2] }]
        case 'hmac256':
        case 'hmac512':
            return [args[0], args[2], { encoding: args[1], keyEncoding: args[3] }]
        case 'sha1':
        case 'sha256':
        case 'sha512':
            return [args[0], { encoding: args[1] }]
        default:
            return args
    }
}
