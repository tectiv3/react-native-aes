// vectors.json holds arguments in the order the native module takes them. The public API takes options objects.
export function toApiArgs(call: string, args: unknown[]): unknown[] {
    switch (call) {
        case 'encrypt':
        case 'decrypt':
            return [...args.slice(0, 4), { encoding: args[4] }]
        case 'encryptGcm':
        case 'decryptGcm':
            return [...args.slice(0, 3), { aad: args[3], encoding: args[4] }]
        default:
            return args
    }
}
