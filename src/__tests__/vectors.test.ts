import * as Api from '../index'
import NodeAes from '../NodeAes'
import { toApiArgs } from '../../test/vectors/api-args'
import vectors from '../../test/vectors/vectors.json'

// The same checks the example app runs on iOS and Android and test/native runs against the native crypto code:
// once through the validated JS API, once against the Node implementation that backs the jest mock.

type Check = {
    name: string
    call: string
    args: unknown[]
    expect: { resolve?: string; reject?: true; match?: string }
    nativeError?: { code: string; message: string }
}
type Target = Record<string, (...args: unknown[]) => Promise<unknown>>

const checks = (vectors as { checks: Check[] }).checks

async function outcome(target: Target, call: string, args: unknown[]) {
    try {
        return { value: await target[call]!(...args) }
    } catch (error) {
        return { error: error as Error & { code?: string } }
    }
}

function verify(check: Check, result: Awaited<ReturnType<typeof outcome>>) {
    if (check.expect.reject) {
        expect(result.error).toBeDefined()
    } else if (check.expect.match) {
        expect(result.value).toMatch(new RegExp(check.expect.match))
    } else {
        expect(result).toEqual({ value: check.expect.resolve })
    }
}

describe.each([
    ['JS API', Api as unknown as Target],
    ['jest mock native layer', NodeAes as unknown as Target],
])('%s', (label, target) => {
    it.each(checks.map(c => [c.name, c] as const))('%s', async (_, check) => {
        const args = label === 'JS API' ? toApiArgs(check.call, check.args) : check.args
        const result = await outcome(target, check.call, args)
        verify(check, result)
        if (label !== 'JS API' && check.nativeError) {
            expect({ code: result.error?.code, message: result.error?.message }).toEqual(
                check.nativeError
            )
        }
    })
})
