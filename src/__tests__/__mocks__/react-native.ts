import NodeAes from '../../NodeAes'

// Spies over the Node implementation, so tests see real results and can check what reached the native layer.
const Aes = Object.fromEntries(
    Object.entries(NodeAes).map(([name, fn]) => [
        name,
        jest.fn(fn as (...args: unknown[]) => unknown),
    ])
) as unknown as { [K in keyof typeof NodeAes]: jest.Mock }

export const TurboModuleRegistry = {
    get: jest.fn((name: string) => (name === 'Aes' ? Aes : null)),
}

export const NativeModules = { Aes }
