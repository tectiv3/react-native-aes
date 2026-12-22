// Jest mock with real crypto (Node), the same validation and the same error codes as the native module:
//   jest.mock('react-native-aes-crypto', () => require('react-native-aes-crypto/jest'))
jest.doMock('./lib/commonjs/NativeAes', () => require('./lib/commonjs/NodeAes'))
module.exports = jest.requireActual('./lib/commonjs/index')
