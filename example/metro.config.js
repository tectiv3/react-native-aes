const path = require('path');
const { getDefaultConfig, mergeConfig } = require('@react-native/metro-config');
const pkg = require('../package.json');

const root = path.resolve(__dirname, '..');
const escape = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// The library's own dev dependencies (react, react-native) must not be bundled next to the example's copies, so
// they are blocked at the root and resolved through nodeModulesPaths instead.
const singletons = ['react', 'react-native', '@react-native/assets-registry'];

/** @type {import('@react-native/metro-config').MetroConfig} */
const config = {
  watchFolders: [root],
  resolver: {
    blockList: singletons.map(
      m => new RegExp(`^${escape(path.join(root, 'node_modules', m))}\\/.*$`),
    ),
    // Library source under ../src resolves anything it imports (e.g. @babel/runtime) from the example.
    nodeModulesPaths: [path.join(__dirname, 'node_modules')],
    // Use the TypeScript source so edits show up without running bob.
    resolveRequest: (context, moduleName, platform) =>
      context.resolveRequest(
        context,
        moduleName === pkg.name ? path.join(root, pkg.source) : moduleName,
        platform,
      ),
  },
};

module.exports = mergeConfig(getDefaultConfig(__dirname), config);
