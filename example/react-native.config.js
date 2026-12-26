const path = require('path');
const pkg = require('../package.json');

// Autolink the library from the repository root instead of from node_modules.
module.exports = {
  dependencies: {
    [pkg.name]: {
      root: path.join(__dirname, '..'),
    },
  },
};
