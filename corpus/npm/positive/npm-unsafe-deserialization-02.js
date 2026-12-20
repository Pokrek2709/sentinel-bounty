'use strict';
const yaml = require('js-yaml');
// Config loader accepting YAML text from the caller.
function loadConfig(text) {
  return yaml.load(text);
}
module.exports = { loadConfig };
