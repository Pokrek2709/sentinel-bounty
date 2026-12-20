'use strict';
const yaml = require('js-yaml');
// Config loader pinned to the JSON schema (no custom tags).
function loadConfig(text) {
  return yaml.load(text, { schema: yaml.JSON_SCHEMA });
}
module.exports = { loadConfig };
