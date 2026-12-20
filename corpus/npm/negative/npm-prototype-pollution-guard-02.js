'use strict';
// Defaults extender skipping dangerous keys explicitly.
function deepExtend(defaults, options) {
  const out = defaults;
  for (const key of Object.keys(options)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    const value = options[key];
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      out[key] = deepExtend(out[key] || {}, value);
    } else {
      out[key] = value;
    }
  }
  return out;
}
module.exports = { deepExtend };
