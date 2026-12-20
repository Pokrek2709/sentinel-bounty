'use strict';
// Defaults extender: copies every nested key from user options.
function deepExtend(defaults, options) {
  const out = defaults;
  Object.keys(options).forEach((key) => {
    const value = options[key];
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      out[key] = deepExtend(out[key] || {}, value);
    } else {
      out[key] = value;
    }
  });
  return out;
}
module.exports = { deepExtend };
