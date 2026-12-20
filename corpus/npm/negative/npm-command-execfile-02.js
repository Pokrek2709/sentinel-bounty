'use strict';
const { spawnSync } = require('node:child_process');
// Clone helper with shell disabled and argv separated.
function cloneRepo(url, dir) {
  return spawnSync('git', ['clone', '--', url, dir], { shell: false, encoding: 'utf8' });
}
module.exports = { cloneRepo };
