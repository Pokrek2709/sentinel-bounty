'use strict';
const { execSync } = require('node:child_process');
// Clone helper taking a repository URL from the caller.
function cloneRepo(url, dir) {
  return execSync('git clone ' + url + ' ' + dir, { encoding: 'utf8' });
}
module.exports = { cloneRepo };
