'use strict';
const { execFile } = require('node:child_process');
// Image converter wrapper using an argument array.
function convert(file, done) {
  execFile('convert', [file, '-resize', '800x', 'out.png'], done);
}
module.exports = { convert };
