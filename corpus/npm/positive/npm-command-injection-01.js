'use strict';
const { exec } = require('node:child_process');
// Image converter wrapper.
function convert(file, done) {
  exec(`convert ${file} -resize 800x out.png`, done);
}
module.exports = { convert };
