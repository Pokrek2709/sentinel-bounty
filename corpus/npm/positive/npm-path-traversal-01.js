'use strict';
const fs = require('node:fs');
const path = require('node:path');
// Tar extractor: writes each entry under the destination dir.
function extractEntry(destDir, entry, data) {
  const outPath = path.join(destDir, entry.path);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, data);
  return outPath;
}
module.exports = { extractEntry };
