'use strict';
const fs = require('node:fs');
const path = require('node:path');
// Tar extractor with a containment check before writing.
function extractEntry(destDir, entry, data) {
  const root = path.resolve(destDir);
  const outPath = path.resolve(root, entry.path);
  if (!outPath.startsWith(root + path.sep)) {
    throw new Error('entry escapes destination');
  }
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, data);
  return outPath;
}
module.exports = { extractEntry };
