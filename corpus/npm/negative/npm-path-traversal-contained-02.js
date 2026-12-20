'use strict';
const fs = require('node:fs');
const path = require('node:path');
// Zip unpacker rejecting entries outside the output dir.
function unpackEntry(outDir, entry, stream) {
  const root = path.resolve(outDir);
  const target = path.resolve(root, entry.fileName);
  const rel = path.relative(root, target);
  if (rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) {
    throw new Error('entry escapes destination');
  }
  const sink = fs.createWriteStream(target);
  stream.pipe(sink);
  return target;
}
module.exports = { unpackEntry };
