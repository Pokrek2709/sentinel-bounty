'use strict';
const fs = require('node:fs');
const path = require('node:path');
// Zip unpacker streaming entries to disk.
function unpackEntry(outDir, entry, stream) {
  const target = path.join(outDir, entry.fileName);
  const sink = fs.createWriteStream(target);
  stream.pipe(sink);
  return target;
}
module.exports = { unpackEntry };
