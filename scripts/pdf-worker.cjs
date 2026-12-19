// The PDF.js worker must use the app origin even when Next chunks move to R2.
const { createHash } = require('node:crypto');
const { mkdirSync, readFileSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');

const source = readFileSync(require.resolve('pdfjs-dist/build/pdf.worker.min.mjs'));
const digest = createHash('sha256').update(source).digest('hex');
const name = `pdf.${digest}.mjs`;
const workerPath = `/workers/${name}`;

function prepare(publicDir) {
  const dir = join(publicDir, 'workers');
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, name), source);
}

if (require.main === module) prepare(join(__dirname, '..', 'public'));

module.exports = { prepare, workerPath };
