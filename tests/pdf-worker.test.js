import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import worker from '../scripts/pdf-worker.cjs';

it('serves the exact PDF.js module at an immutable same-origin path', () => {
  const dir = mkdtempSync(join(tmpdir(), 'dedrive-worker-'));
  try {
    const source = readFileSync(createRequire(import.meta.url).resolve('pdfjs-dist/build/pdf.worker.min.mjs'));
    const hash = createHash('sha256').update(source).digest('hex');
    expect(worker.workerPath).toBe(`/workers/pdf.${hash}.mjs`);
    worker.prepare(dir);
    expect(readFileSync(join(dir, worker.workerPath)).equals(source)).toBe(true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
