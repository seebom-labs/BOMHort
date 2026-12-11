import { test } from 'node:test';
import assert from 'node:assert/strict';
import { measure, regressions } from './bundle-size.mjs';

const index = '<script type="module" src="main.js"></script>';
const outputs = {
  'main.js': { bytes: 100, imports: [{ path: 'shared.js', kind: 'import-statement' }, { path: 'lazy.js', kind: 'dynamic-import' }] },
  'shared.js': { bytes: 200, imports: [{ path: 'main.js', kind: 'import-statement' }] },
  'lazy.js': { bytes: 50, imports: [{ path: 'shared.js', kind: 'import-statement' }] },
};
const files = { 'main.js': 100, 'shared.js': 200, 'lazy.js': 50 };

test('counts eager transitive imports once and lazy chunks only in total', () => {
  assert.deepEqual(measure(index, outputs, files), { initialBytes: 300, totalBytes: 350, chunks: 3 });
});

test('rejects missing entry points and stale or incomplete metadata', () => {
  assert.throws(() => measure('', outputs, files), /no script/);
  assert.throws(() => measure(index, outputs, { ...files, 'lazy.js': 51 }), /metadata/);
  assert.throws(() => measure(index, { ...outputs, 'shared.js': { ...outputs['shared.js'], imports: [{ path: 'missing.js', kind: 'import-statement' }] } }, files), /missing/);
});

test('rejects initial and total regressions independently and invalid baselines', () => {
  const baseline = measure(index, outputs, files);
  assert.deepEqual(regressions({ initialBytes: 330, totalBytes: 385 }, baseline), []);
  const grow = (file, bytes) => measure(index,
    { ...outputs, [file]: { ...outputs[file], bytes } }, { ...files, [file]: bytes });
  assert.match(regressions(grow('shared.js', 231), baseline)[0], /^initialBytes:/);
  assert.match(regressions(grow('lazy.js', 86), baseline)[0], /^totalBytes:/);
  assert.throws(() => regressions({ initialBytes: 300, totalBytes: 350 }, {}), /invalid baseline/);
});
