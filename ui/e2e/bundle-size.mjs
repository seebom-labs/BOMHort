// Compare the raw production JS with the reviewed baseline (+10%).
import { readdirSync, statSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const tolerance = 0.1;

export function measure(index, outputs, files) {
  const scripts = [...index.matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["'][^>]*>/gi)]
    .map((m) => m[1].replace(/^\.\//, ''));
  if (!scripts.length) throw new Error('index.html contains no script entry points');

  const js = Object.keys(files).filter((f) => f.endsWith('.js'));
  const built = Object.keys(outputs).filter((f) => f.endsWith('.js'));
  if (!js.length || js.length !== built.length ||
      js.some((f) => !outputs[f] || outputs[f].bytes !== files[f])) {
    throw new Error('build metadata does not match the delivered JavaScript; rebuild with --stats-json');
  }

  const initial = new Set();
  function visit(file) {
    if (initial.has(file)) return;
    if (!Object.hasOwn(files, file) || !outputs[file]) throw new Error(`missing script or import: ${file}`);
    initial.add(file);
    for (const dep of outputs[file].imports) {
      if (dep.kind === 'import-statement') visit(dep.path.replace(/^\.\//, ''));
    }
  }
  scripts.forEach(visit);
  return {
    initialBytes: [...initial].reduce((n, f) => n + files[f], 0),
    totalBytes: js.reduce((n, f) => n + files[f], 0),
    chunks: js.length,
  };
}

export function regressions(actual, baseline) {
  return ['initialBytes', 'totalBytes'].filter((key) => {
    if (!Number.isSafeInteger(baseline[key]) || baseline[key] <= 0) {
      throw new Error(`invalid baseline: ${key}`);
    }
    return actual[key] > baseline[key] * (1 + tolerance);
  }).map((key) => `${key}: ${actual[key]} > ${baseline[key]} +${tolerance * 100}%`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const dir = join(import.meta.dirname, '..', 'dist', 'ui');
  const browser = join(dir, 'browser');
  const baselineFile = join(import.meta.dirname, 'bundle-size.baseline.json');
  const outputs = JSON.parse(readFileSync(join(dir, 'browser-stats.json'), 'utf8')).outputs;
  const files = Object.fromEntries(readdirSync(browser).filter((f) => f.endsWith('.js'))
    .map((f) => [f, statSync(join(browser, f)).size]));
  const actual = measure(readFileSync(join(browser, 'index.html'), 'utf8'), outputs, files);

  if (process.argv.includes('--update')) {
    writeFileSync(baselineFile, JSON.stringify(actual, null, 2) + '\n');
    console.log('baseline updated', actual);
  } else {
    const baseline = JSON.parse(readFileSync(baselineFile, 'utf8'));
    const failures = regressions(actual, baseline);
    console.log('bundle', actual, 'baseline', baseline);
    if (failures.length) {
      console.error('bundle size regression:\n  ' + failures.join('\n  '));
      process.exitCode = 1;
    }
  }
}
