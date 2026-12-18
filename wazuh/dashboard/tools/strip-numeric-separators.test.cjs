'use strict';
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { stripSource, stripTree } = require('./strip-numeric-separators.cjs');

test('quita separadores en literales numéricos', () => {
  assert.equal(stripSource('const a = 20_000_000;'), 'const a = 20000000;');
  assert.equal(stripSource('x / 60_000 + 3_600_000'), 'x / 60000 + 3600000');
});

test('no toca identificadores ni números sin separador', () => {
  assert.equal(stripSource('const v2_1 = foo_1_000 + 1000;'), 'const v2_1 = foo_1_000 + 1000;');
});

test('recorre el árbol y salta node_modules, build y target', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'b89-strip-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(join(root, 'a.ts'), 'export const A = 1_000;');
  writeFileSync(join(root, 'b.tsx'), 'export const B = 2;');
  writeFileSync(join(root, 'c.json'), '{"x": "1_000"}');
  for (const skip of ['node_modules', 'build', 'target']) {
    mkdirSync(join(root, skip));
    writeFileSync(join(root, skip, 'd.js'), 'module.exports = 5_000;');
  }
  assert.equal(stripTree(root), 1);
  assert.equal(readFileSync(join(root, 'a.ts'), 'utf8'), 'export const A = 1000;');
  assert.equal(readFileSync(join(root, 'c.json'), 'utf8'), '{"x": "1_000"}');
  assert.equal(readFileSync(join(root, 'build', 'd.js'), 'utf8'), 'module.exports = 5_000;');
});
