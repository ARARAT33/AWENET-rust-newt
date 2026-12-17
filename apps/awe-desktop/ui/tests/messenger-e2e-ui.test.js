const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'app.js'), 'utf8');

test('messenger panel shows real E2E status from /api/messenger', () => {
  assert.ok(source.includes('id="msgE2eState"'));
  assert.ok(source.includes('d.e2e?.enabled'));
  assert.ok(source.includes('d.e2e.scheme'));
  assert.ok(source.includes('d.e2e.note'));
});

test('message list marks only e2e-flagged messages as E2E', () => {
  assert.ok(source.includes("m.e2e?' · E2E'"));
});

test('messenger copy does not claim hop transport alone is E2E', () => {
  assert.ok(source.includes('Direct messages are end-to-end encrypted to the recipient identity'));
  assert.ok(!source.includes('Messages use authenticated AWE peer transport'));
});
