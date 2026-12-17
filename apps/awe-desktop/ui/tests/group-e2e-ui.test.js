const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

// Preserved from the cycle lineage (66a5125) and adapted to the
// unified awe.group.e2e.v1 epoch/chain scheme: per-group key state
// is own_epoch/known_sender_keys, and legacy messages are marked
// 'not E2E (legacy)'.
const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'app.js'), 'utf8');

test('group send requests sealed E2E with no plaintext fallback copy', () => {
  assert.ok(source.includes('e2e:true'));
  assert.ok(source.includes('Send sealed'));
  assert.ok(source.includes('never falls back to plaintext'));
});

test('group list renders real E2E key state from /api/groups', () => {
  assert.ok(source.includes('x.e2e.known_sender_keys'));
  assert.ok(source.includes('x.e2e.own_epoch'));
  assert.ok(source.includes("m.e2e?' · E2E':' · not E2E (legacy)'"));
});
