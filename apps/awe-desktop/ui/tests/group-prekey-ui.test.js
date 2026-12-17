const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'app.js'), 'utf8');

test('messenger panel shows real prekey state and actions', () => {
  assert.ok(source.includes('id="msgPrekeyState"'));
  assert.ok(source.includes('d.e2e?.prekeys?.prekeys'));
  assert.ok(source.includes('one_time_prekeys_available'));
  assert.ok(source.includes('/api/messenger/prekeys/publish'));
  assert.ok(source.includes('/api/messenger/prekeys/request'));
  assert.ok(source.includes('/api/messenger/prekeys/rotate'));
  assert.ok(source.includes('/api/messenger/prekeys/replenish'));
  assert.ok(source.includes('id="replenishPrekeys"'));
  assert.ok(source.includes('one_time_prekeys_low'));
  assert.ok(source.includes('Forward-secrecy prekeys: unavailable on this node'));
});

test('forward-secret mark only for forward_secrecy messages', () => {
  assert.ok(source.includes("m.forward_secrecy?' · forward-secret':''"));
});

test('communities panel shows group E2E state and honest send result', () => {
  assert.ok(source.includes('id="groupE2eState"'));
  assert.ok(source.includes('g.e2e?.group_e2e'));
  assert.ok(source.includes('key_undistributed_members'));
  assert.ok(source.includes('no plaintext was sent'));
  assert.ok(source.includes("m.e2e?' · E2E':' · not E2E (legacy)'"));
});

test('group members panel wires owner update with epoch rotation note', () => {
  assert.ok(source.includes('id="updateGroupMembers"'));
  assert.ok(source.includes('/api/groups/members'));
  assert.ok(source.includes('removed members cannot read new messages'));
  assert.ok(source.includes('epoch_rotated'));
});
