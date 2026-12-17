const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'app.js'), 'utf8');

test('NAT panel is wired to real endpoints', () => {
  assert.ok(source.includes('id="natState"'));
  assert.ok(source.includes('api("/api/network/nat")'));
  assert.ok(source.includes('api("/api/network/nat/discover"'));
  assert.ok(source.includes('api("/api/network/nat/punch"'));
  assert.ok(source.includes('id="natStunServer"'));
  assert.ok(source.includes('id="natPunchPeer"'));
});

test('NAT panel shows honest unknown/unavailable states', () => {
  assert.ok(source.includes('unknown means not checked yet'));
  assert.ok(source.includes('NAT status unavailable'));
  assert.ok(source.includes('not discovered'));
  assert.ok(source.includes('no reflexive address is claimed'));
});

test('NAT panel does not claim connectivity before evidence', () => {
  assert.ok(source.includes('no connectivity is claimed until a real STUN response or probe acknowledgement arrives'));
  assert.ok(!source.includes('NAT traversal succeeded'));
  assert.ok(!source.includes('hole punch connected'));
});

test('NAT panel surfaces transport hole-punch outcome honestly', () => {
  assert.ok(source.includes('Transport hole punch: '));
  assert.ok(source.includes('d.transport_punch'));
  assert.ok(source.includes('fallback '));
  assert.ok(source.includes('not reported by this node'));
  // A punched path is never claimed in static UI copy; status text
  // comes from the node's real report (succeeded requires a probe ACK).
  assert.ok(!source.includes('transport hole punch succeeded'));
});
