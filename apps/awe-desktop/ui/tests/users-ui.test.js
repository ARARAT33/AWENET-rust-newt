const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '..', 'app.js'), 'utf8');
const catalog = fs.readFileSync(
  path.join(__dirname, '..', '..', '..', '..', 'core', 'src', 'i18n.rs'), 'utf8');
// Exercise the shipped helpers, not copies.
const grab = (start, end) => {
  const a = source.indexOf(start); assert.ok(a >= 0, start);
  const b = source.indexOf(end, a); assert.ok(b > a, end);
  return source.slice(a, b);
};
const sandbox = {
  live: { users: null },
  // Mirrors window.AWEI18N.t placeholder replacement; returns the key
  // itself so tests assert which catalog key each state uses.
  siteT: (k, args) => k + (args ? ':' + Object.values(args).join('|') : '')
};
vm.runInNewContext(
  grab('function esc(', '\nfunction card(') +
  grab('function panel(', '\nfunction peerRows(') +
  grab('function summarizeUsers(', '\nfunction summarizeIdentityPeers(') +
  '\nglobalThis.summarizeUsers=summarizeUsers;globalThis.usersPanel=usersPanel;',
  sandbox
);
const plain = (v) => JSON.parse(JSON.stringify(v));

const reply = {
  status: 'ok', founder_awe_id: 'f'.repeat(64), sequence: 3, next_sequence: 4,
  server_time_unix: 1766000000,
  users: [
    { awe_id: 'awe:alice', username: 'alice', public_key: 'ab'.repeat(32),
      role: 'founder', status: 'active', created_at_unix: 1765000000,
      updated_at_unix: 1765000000, sequence: 1 },
    { awe_id: 'awe:bob', username: 'bob', public_key: 'cd'.repeat(32),
      role: 'user', status: 'suspended', created_at_unix: 1765100000,
      updated_at_unix: 1765200000, sequence: 3 }
  ]
};

test('summarizeUsers reads the real GET /api/users shape', () => {
  const s = sandbox.summarizeUsers(reply);
  assert.deepEqual(
    plain({ total: s.total, active: s.active, suspended: s.suspended, sequence: s.sequence }),
    { total: 2, active: 1, suspended: 1, sequence: 3 });
  assert.equal(s.users[0].username, 'alice');
  assert.equal(s.users[1].status, 'suspended');
});

test('unavailable and malformed replies claim no accounts', () => {
  assert.equal(sandbox.summarizeUsers(null), null);
  assert.equal(sandbox.summarizeUsers({}), null);
  assert.equal(sandbox.summarizeUsers({ status: 'error', users: [] }), null);
  assert.equal(sandbox.summarizeUsers({ status: 'ok', users: 'nope' }), null);
  sandbox.live.users = null;
  assert.match(sandbox.usersPanel(), /ur_unavailable/);
});

test('empty registry is honest, panel escapes fields and names endpoint', () => {
  sandbox.live.users = { status: 'ok', sequence: 0, users: [] };
  assert.match(sandbox.usersPanel(), /ur_empty:0/);

  sandbox.live.users = { status: 'ok', sequence: 1, users: [
    { awe_id: '<script>', username: '<b>x</b>', role: 'user', status: 'active',
      created_at_unix: 1765000000, sequence: 1 }] };
  const html = sandbox.usersPanel();
  assert.ok(!html.includes('<script>'));
  assert.ok(!html.includes('<b>x</b>'));
  assert.match(html, /ur_notice/);
});

test('refresh wires GET /api/users and catalog has en/hy keys', () => {
  assert.match(source, /api\("\/api\/users"\)/);
  assert.match(source, /usersPanel\(\)/);
  for (const key of ['ur_title', 'ur_unavailable', 'ur_empty', 'ur_total',
    'ur_active_suspended', 'ur_sequence', 'ur_registered', 'ur_notice']) {
    assert.ok(catalog.includes('"' + key + '"'), key);
  }
  // Armenian text present for the new keys (not English-only).
  assert.match(catalog, /Գրանցված օգտատերեր/);
});
