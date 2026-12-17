const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'app.js'), 'utf8');

const grab = (start, end) => {
  const a = source.indexOf(start); assert.ok(a >= 0, start);
  const b = source.indexOf(end, a); assert.ok(b > a, end);
  return source.slice(a, b);
};
const sandbox = {
  Date,
  window: {
    AWEI18N: { t: (key, args) => (args ? `${key}(${Object.values(args).join('|')})` : key) }
  }
};
vm.runInNewContext(
  grab('function esc(', '\nfunction card(') +
  grab('function siteT(', '\nfunction renderNatState(') +
  '\nglobalThis.summarizePrekeyBundle=summarizePrekeyBundle;' +
  'globalThis.renderPrekeyBundle=renderPrekeyBundle;',
  sandbox
);

// Shape mirrors GET /api/messenger/prekeys in apps/awe-node/src/main.rs:
// bundle byte fields serialize as number arrays (core PrekeyBundle).
const bytes = (n, fill) => Array.from({ length: n }, () => fill);
const sample = {
  status: 'ok',
  bundle: {
    owner: bytes(32, 0xab),
    owner_public_key: bytes(32, 0x01),
    signed_prekey_id: 3,
    signed_prekey_public: bytes(32, 0x02),
    one_time_prekeys: [{ id: 1, public_key: bytes(32, 0x03) }, { id: 2, public_key: bytes(32, 0x04) }],
    published_at: 1700000000,
    signature: bytes(64, 0x05)
  },
  peer_bundles_known_for: ['cd'.repeat(32)],
  e2e: { prekeys: { signed_prekey_id: 3, one_time_prekeys_available: 2, one_time_prekeys_low: true, peer_bundles_known: 1 } }
};

test('panel is wired to the real prekeys GET and import endpoints', () => {
  assert.match(source, /api\("\/api\/messenger\/prekeys"\)/);
  assert.match(source, /api\("\/api\/messenger\/prekeys\/import"/);
  assert.match(source, /id="prekeyBundleState"/);
  assert.match(source, /id="prekeyBundleJson"/);
  assert.match(source, /id="importPrekeyBundle"/);
  assert.match(source, /k==="messenger"\)\{loadMessenger\(\);loadPrekeyBundle\(\);\}/);
});

test('summarize reads the real GET shape and rejects shapeless payloads', () => {
  const s = sandbox.summarizePrekeyBundle(sample);
  assert.equal(s.owner, 'ab'.repeat(32));
  assert.equal(s.signedPrekeyId, 3);
  assert.equal(s.oneTimeInBundle, 2);
  assert.equal(s.oneTimeLow, true);
  assert.deepEqual([...s.peers], ['cd'.repeat(32)]);
  for (const bad of [null, undefined, {}, { bundle: null }, { bundle: { owner: [999] } },
    { bundle: { ...sample.bundle, owner: bytes(31, 1) } },
    { bundle: { ...sample.bundle, one_time_prekeys: 'x' } }]) {
    assert.equal(sandbox.summarizePrekeyBundle(bad), null);
  }
});

test('renderer shows owner, counts, peer bundles and the honest notice', () => {
  const html = sandbox.renderPrekeyBundle(sample);
  assert.match(html, /pk_bundle_owner/);
  assert.match(html, new RegExp('ab'.repeat(32)));
  assert.match(html, /#3/);
  assert.match(html, /pk_bundle_low/);
  assert.match(html, new RegExp('cd'.repeat(32)));
  assert.match(html, /pk_bundle_notice/);
  assert.doesNotMatch(html, /pk_bundle_no_peers/);
});

test('empty peer list and unavailable payload are honest, never faked', () => {
  const empty = sandbox.renderPrekeyBundle({ ...sample, peer_bundles_known_for: ['not-hex', 42] });
  assert.match(empty, /pk_bundle_no_peers/);
  assert.doesNotMatch(empty, /not-hex/);
  for (const bad of [null, {}, { bundle: 'x' }]) {
    const html = sandbox.renderPrekeyBundle(bad);
    assert.match(html, /pk_bundle_unavailable/);
    assert.doesNotMatch(html, /pk_bundle_owner/);
  }
  // Fetch failure path clears the share box to the same honest state.
  assert.match(source, /catch\(e\)\{\s*box\.innerHTML='<div class="empty">'\+esc\(siteT\("pk_bundle_unavailable"/);
});
