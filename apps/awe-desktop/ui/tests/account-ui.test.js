const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'onecoin.js'), 'utf8');

// Exercise the shipped esc() + account renderer, not a copy.
const escStart = source.indexOf('const esc=');
const escEnd = source.indexOf('\n', escStart);
const fnStart = source.indexOf('const ACCOUNT_PROJECTS=');
const fnEnd = source.indexOf('\nfunction showReceiveQr(', fnStart);
assert.ok(escStart >= 0 && fnStart >= 0 && fnEnd > fnStart);

const sandbox = {
  T: (key, args) => (args ? `${key}(${Object.values(args).join('|')})` : key),
  document: { getElementById: () => null },
  get: async () => { throw new Error('unused'); },
  contribErr: (e) => String(e && e.message || e)
};
vm.runInNewContext(
  source.slice(escStart, escEnd) + '\n' + source.slice(fnStart, fnEnd) +
    '\nglobalThis.renderAccountHtml = renderAccountHtml;',
  sandbox
);
const render = sandbox.renderAccountHtml;

test('account panel wires the real aggregation endpoint', () => {
  assert.ok(source.includes('get("/api/account/aggregation")'));
  assert.ok(source.includes('id=\\"ocAccountBody\\"'));
  assert.ok(source.includes('loadAccount();'));
});

test('enrollment exchange panel wires invite/bundle/assemble endpoints', () => {
  assert.ok(source.includes('post("/api/account/enrollment/invite"'));
  assert.ok(source.includes('post("/api/account/enrollment/bundle"'));
  assert.ok(source.includes('post("/api/account/enrollment/assemble"'));
  assert.ok(source.includes('get("/api/identity/announcement")'));
  assert.ok(source.includes('bindEnroll();'));
  // The bundle step refuses before an announcement was fetched, and
  // assemble refuses before this node created an invite: no consent
  // or countersignature is fabricated in the UI.
  assert.ok(source.includes('oc_enroll_announce_first'));
  assert.ok(source.includes('oc_enroll_invite_first'));
  assert.ok(source.includes('post("/api/account/holder-consent"'));
  assert.ok(source.includes('ocHolderConsent'));
});

test('enrolled AWENET, others honestly missing, status verbatim', () => {
  const html = render({
    accountId: '33id:ed25519:abc',
    status: 'linked-local-only',
    expiresAt: '2026-12-17T02:00:00Z',
    enrollments: [{ project: 'AWENET' }]
  });
  assert.ok(html.includes('33id:ed25519:abc'));
  assert.ok(html.includes('linked-local-only'));
  assert.equal((html.match(/oc_account_enrolled/g) || []).length, 1);
  assert.equal((html.match(/oc_account_missing/g) || []).length, 3);
  for (const name of ['AWENET', 'AWEOS', 'AWE_OS_Cellkernel', '33ID-']) {
    assert.ok(html.includes(name), name);
  }
});

test('missing fields read unknown, values escaped, no approval claim', () => {
  const html = render({ accountId: '<script>x</script>', enrollments: null });
  assert.ok(!html.includes('<script>'));
  assert.ok(html.includes('oc_account_unknown'));
  assert.equal((html.match(/oc_account_missing/g) || []).length, 4);
  assert.ok(!/approved|authenticated/i.test(html));
});
