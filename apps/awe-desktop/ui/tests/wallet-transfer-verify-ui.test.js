const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'onecoin.js'), 'utf8');

const grab = (start, end) => {
  const a = source.indexOf(start); assert.ok(a >= 0, start);
  const b = source.indexOf(end, a); assert.ok(b > a, end);
  return source.slice(a, b);
};
const sandbox = {
  T: (key, args) => (args ? `${key}(${Object.values(args).join('|')})` : key)
};
vm.runInNewContext(
  grab('const esc=', '\nconst fmt=') +
  grab('function contribAtoms(', '\nfunction renderContributionHtml(') +
  grab('function renderTransferVerifyHtml(', '\nasync function loadTransfers(') +
  '\nglobalThis.renderTransferVerifyHtml=renderTransferVerifyHtml;',
  sandbox
);

// Shape mirrors POST /api/wallet/transfers/verify in
// apps/awe-node/src/main.rs (wallet_transfer_verify).
const valid = {
  status: 'ok',
  valid: true,
  network: 'testnet',
  payout_status: 'not_paid',
  is_spendable_balance: false,
  transfer_id: 'ab'.repeat(32),
  from_wallet: 'cd'.repeat(32),
  to_wallet: 'ef'.repeat(32),
  amount_testnet_atoms: '12345',
  meaning: 'the named sender signed these testnet terms; not paid, not spendable'
};

test('panel is wired to the real verify endpoint and credits nothing', () => {
  assert.match(source, /post\("\/api\/wallet\/transfers\/verify",\{receipt\}\)/);
  assert.match(source, /id=\\"ocTransferVerify\\"/);
  assert.match(source, /id=\\"ocTransferVerifyResult\\"/);
  // Verify handler must not call import or reload transfers as if credited.
  const handler = grab('document.getElementById("ocTransferVerify").onclick=', '\n}');
  assert.doesNotMatch(handler, /transfers\/import/);
  assert.doesNotMatch(handler, /loadTransfers/);
});

test('valid receipt renders parties, amount and honest testnet labels', () => {
  const html = sandbox.renderTransferVerifyHtml(valid);
  assert.match(html, /oc_transfer_verify_valid/);
  assert.match(html, new RegExp('ab'.repeat(32)));
  assert.match(html, new RegExp('cd'.repeat(32)));
  assert.match(html, new RegExp('ef'.repeat(32)));
  assert.match(html, /oc_contrib_atoms\(12345\)/);
  assert.match(html, /testnet/);
  assert.match(html, /not_paid/);
  assert.match(html, /oc_contrib_not_spendable/);
  assert.match(html, /not paid, not spendable/);
  assert.doesNotMatch(html, /oc_transfer_verify_invalid/);
});

test('invalid receipt shows the node error and no parties', () => {
  const html = sandbox.renderTransferVerifyHtml({
    status: 'ok', valid: false, network: 'testnet',
    payout_status: 'not_paid', is_spendable_balance: false,
    error: 'signature mismatch'
  });
  assert.match(html, /oc_transfer_verify_invalid\(signature mismatch\)/);
  assert.match(html, /oc_contrib_not_spendable/);
  assert.doesNotMatch(html, /oc_transfer_verify_valid/);
  assert.doesNotMatch(html, /oc_transfer_verify_from/);
});

test('peer-controlled fields are escaped', () => {
  const html = sandbox.renderTransferVerifyHtml({
    ...valid,
    from_wallet: '<script>alert(1)</script>',
    meaning: '<img src=x onerror=alert(1)>'
  });
  assert.doesNotMatch(html, /<script>/);
  assert.doesNotMatch(html, /<img/);
  assert.match(html, /&lt;script&gt;/);
  const bad = sandbox.renderTransferVerifyHtml({
    valid: false, error: '<b>boom</b>', is_spendable_balance: false
  });
  assert.doesNotMatch(bad, /<b>boom<\/b>/);
  assert.match(bad, /&lt;b&gt;boom&lt;\/b&gt;/);
});

test('shapeless replies are unavailable, never a verdict', () => {
  for (const bad of [null, undefined, {}, { valid: 'yes' }, 'ok', 42]) {
    const html = sandbox.renderTransferVerifyHtml(bad);
    assert.match(html, /oc_transfer_verify_unavailable/);
    assert.doesNotMatch(html, /oc_transfer_verify_valid/);
  }
});
