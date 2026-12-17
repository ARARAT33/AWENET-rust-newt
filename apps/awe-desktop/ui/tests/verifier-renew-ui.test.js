const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'founder.js'), 'utf8');
const catalog = fs.readFileSync(
  path.join(root, '..', '..', '..', 'core', 'src', 'i18n.rs'),
  'utf8'
);

// Extract the real esc() helper and the pure verifier renderer so the
// tests exercise the shipped code, not a copy of it.
const escStart = source.indexOf('const esc=');
const escEnd = source.indexOf('\n', escStart);
assert.ok(escStart >= 0 && escEnd > escStart, 'esc helper must exist');
const fnStart = source.indexOf('function fndErr(');
const fnEnd = source.indexOf('\nasync function renewVerifier(', fnStart);
assert.ok(fnStart >= 0 && fnEnd > fnStart, 'verifier renderer must exist');

const sandbox = {
  Date,
  // Catalog stub: echo the key plus interpolated args so tests can see
  // exactly which strings/values the renderer chose.
  T: (key, args) => (args ? `${key}(${Object.values(args).join('|')})` : key)
};
vm.runInNewContext(
  source.slice(escStart, escEnd) + '\n' + source.slice(fnStart, fnEnd) +
    '\nglobalThis.renderVerifiersHtml = renderVerifiersHtml;' +
    '\nglobalThis.verifierRenewable = verifierRenewable;' +
    '\nglobalThis.fndErr = fndErr;',
  sandbox
);
const render = sandbox.renderVerifiersHtml;

const approvedKey = 'AB'.repeat(32);
const enrollment = {
  network: 'testnet',
  payout_status: 'accrued_testnet_only_not_paid',
  is_spendable_balance: false,
  active_verifiers: 1,
  pending_requests: 1,
  local_certificate_status: 'approved_expired',
  local_certificate_expires_at_unix: 1700000000,
  records: [
    {
      verifier: 'cd'.repeat(32),
      verifier_public_key: approvedKey,
      status: 'approved'
    },
    {
      verifier: 'ef'.repeat(32),
      verifier_public_key: '12'.repeat(32),
      status: 'pending'
    },
    {
      verifier: '34'.repeat(32),
      verifier_public_key: '56'.repeat(32),
      status: 'rejected'
    }
  ]
};

test('panel is wired to the real enrollment and renew endpoints', () => {
  assert.match(source, /get\("\/api\/verifier\/enrollment"\)/);
  assert.match(source, /post\("\/api\/founder\/verifier\/renew",\{public_key:key\}\)/);
  // The 64-hex key is validated before anything is sent.
  const validateAt = source.indexOf('fnd_verifier_key_required');
  const postAt = source.indexOf('post("/api/founder/verifier/renew"');
  assert.ok(validateAt >= 0 && postAt > validateAt);
  // Success is claimed only on the node's own "renewed" status.
  assert.match(source, /r\.status!=="renewed"/);
  assert.match(source, /fnd_verifier_renew_ok/);
  // Founder MFA refusal points at the Security-tab step-up instead of
  // pretending the renewal happened.
  assert.match(source, /\/MFA\/\.test\(message\)\?T\("fnd_verifier_renew_mfa"\)/);
  assert.match(source, /fnd_verifier_renew_fail/);
  // Not-connected state replaces the panel with an unavailable notice
  // instead of leaving stale verifier state on screen.
  assert.match(source, /box\.innerHTML="<div class=\\"empty\\">"\s*\+\s*esc\(T\("fnd_verifier_unavailable"/);
  // Renew is single-flight while the request is in progress.
  assert.match(source, /if\(btn\)btn\.disabled=true/);
  assert.match(source, /if\(btn\)btn\.disabled=false/);
  // The tab is part of the founder-gated render, next to Security.
  assert.match(source, /data-tab=\\"verifiers\\"/);
  assert.match(source, /id=\\"fnd-verifiers\\"/);
});

test('only approved records get an enabled renew button', () => {
  const html = render(enrollment);
  // Approved: enabled, key normalized to lowercase for the endpoint.
  assert.match(
    html,
    new RegExp(`class="primary fnd-verifier-renew" data-key="${'ab'.repeat(32)}">`)
  );
  // Pending and rejected: disabled with the honest reason next to it.
  const disabled = html.match(/fnd-verifier-renew" data-key="[0-9a-f]{64}" disabled/g) || [];
  assert.equal(disabled.length, 2);
  const reasons = html.match(/fnd_verifier_not_approved/g) || [];
  assert.equal(reasons.length, 2);
  // Record statuses are shown verbatim, never dressed up as approved.
  assert.match(html, />approved</);
  assert.match(html, />pending</);
  assert.match(html, />rejected</);
});

test('summary shows server testnet labels and certificate state verbatim', () => {
  const html = render(enrollment);
  assert.match(html, /testnet/);
  assert.match(html, /accrued_testnet_only_not_paid/);
  assert.match(html, /fnd_verifier_not_spendable/);
  assert.match(html, /approved_expired/);
  // Renewal is never presented as a coin balance or a payout.
  assert.doesNotMatch(html, /ONECOIN/);
  assert.doesNotMatch(html, /balance_coins/);
});

test('verifierRenewable requires approved status and a 64-hex key', () => {
  const renewable = sandbox.verifierRenewable;
  assert.equal(renewable({ status: 'approved', verifier_public_key: approvedKey }), true);
  assert.equal(renewable({ status: 'pending', verifier_public_key: approvedKey }), false);
  assert.equal(renewable({ status: 'rejected', verifier_public_key: approvedKey }), false);
  assert.equal(renewable({ status: 'approved', verifier_public_key: 'abcd' }), false);
  assert.equal(renewable({ status: 'approved', verifier_public_key: 'zz'.repeat(32) }), false);
  assert.equal(renewable({ status: 'approved' }), false);
  assert.equal(renewable(null), false);
});

test('empty records and missing fields stay honest', () => {
  const html = render({ records: [] });
  assert.match(html, /fnd_verifier_empty/);
  assert.doesNotMatch(html, /fnd-verifier-renew/);
  assert.match(html, /fnd_verifier_unknown/);
  // No invented counts, statuses or expiry dates.
  assert.doesNotMatch(html, /approved_active/);
  assert.doesNotMatch(html, />0</);
});

test('server-supplied values are escaped before rendering', () => {
  const html = render({
    network: '<img src=x onerror=alert(1)>',
    payout_status: '"><svg onload=alert(1)>',
    is_spendable_balance: false,
    local_certificate_status: '<b>active</b>',
    records: [{
      verifier: '<script>alert(1)</script>',
      verifier_public_key: '"><iframe src=x>',
      status: 'approved'
    }]
  });
  assert.doesNotMatch(html, /<script>/);
  assert.doesNotMatch(html, /<img/);
  assert.doesNotMatch(html, /<svg/);
  assert.doesNotMatch(html, /<iframe/);
  assert.doesNotMatch(html, /<b>active<\/b>/);
  assert.match(html, /&lt;script&gt;/);
  assert.match(html, /&lt;img/);
  // A malformed key never yields an enabled renew button.
  assert.match(html, /disabled/);
});

test('fndErr unwraps the node error field', () => {
  assert.equal(
    sandbox.fndErr(new Error('{"status":"error","error":"founder MFA required"}')),
    'founder MFA required'
  );
  assert.equal(sandbox.fndErr(new Error('network down')), 'network down');
});

test('every verifier i18n key used by the UI exists in the catalog', () => {
  const keys = new Set();
  for (const match of source.matchAll(/T\("((?:fnd_verifier|fnd_tab_verifiers|fnd_loading_verifiers)[a-z_]*)"/g)) {
    keys.add(match[1]);
  }
  assert.ok(keys.size >= 15, `expected verifier keys, found ${keys.size}`);
  for (const key of keys) {
    assert.ok(catalog.includes(`"${key}"`), `missing catalog key ${key}`);
  }
  // Placeholders survive in both locales for the success message.
  for (const placeholder of ['{verifier}', '{status}', '{expires}']) {
    const occurrences = catalog.split(placeholder).length - 1;
    assert.ok(occurrences >= 2, `${placeholder} must appear in en and hy`);
  }
});
