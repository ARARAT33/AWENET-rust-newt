const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'onecoin.js'), 'utf8');

// Extract the real esc() helper and the pure contribution renderer so the
// tests exercise the shipped code, not a copy of it.
const escStart = source.indexOf('const esc=');
const escEnd = source.indexOf('\n', escStart);
assert.ok(escStart >= 0 && escEnd > escStart, 'esc helper must exist');
const fnStart = source.indexOf('function contribErr(');
const fnEnd = source.indexOf('\nfunction showReceiveQr(', fnStart);
assert.ok(fnStart >= 0 && fnEnd > fnStart, 'contribution renderer must exist');

const sandbox = {
  Date,
  // Catalog stub: echo the key plus interpolated args so tests can see
  // exactly which strings/values the renderer chose.
  T: (key, args) => (args ? `${key}(${Object.values(args).join('|')})` : key)
};
vm.runInNewContext(
  source.slice(escStart, escEnd) + '\n' + source.slice(fnStart, fnEnd) +
    '\nglobalThis.renderContributionHtml = renderContributionHtml;' +
    '\nglobalThis.contribErr = contribErr;' +
    '\nglobalThis.renderReceiptsHtml = renderReceiptsHtml;' +
    '\nglobalThis.renderEnrollmentHtml = renderEnrollmentHtml;' +
    '\nglobalThis.renderCosignHtml = renderCosignHtml;' +
    '\nglobalThis.renderEpochsHtml = renderEpochsHtml;' +
    '\nglobalThis.renderWalletCycleHtml = renderWalletCycleHtml;' +
    '\nglobalThis.extractReceiptsForImport = extractReceiptsForImport;' +
    '\nglobalThis.extractCosignedForImport = extractCosignedForImport;' +
    '\nglobalThis.renderTransfersHtml = renderTransfersHtml;',
  sandbox
);
const render = sandbox.renderContributionHtml;

const measured = {
  node: 'ab'.repeat(32),
  network: 'testnet',
  payout_status: 'accrued_testnet_only_not_paid',
  is_spendable_balance: false,
  measured: {
    period_start_unix: 1700000000,
    period_end_unix: 1700003600,
    stored_bytes_confirmed: 1073741824,
    bytes_served: 524288,
    uptime_seconds: 3600
  },
  accrual_preview: {
    storage_atoms: 10,
    bandwidth_atoms: 2,
    uptime_atoms: 3,
    total_atoms: 15
  },
  accrual_preview_error: null,
  accrued_total_testnet_atoms: 42,
  accrued_entries: 1,
  recent_entries: [{
    entry_id: 'cd'.repeat(32),
    network: 'testnet',
    payout_status: 'accrued_testnet_only_not_paid',
    breakdown: { total_atoms: 42 }
  }]
};

test('panel is wired to the real contribution endpoints', () => {
  assert.match(source, /get\("\/api\/contribution"\)/);
  assert.match(source, /post\("\/api\/contribution\/accrue",\{\}\)/);
  assert.match(source, /get\("\/api\/contribution\/receipts"\)/);
  assert.match(source, /post\("\/api\/contribution\/settle",\{\}\)/);
  // Not-connected state clears any previously shown figures instead of
  // leaving stale numbers (or inventing a zero balance) on screen.
  assert.match(source, /body\.innerHTML="";s\.textContent=T\("oc_contrib_offline"/);
  // Accrue is single-flight while the request is in progress.
  assert.match(source, /btn\.disabled=true/);
  assert.match(source, /btn\.disabled=false/);
});

test('renders measured values with honest testnet/not-spendable labels', () => {
  const html = render(measured);
  assert.match(html, /testnet/);
  assert.match(html, /accrued_testnet_only_not_paid/);
  assert.match(html, /oc_contrib_not_spendable/);
  assert.match(html, /oc_contrib_bytes\(1073741824\)/);
  assert.match(html, /oc_contrib_bytes\(524288\)/);
  assert.match(html, /oc_contrib_seconds\(3600\)/);
  assert.match(html, /oc_contrib_atoms\(15\)/);
  assert.match(html, /oc_contrib_atoms\(42\)/);
  // Accrual is never presented as a coin balance.
  assert.doesNotMatch(html, /ONECOIN/);
  assert.doesNotMatch(html, /balance_coins/);
});

test('server-supplied values are escaped before rendering', () => {
  const html = render({
    ...measured,
    node: '<script>alert(1)</script>',
    network: '<img src=x onerror=alert(1)>',
    payout_status: '"><svg onload=alert(1)>',
    accrual_preview: null,
    accrual_preview_error: '<b>missing</b>',
    recent_entries: [{
      entry_id: '<iframe src=x>',
      network: '<u>testnet</u>',
      payout_status: '<i>not_paid</i>',
      breakdown: { total_atoms: 1 }
    }]
  });
  assert.doesNotMatch(html, /<script>/);
  assert.doesNotMatch(html, /<img/);
  assert.doesNotMatch(html, /<svg/);
  assert.doesNotMatch(html, /<iframe/);
  assert.doesNotMatch(html, /<b>missing<\/b>/);
  assert.match(html, /&lt;script&gt;/);
  assert.match(html, /&lt;img/);
});

test('unmeasured signals, missing preview and empty ledger stay honest', () => {
  const html = render({
    node: 'ab'.repeat(32),
    network: 'testnet',
    payout_status: 'accrued_testnet_only_not_paid',
    // is_spendable_balance absent: must read unknown, never assumed.
    measured: {
      period_start_unix: 1700000000,
      period_end_unix: 1700003600,
      stored_bytes_confirmed: null,
      bytes_served: null,
      uptime_seconds: null
    },
    accrual_preview: null,
    accrual_preview_error: 'missing measured contribution data: stored_bytes_confirmed',
    recent_entries: []
  });
  assert.match(html, /oc_contrib_not_measured/);
  assert.doesNotMatch(html, /oc_contrib_bytes\(0\)/);
  assert.match(html, /oc_contrib_preview_unavailable\(missing measured/);
  assert.match(html, /oc_contrib_empty/);
  assert.match(html, /oc_contrib_unknown/);
  assert.doesNotMatch(html, /oc_contrib_not_spendable/);
  // No accrued total reported by the server -> unknown, not a fake 0.
  assert.doesNotMatch(html, /oc_contrib_atoms\(0\)/);
});

test('accrue error text is extracted from the node JSON error body', () => {
  assert.equal(
    sandbox.contribErr(new Error('{"status":"error","error":"this contribution period was already accrued"}')),
    'this contribution period was already accrued'
  );
  assert.equal(sandbox.contribErr(new Error('fetch failed')), 'fetch failed');
});

test('every oc_contrib_* key used by the UI exists in the bilingual catalog', () => {
  const catalog = fs.readFileSync(
    path.join(root, '..', '..', '..', 'core', 'src', 'i18n.rs'), 'utf8');
  const used = [...new Set([...source.matchAll(/oc_contrib_[a-z_]+/g)].map((m) => m[0]))];
  assert.ok(used.length >= 20, `expected the contribution keys, got ${used.length}`);
  for (const key of used) {
    assert.ok(catalog.includes(`"${key}"`), `catalog is missing ${key}`);
  }
});

const renderReceipts = sandbox.renderReceiptsHtml;

test('receipts panel shows self-signed testnet receipt honestly', () => {
  const html = renderReceipts({
    network: 'testnet',
    payout_status: 'accrued_testnet_only_not_paid',
    is_spendable_balance: false,
    network_verified: false,
    verifier_kind: 'self_local_unapproved',
    receipts_count: 1,
    receipts: [{
      receipt_id: 'ef'.repeat(32),
      verifier_kind: 'self_local_unapproved',
      breakdown: { total_atoms: 1100 },
      verification_status: 'signature_valid_self_consistent',
      expires_at_unix: 1707776000
    }]
  });
  assert.match(html, /self_local_unapproved/);
  assert.match(html, /oc_contrib_not_network_verified/);
  assert.match(html, /oc_contrib_not_spendable/);
  assert.match(html, /accrued_testnet_only_not_paid/);
  assert.match(html, /signature_valid_self_consistent/);
  assert.match(html, /oc_contrib_atoms\(1100\)/);
  assert.doesNotMatch(html, /ONECOIN/);
  assert.doesNotMatch(html, /oc_contrib_receipts_empty/);
});

test('receipts panel empty state invents no receipt', () => {
  const html = renderReceipts({
    network: 'testnet',
    payout_status: 'accrued_testnet_only_not_paid',
    is_spendable_balance: false,
    network_verified: false,
    verifier_kind: 'self_local_unapproved',
    receipts_count: 0,
    receipts: []
  });
  assert.match(html, /oc_contrib_receipts_empty/);
  assert.match(html, /oc_contrib_not_network_verified/);
  assert.doesNotMatch(html, /signature_valid/);
});

test('receipt fields are escaped before rendering', () => {
  const html = renderReceipts({
    network: '<img src=x onerror=alert(1)>',
    receipts_count: 1,
    receipts: [{
      receipt_id: '<script>alert(1)</script>',
      verifier_kind: '"><svg onload=alert(1)>',
      breakdown: { total_atoms: 1 },
      verification_status: '<b>valid</b>',
      expires_at_unix: null
    }]
  });
  assert.doesNotMatch(html, /<script>/);
  assert.doesNotMatch(html, /<img/);
  assert.doesNotMatch(html, /<svg/);
  assert.doesNotMatch(html, /<b>valid<\/b>/);
});

test('receipt export/verify wired to real endpoints, no upgrade language', () => {
  assert.match(source, /ocContribReceiptExport/);
  assert.match(source, /ocContribReceiptVerify/);
  assert.match(source, /post\("\/api\/contribution\/receipts\/verify"/);
  assert.match(source, /trusted_verifier_public_key_hex:latest\.verifier_public_key/);
  assert.match(source, /awenet-contribution-receipts\.json/);
  assert.match(source, /oc_contrib_receipt_verify_ok/);
  assert.doesNotMatch(source, /network-verified, paid/);
});

test('approved verifier receipt shows network-verified, still testnet/not paid', () => {
  const html = renderReceipts({
    network: 'testnet',
    payout_status: 'accrued_testnet_only_not_paid',
    is_spendable_balance: false,
    network_verified: true,
    verifier_kind: 'network_enrolled',
    receipts_count: 1,
    receipts: [{
      receipt_id: 'ef'.repeat(32),
      verifier_kind: 'network_enrolled',
      network_verified: true,
      breakdown: { total_atoms: 1100 },
      verification_status: 'network_verified_approved_verifier',
      expires_at_unix: 1707776000
    }]
  });
  assert.match(html, /network_enrolled/);
  assert.match(html, /oc_contrib_network_verified/);
  assert.doesNotMatch(html, /oc_contrib_not_network_verified/);
  assert.match(html, /oc_contrib_not_spendable/);
  assert.match(html, /accrued_testnet_only_not_paid/);
  assert.doesNotMatch(html, /ONECOIN/);
});

test('enrollment panel shows approval state verbatim, pending is not approved', () => {
  const renderEnrollment = sandbox.renderEnrollmentHtml;
  const pending = renderEnrollment({
    network: 'testnet',
    payout_status: 'accrued_testnet_only_not_paid',
    is_spendable_balance: false,
    local_approval_status: 'pending',
    active_verifiers: 0,
    pending_requests: 1
  });
  assert.match(pending, /pending/);
  assert.doesNotMatch(pending, /approved_active/);
  assert.match(pending, /oc_contrib_not_spendable/);
  const approved = renderEnrollment({
    network: 'testnet',
    payout_status: 'accrued_testnet_only_not_paid',
    is_spendable_balance: false,
    local_approval_status: 'approved_active',
    active_verifiers: 2,
    pending_requests: 0
  });
  assert.match(approved, /approved_active/);
  // Expired certificate is shown honestly, never as approved_active.
  const expired = renderEnrollment({
    network: 'testnet',
    payout_status: 'accrued_testnet_only_not_paid',
    is_spendable_balance: false,
    local_approval_status: 'approved_expired',
    local_certificate_status: 'expired',
    local_certificate_expires_at_unix: 1700000000,
    active_verifiers: 0,
    pending_requests: 0
  });
  assert.match(expired, /approved_expired/);
  assert.match(expired, /expired/);
  assert.match(expired, /1700000000/);
  assert.doesNotMatch(expired, /approved_active/);
  assert.match(source, /get\("\/api\/verifier\/enrollment"\)/);
  assert.match(source, /post\("\/api\/verifier\/enrollment\/request",\{\}\)/);
  assert.match(source, /ocVerifierEnrollRequest/);
});

const epochsData = {
  network: 'testnet',
  payout_status: 'accrued_testnet_only_not_paid',
  is_spendable_balance: false,
  current_epoch: '2023-12',
  current_epoch_end_unix: 1704067200,
  total_accrued_testnet_atoms: 11100,
  total_entries: 1,
  epochs: [
    {
      epoch: '2023-11', status: 'closed', entries: 1, straddling_entries: 0,
      total_testnet_atoms: 11100, measured_bytes_served_total: 2147483648,
      measured_uptime_seconds_total: 3600, stored_bytes_confirmed_max: 1073741824
    },
    {
      epoch: '2023-12', status: 'open', entries: 0, straddling_entries: 0,
      total_testnet_atoms: 0, measured_bytes_served_total: 0,
      measured_uptime_seconds_total: 0, stored_bytes_confirmed_max: 0
    }
  ],
  payout_schedule_simulation: [
    {
      epoch: '2023-11', stage: 'simulation_window_passed_not_paid',
      simulated_payout_unix: 1701993600, amount_testnet_atoms: 11100,
      is_simulation: true, is_paid: false, is_spendable_balance: false,
      payout_status: 'simulation_only_not_paid'
    },
    {
      epoch: '2023-12', stage: 'awaiting_epoch_close',
      simulated_payout_unix: 1704672000, amount_testnet_atoms: 0,
      is_simulation: true, is_paid: false, is_spendable_balance: false,
      payout_status: 'simulation_only_not_paid'
    }
  ],
  next_simulated_payout: {
    epoch: '2023-12', stage: 'awaiting_epoch_close',
    simulated_payout_unix: 1704672000, amount_testnet_atoms: 0,
    is_simulation: true, is_paid: false,
    payout_status: 'simulation_only_not_paid'
  }
};

test('monthly cycle panel is wired to the real epochs endpoint', () => {
  assert.match(source, /get\("\/api\/contribution\/epochs"\)/);
  assert.match(source, /ocEpochBody/);
  assert.match(source, /oc_epoch_unavailable/);
  assert.match(source, /loadMonthlyCycle\(\)/);
});

test('epoch panel shows per-epoch totals and simulation-only schedule', () => {
  const html = sandbox.renderEpochsHtml(epochsData);
  assert.match(html, /2023-11/);
  assert.match(html, /closed/);
  assert.match(html, /2023-12/);
  assert.match(html, /open/);
  assert.match(html, /oc_contrib_atoms\(11100\)/);
  assert.match(html, /simulation_window_passed_not_paid/);
  assert.match(html, /awaiting_epoch_close/);
  assert.match(html, /simulation_only_not_paid/);
  assert.match(html, /oc_epoch_not_paid/);
  assert.match(html, /oc_contrib_not_spendable/);
  assert.match(html, /accrued_testnet_only_not_paid/);
  // Never presented as paid money or a ONECOIN balance.
  assert.doesNotMatch(html, /ONECOIN/);
  assert.doesNotMatch(html, />paid</);
});

test('wallet cycle keeps ledger balance and testnet accrual separate', () => {
  const html = sandbox.renderWalletCycleHtml(
    { balance_atoms: 5000000000000000000, awe_id: 'ab'.repeat(32), tier: 'FREE' },
    epochsData
  );
  assert.match(html, /oc_wallet_balance_atoms\(5000000000000000000\)/);
  assert.match(html, /oc_wallet_testnet_accrued/);
  assert.match(html, /oc_contrib_atoms\(11100\)/);
  assert.match(html, /accrued_testnet_only_not_paid/);
  assert.match(html, /oc_wallet_next_simulated/);
  assert.match(html, /awaiting_epoch_close/);
  assert.match(html, /oc_epoch_not_paid/);
  // The two amounts are never summed into one figure.
  assert.doesNotMatch(html, /5000000000000011100/);
});

test('wallet cycle honest states when a source is missing', () => {
  // No wallet: unavailable, no invented zero balance.
  const noWallet = sandbox.renderWalletCycleHtml(null, epochsData);
  assert.match(noWallet, /oc_wallet_cycle_unavailable/);
  assert.doesNotMatch(noWallet, /oc_wallet_balance_atoms/);
  // Wallet present, epochs missing: balance shown, accrual unknown,
  // no simulated payout invented.
  const noEpochs = sandbox.renderWalletCycleHtml(
    { balance_atoms: 7, awe_id: 'cd'.repeat(32), tier: 'BASIC' },
    null
  );
  assert.match(noEpochs, /oc_wallet_balance_atoms\(7\)/);
  assert.match(noEpochs, /oc_contrib_unknown/);
  assert.doesNotMatch(noEpochs, /oc_contrib_atoms/);
  assert.doesNotMatch(noEpochs, /awaiting_epoch_close/);
  assert.match(source, /oc_wallet_cycle_unavailable/);
  assert.match(source, /ocWalletCycle/);
});

test('receipt import extraction accepts export bundle, wrapped and bare receipts', () => {
  const extract = sandbox.extractReceiptsForImport;
  const r1 = { receipt_id: 'aa'.repeat(32) };
  const r2 = { receipt_id: 'bb'.repeat(32) };
  // The exact shape the Export button downloads.
  assert.equal(JSON.stringify(extract({ receipts_count: 2, receipts: [r1, r2] })), JSON.stringify([r1, r2]));
  assert.equal(JSON.stringify(extract({ receipt: r1 })), JSON.stringify([r1]));
  assert.equal(JSON.stringify(extract(r1)), JSON.stringify([r1]));
  // Non-object entries in a bundle are dropped, never sent to the node.
  assert.equal(JSON.stringify(extract({ receipts: [r1, null, 'x', 7, [r2]] })), JSON.stringify([r1]));
});

test('receipt import extraction refuses shapeless input (imports nothing)', () => {
  const extract = sandbox.extractReceiptsForImport;
  for (const bad of [null, undefined, 42, 'receipt', [], {}, { receipts: [] },
                     { receipts: 'nope' }, { receipt: null }, { receipt_id: '' },
                     { receipt_id: 7 }]) {
    assert.equal(extract(bad).length, 0, JSON.stringify(bad));
  }
  // The UI posts each extracted receipt to the real import endpoint and
  // reports imported/rejected counts instead of assuming success.
  assert.match(source, /ocContribReceiptImport/);
  assert.match(source, /post\("\/api\/contribution\/receipts\/import",\{receipt\}\)/);
  assert.match(source, /oc_contrib_receipt_import_done/);
});

test('cosign panel distinguishes self-signed from remote co-signed honestly', () => {
  const renderCosign = sandbox.renderCosignHtml;
  assert.equal(typeof renderCosign, 'function');
  // Nothing co-signed yet: self-signed local, not network-verified.
  const empty = renderCosign({
    network: 'testnet',
    payout_status: 'accrued_testnet_only_not_paid',
    is_spendable_balance: false,
    network_verified: false,
    cosigned_count: 0,
    cosigned_receipts: []
  });
  assert.match(empty, /oc_contrib_cosign_empty/);
  assert.match(empty, /self_signed_local/);
  assert.match(empty, /oc_contrib_not_network_verified/);
  assert.match(empty, /oc_contrib_not_spendable/);
  assert.doesNotMatch(empty, /remote_co_signed/);
  // Remote co-signed + network-verified, still testnet/not paid.
  const coSigned = renderCosign({
    network: 'testnet',
    payout_status: 'accrued_testnet_only_not_paid',
    is_spendable_balance: false,
    network_verified: true,
    cosigned_count: 1,
    cosigned_receipts: [{
      co_signer: 'cd'.repeat(32),
      trust_level: 'remote_co_signed',
      network_verified: true,
      expires_at_unix: 1707776000
    }]
  });
  assert.match(coSigned, /remote_co_signed/);
  assert.match(coSigned, /oc_contrib_network_verified/);
  assert.doesNotMatch(coSigned, /oc_contrib_not_network_verified/);
  assert.match(coSigned, /accrued_testnet_only_not_paid/);
  assert.match(coSigned, /oc_contrib_not_spendable/);
  assert.doesNotMatch(coSigned, /ONECOIN/);
  // Co-signature present but approval revoked: never upgraded here.
  const revoked = renderCosign({
    network: 'testnet',
    payout_status: 'accrued_testnet_only_not_paid',
    is_spendable_balance: false,
    network_verified: false,
    cosigned_count: 1,
    cosigned_receipts: [{
      co_signer: 'cd'.repeat(32),
      trust_level: 'self_signed_local',
      network_verified: false,
      expires_at_unix: 1707776000
    }]
  });
  assert.match(revoked, /oc_contrib_not_network_verified/);
  assert.doesNotMatch(revoked, /remote_co_signed/);
});

test('cosign panel is wired to the real co-sign endpoints', () => {
  assert.match(source, /get\("\/api\/contribution\/cosign"\)/);
  assert.match(source, /post\("\/api\/contribution\/cosign\/request",\{verifier_public_key_hex:key\}\)/);
  assert.match(source, /ocContribCosignRequest/);
  assert.match(source, /ocCosignVerifierKey/);
  assert.match(source, /oc_contrib_cosign_rejected/);
  assert.match(source, /oc_contrib_cosign_not_verified/);
});

test('cosigned import extraction accepts export bundle, wrapped and bare items', () => {
  const extract = sandbox.extractCosignedForImport;
  assert.equal(typeof extract, 'function');
  const c1 = { cosign_id: 'aa'.repeat(32), receipt: { receipt_id: 'bb'.repeat(32) }, signature: 'cc'.repeat(64) };
  const c2 = { cosign_id: 'dd'.repeat(32), receipt: { receipt_id: 'ee'.repeat(32) }, signature: 'ff'.repeat(64) };
  // The exact shape the Export button downloads: GET /api/contribution/cosign
  // items embed the full cosigned_receipt next to summary fields.
  assert.equal(JSON.stringify(extract({ cosigned_count: 2, cosigned_receipts: [
    { cosign_id: c1.cosign_id, network_verified: true, cosigned_receipt: c1 },
    { cosign_id: c2.cosign_id, network_verified: false, cosigned_receipt: c2 }
  ] })), JSON.stringify([c1, c2]));
  assert.equal(JSON.stringify(extract({ cosigned_receipt: c1 })), JSON.stringify([c1]));
  assert.equal(JSON.stringify(extract(c1)), JSON.stringify([c1]));
  // Summary-only / shapeless entries are dropped, never sent to the node.
  assert.equal(JSON.stringify(extract({ cosigned_receipts: [
    { cosign_id: c1.cosign_id, network_verified: true }, null, 'x', 7, [c2], c2
  ] })), JSON.stringify([c2]));
});

test('cosigned import extraction refuses shapeless input (imports nothing)', () => {
  const extract = sandbox.extractCosignedForImport;
  for (const bad of [null, undefined, 42, 'cosign', [], {},
                     { cosigned_receipts: [] }, { cosigned_receipts: 'nope' },
                     { cosigned_receipt: null },
                     { cosign_id: '', receipt: {}, signature: 'x' },
                     { cosign_id: 'aa', receipt: null, signature: 'x' },
                     { cosign_id: 'aa', receipt: {}, signature: '' },
                     // A plain self-signed receipt is not a co-signed receipt.
                     { receipt_id: 'aa'.repeat(32) }]) {
    assert.equal(extract(bad).length, 0, JSON.stringify(bad));
  }
  // The UI posts each extracted item to the real import endpoint and
  // reports imported/rejected counts instead of assuming success.
  assert.match(source, /ocContribCosignImport/);
  assert.match(source, /ocContribCosignExport/);
  assert.match(source, /post\("\/api\/contribution\/cosign\/import",\{cosigned_receipt\}\)/);
  assert.match(source, /oc_contrib_cosign_import_done/);
  assert.match(source, /oc_contrib_cosign_export_none/);
  assert.match(source, /awenet-cosigned-receipts\.json/);
});

test('transfer panel is wired to the real wallet transfer endpoints', () => {
  assert.match(source, /get\("\/api\/wallet\/transfers"\)/);
  assert.match(source, /post\("\/api\/wallet\/transfer",\{to_wallet:to,amount_testnet_atoms:amount,idempotency_key:transferKey,memo\}\)/);
  assert.match(source, /post\("\/api\/wallet\/transfers\/import",\{receipt\}\)/);
  assert.match(source, /ocTransferSend/);
  assert.match(source, /ocTransferImport/);
  // A retry of the untouched form reuses the idempotency key; the
  // signed receipt is surfaced for delivery to the recipient.
  assert.match(source, /transferKey=null/);
  assert.match(source, /oc_transfer_replayed/);
  assert.match(source, /oc_transfer_sent_ok/);
  // Unreachable node clears the panel instead of leaving a stale
  // balance on screen.
  assert.match(source, /body\.innerHTML="";s\.textContent=T\("oc_transfer_unavailable"/);
});

test('transfer renderer shows derived balance and receipts with testnet labels', () => {
  const renderTransfers = sandbox.renderTransfersHtml;
  assert.equal(typeof renderTransfers, 'function');
  const html = renderTransfers({
    wallet_id: 'ab'.repeat(32),
    network: 'testnet',
    payout_status: 'testnet_transfer_only_not_paid',
    is_spendable_balance: false,
    accrued_testnet_atoms: 11100,
    received_testnet_atoms: 1500,
    sent_testnet_atoms: 4000,
    available_testnet_atoms: 8600,
    transfers: [{
      direction: 'sent',
      amount_testnet_atoms: 4000,
      from_wallet: 'ab'.repeat(32),
      to_wallet: 'cd'.repeat(32),
      network: 'testnet',
      payout_status: 'testnet_transfer_only_not_paid',
      memo: '<b>thanks</b>',
      issued_at_unix: 1700000000
    }, {
      direction: 'received',
      amount_testnet_atoms: 1500,
      from_wallet: 'cd'.repeat(32),
      to_wallet: 'ab'.repeat(32),
      network: 'testnet',
      payout_status: 'testnet_transfer_only_not_paid',
      memo: '',
      issued_at_unix: 1700003600
    }]
  });
  assert.match(html, /oc_transfer_available/);
  assert.match(html, /8600/);
  assert.match(html, /testnet_transfer_only_not_paid/);
  assert.match(html, /oc_contrib_not_spendable/);
  assert.match(html, /oc_transfer_direction_sent/);
  assert.match(html, /oc_transfer_direction_received/);
  // Memo is escaped, never injected as markup.
  assert.doesNotMatch(html, /<b>thanks<\/b>/);
  assert.match(html, /&lt;b&gt;thanks&lt;\/b&gt;/);
  const empty = renderTransfers({
    wallet_id: 'ab'.repeat(32), network: 'testnet',
    payout_status: 'testnet_transfer_only_not_paid',
    is_spendable_balance: false,
    accrued_testnet_atoms: 0, received_testnet_atoms: 0,
    sent_testnet_atoms: 0, available_testnet_atoms: 0, transfers: []
  });
  assert.match(empty, /oc_transfer_empty/);
});

test('transfer delivery and verifier attestation are wired to the real endpoints', () => {
  assert.match(source, /post\("\/api\/wallet\/transfers\/deliver",\{transfer_id:transferId\}\)/);
  assert.match(source, /post\("\/api\/wallet\/transfers\/attest",\{transfer_id:transferId,verifier_public_key_hex:verifier\}\)/);
  assert.match(source, /ocTransferDeliver/);
  assert.match(source, /ocTransferAttest/);
  assert.match(source, /ocTransferVerifier/);
  // Send result reports the server delivery verdict honestly:
  // credited only on the recipient ack, not-connected and failed
  // deliveries are named, never assumed delivered.
  assert.match(source, /credited_by_recipient/);
  assert.match(source, /already_imported_by_recipient/);
  assert.match(source, /recipient_not_connected/);
  assert.match(source, /oc_transfer_delivery_credited/);
  assert.match(source, /oc_transfer_delivery_not_connected/);
  assert.match(source, /oc_transfer_delivery_failed/);
  // Trust verdict is shown from the server flag only.
  assert.match(source, /r\.network_verified===true/);
  assert.match(source, /oc_transfer_trust_attested/);
  assert.match(source, /oc_transfer_trust_unverified/);
  assert.match(source, /oc_transfer_attest_ok/);
  assert.match(source, /oc_transfer_attest_not_verified/);
});

test('transfer renderer splits received atoms by verification and labels trust per row', () => {
  const renderTransfers = sandbox.renderTransfersHtml;
  const html = renderTransfers({
    wallet_id: 'ab'.repeat(32),
    network: 'testnet',
    payout_status: 'testnet_transfer_only_not_paid',
    is_spendable_balance: false,
    accrued_testnet_atoms: 0,
    received_testnet_atoms: 5500,
    received_network_verified_testnet_atoms: 4000,
    received_unverified_testnet_atoms: 1500,
    sent_testnet_atoms: 0,
    available_testnet_atoms: 5500,
    transfers: [{
      direction: 'received',
      amount_testnet_atoms: 4000,
      from_wallet: 'cd'.repeat(32),
      to_wallet: 'ab'.repeat(32),
      network: 'testnet',
      payout_status: 'testnet_transfer_only_not_paid',
      trust_level: 'verifier_attested',
      network_verified: true,
      memo: '',
      issued_at_unix: 1700000000
    }, {
      direction: 'received',
      amount_testnet_atoms: 1500,
      from_wallet: 'ef'.repeat(32),
      to_wallet: 'ab'.repeat(32),
      network: 'testnet',
      payout_status: 'testnet_transfer_only_not_paid',
      trust_level: 'unverified_sender_signature_only',
      network_verified: false,
      memo: '',
      issued_at_unix: 1700003600
    }]
  });
  assert.match(html, /oc_transfer_received_verified/);
  assert.match(html, /oc_transfer_received_unverified/);
  assert.match(html, /4000/);
  assert.match(html, /1500/);
  assert.match(html, /oc_transfer_trust_attested/);
  assert.match(html, /oc_transfer_trust_unverified/);
  // A row without a server network_verified flag is never
  // rendered as attested.
  const bare = renderTransfers({
    wallet_id: 'ab'.repeat(32), network: 'testnet',
    payout_status: 'testnet_transfer_only_not_paid',
    is_spendable_balance: false,
    accrued_testnet_atoms: 0, received_testnet_atoms: 10,
    sent_testnet_atoms: 0, available_testnet_atoms: 10,
    transfers: [{
      direction: 'received', amount_testnet_atoms: 10,
      from_wallet: 'cd'.repeat(32), to_wallet: 'ab'.repeat(32),
      network: 'testnet', payout_status: 'testnet_transfer_only_not_paid',
      memo: '', issued_at_unix: 1700000000
    }]
  });
  assert.match(bare, /oc_transfer_trust_unverified/);
  assert.doesNotMatch(bare, /oc_transfer_trust_attested/);
});
