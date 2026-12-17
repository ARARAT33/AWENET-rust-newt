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
  // Mirrors window.AWEI18N.t placeholder replacement; returns the key
  // itself so tests assert which catalog key each state uses.
  siteT: (k, args) => k + (args ? ':' + Object.values(args).join('|') : '')
};
vm.runInNewContext(
  grab('function esc(', '\nfunction card(') +
  grab('function panel(', '\nfunction peerRows(') +
  grab('function parseAdmissionForm(', '\nfunction summarizeIdentityPeers(') +
  '\nglobalThis.parseAdmissionForm=parseAdmissionForm;' +
  'globalThis.summarizeAdmission=summarizeAdmission;' +
  'globalThis.summarizeAdmissionError=summarizeAdmissionError;' +
  'globalThis.renderAdmissionResult=renderAdmissionResult;' +
  'globalThis.resourceAdmissionPanel=resourceAdmissionPanel;',
  sandbox
);
const plain = (v) => JSON.parse(JSON.stringify(v));

test('form parsing mirrors the backend ResourceRequest shape', () => {
  assert.deepEqual(
    plain(sandbox.parseAdmissionForm({ cpu: '10', ramMb: '256', storageMb: '0', bandwidthKbps: '500' })),
    { cpu_percent: 10, ram_mb: 256, storage_mb: 0, bandwidth_kbps: 500 });
  // The backend accepts any u32 request and rejects over-cap sizes
  // itself, so the form must not invent a 100% CPU limit.
  assert.equal(sandbox.parseAdmissionForm(
    { cpu: '150', ramMb: '0', storageMb: '0', bandwidthKbps: '0' }).cpu_percent, 150);
  assert.throws(() => sandbox.parseAdmissionForm(
    { cpu: '-1', ramMb: '0', storageMb: '0', bandwidthKbps: '0' }), /non-negative/);
  assert.throws(() => sandbox.parseAdmissionForm(
    { cpu: '0', ramMb: '1.5', storageMb: '0', bandwidthKbps: '0' }), /whole number/);
  assert.throws(() => sandbox.parseAdmissionForm(
    { cpu: '0', ramMb: '', storageMb: '0', bandwidthKbps: '0' }), /whole number/);
});

test('summarizeAdmission reads the real admitted/rejected shapes only', () => {
  assert.deepEqual(plain(sandbox.summarizeAdmission({ status: 'admitted', admitted: true })),
    { admitted: true, reason: '', dimension: '' });
  assert.deepEqual(plain(sandbox.summarizeAdmission(
    { status: 'rejected', admitted: false, reason: 'sharing_disabled_by_owner' })),
    { admitted: false, reason: 'sharing_disabled_by_owner', dimension: '' });
  assert.deepEqual(plain(sandbox.summarizeAdmission(
    { status: 'rejected', admitted: false, reason: 'exceeds_owner_cap', dimension: 'ram_mb' })),
    { admitted: false, reason: 'exceeds_owner_cap', dimension: 'ram_mb' });
  // No verdict in the reply means no admission is claimed.
  assert.equal(sandbox.summarizeAdmission(null), null);
  assert.equal(sandbox.summarizeAdmission({}), null);
  assert.equal(sandbox.summarizeAdmission({ status: 'ok' }), null);
  assert.equal(sandbox.summarizeAdmission({ admitted: true }), null);
});

test('403 rejection body thrown by api() is recovered as a decision', () => {
  const body = JSON.stringify(
    { status: 'rejected', admitted: false, reason: 'exceeds_owner_cap', dimension: 'cpu_percent' });
  assert.deepEqual(plain(sandbox.summarizeAdmissionError(body)),
    { admitted: false, reason: 'exceeds_owner_cap', dimension: 'cpu_percent' });
  // Transport/HTTP errors are not decisions.
  assert.equal(sandbox.summarizeAdmissionError('API request timed out'), null);
  assert.equal(sandbox.summarizeAdmissionError('{"status":"error","error":"bad"}'), null);
  assert.equal(sandbox.summarizeAdmissionError(''), null);
});

test('rendered states use i18n keys and escape node-supplied fields', () => {
  assert.match(sandbox.renderAdmissionResult({ admitted: true, reason: '', dimension: '' }),
    /ra_admitted/);
  assert.match(sandbox.renderAdmissionResult(
    { admitted: false, reason: 'sharing_disabled_by_owner', dimension: '' }),
    /ra_rejected_disabled/);
  assert.match(sandbox.renderAdmissionResult(
    { admitted: false, reason: 'exceeds_owner_cap', dimension: 'ram_mb' }),
    /ra_rejected_cap:ra_ram/);
  assert.match(sandbox.renderAdmissionResult(null), /ra_unavailable/);
  const evil = sandbox.renderAdmissionResult(
    { admitted: false, reason: '<script>alert(1)</script>', dimension: '' });
  assert.ok(!evil.includes('<script>'), evil);
  assert.match(evil, /&lt;script&gt;/);
  const evilDim = sandbox.renderAdmissionResult(
    { admitted: false, reason: 'exceeds_owner_cap', dimension: '"><img src=x>' });
  assert.ok(!evilDim.includes('<img'), evilDim);
});

test('panel has honest idle state, inputs and check-only notice', () => {
  const html = sandbox.resourceAdmissionPanel();
  for (const id of ['raCpu', 'raRam', 'raStorage', 'raBandwidth', 'raCheck', 'raResult']) {
    assert.ok(html.includes('id="' + id + '"'), id);
  }
  assert.match(html, /ra_idle/);
  assert.match(html, /ra_notice/);
  assert.match(html, /ra_title/);
});

test('panel is wired to POST /api/resources/admit in the settings view', () => {
  assert.match(source, /api\("\/api\/resources\/admit",\{method:"POST"/);
  assert.match(source, /resourceLimitsPanel\(\)\+\s*\n\s*resourceAdmissionPanel\(\)\+/);
  assert.match(source, /getElementById\("raCheck"\)/);
});

test('every ra_* key exists in the en/hy catalog', () => {
  const keys = [...new Set([...source.matchAll(/"(ra_[a-z_]+)"/g)].map((m) => m[1]))];
  assert.ok(keys.length >= 12, keys.join(','));
  for (const key of keys) {
    const at = catalog.indexOf('"' + key + '"');
    assert.ok(at >= 0, 'missing catalog key ' + key);
    // The c.add(...) entry following the key carries English then
    // Armenian text; Armenian script must appear in that entry.
    const entry = catalog.slice(at, catalog.indexOf(');', at));
    assert.match(entry, /[԰-֏]/, 'missing Armenian text for ' + key);
  }
});
