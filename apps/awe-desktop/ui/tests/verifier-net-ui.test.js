const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '..', 'app.js'), 'utf8');
// Exercise the shipped helpers, not copies.
const grab = (start, end) => {
  const a = source.indexOf(start); assert.ok(a >= 0, start);
  const b = source.indexOf(end, a); assert.ok(b > a, end);
  return source.slice(a, b);
};
const sandbox = { live: { verifierNet: null } };
vm.runInNewContext(
  grab('function esc(', '\nfunction card(') +
  grab('function panel(', '\nfunction peerRows(') +
  grab('function summarizeVerifierNet(', '\nfunction summarizeTopology(') +
  '\nglobalThis.summarizeVerifierNet=summarizeVerifierNet;globalThis.verifierNetPanel=verifierNetPanel;',
  sandbox
);

// Shape mirrors GET /api/verifier/net in apps/awe-node/src/economy_api.rs
// (verifier_net_status): active_verifiers, verifiers[], windows[], now_unix.
const sample = {
  active_verifiers: 2,
  verifiers: [
    { verifier: 'aa'.repeat(32), active: true, certificate_status: 'active' },
    { verifier: 'bb'.repeat(32), active: true, certificate_status: 'active' },
    { verifier: 'cc'.repeat(32), active: false, certificate_status: 'expired' },
  ],
  windows: [
    { node: 'dd'.repeat(32), period_start_unix: 1765065600, period_end_unix: 1767744000, closed: true, reports: 2, has_consensus: true },
    { node: 'ee'.repeat(32), period_start_unix: 1767744000, period_end_unix: 1770422400, closed: false, reports: 1, has_consensus: false },
  ],
  now_unix: 1768000000,
};

test('refresh wires the real verifier net endpoint', () => {
  assert.match(source, /api\("\/api\/verifier\/net"\)/);
  assert.match(source, /verifierNetPanel\(\)\+/);
  assert.match(source, /verifierNet:null/);
});

test('summarizeVerifierNet maps the real endpoint fields', () => {
  const s = sandbox.summarizeVerifierNet(sample);
  assert.deepEqual(
    [s.activeVerifiers, s.enrolledVerifiers, s.windows, s.openWindows, s.consensusWindows, s.reports],
    [2, 3, 2, 1, 1, 3]
  );
  assert.equal(s.rows[0].consensus, true);
  assert.equal(s.rows[1].closed, false);
  assert.equal(sandbox.summarizeVerifierNet(null), null);
  assert.equal(sandbox.summarizeVerifierNet('nope'), null);
  assert.equal(sandbox.summarizeVerifierNet({ active_verifiers: 1 }), null);
});

test('unavailable verifier net is honest, never invented', () => {
  sandbox.live.verifierNet = null;
  assert.match(sandbox.verifierNetPanel(), /Verifier network unavailable/);
});

test('panel shows live roster/window counts with the no-mint caveat', () => {
  sandbox.live.verifierNet = sample;
  const html = sandbox.verifierNetPanel();
  assert.match(html, /Active verifiers<\/span><b>2<\/b>/);
  assert.match(html, /Attestation windows \(open \/ total\)<\/span><b>1 \/ 2<\/b>/);
  assert.match(html, /consensus reached/);
  assert.match(html, /no consensus yet/);
  assert.match(html, /GET \/api\/verifier\/net/);
  assert.match(html, /mints or credits no COIN/);
});

test('empty roster is shown as zero, not hidden or faked', () => {
  sandbox.live.verifierNet = { active_verifiers: 0, verifiers: [], windows: [], now_unix: 1 };
  const html = sandbox.verifierNetPanel();
  assert.match(html, /Active verifiers<\/span><b>0<\/b>/);
  assert.doesNotMatch(html, /Window /);
});
