const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '..', 'app.js'), 'utf8');
const grab = (start, end) => {
  const a = source.indexOf(start); assert.ok(a >= 0, start);
  const b = source.indexOf(end, a); assert.ok(b > a, end);
  return source.slice(a, b);
};
const sandbox = { live: { policy: null } };
vm.runInNewContext(
  grab('function esc(', '\nfunction card(') +
  grab('function panel(', '\nfunction peerRows(') +
  grab('function summarizePolicy(', '\nfunction render(k){') +
  '\nglobalThis.summarizePolicy=summarizePolicy;' +
  'globalThis.policyPanel=policyPanel;',
  sandbox
);

// Shape mirrors core NetworkPolicy::default() serialized by GET /api/policy.
const defaultPolicy = {
  format: 'awenet-policy', version: 1, enabled: true,
  require_authenticated_peers: true,
  max_upload_bytes: 4 * 1024 * 1024 * 1024, max_message_bytes: 64 * 1024,
  max_shard_bytes: 4 * 1024 * 1024, max_bootstrap_peers: 64,
  allowed_streams: [100, 200, 201, 202, 203, 204, 205, 206, 207, 208]
};

test('summarizePolicy reads the real GET shape and rejects non-policy payloads', () => {
  const p = sandbox.summarizePolicy(defaultPolicy);
  assert.equal(p.enabled, true);
  assert.equal(p.requireAuthenticatedPeers, true);
  assert.equal(p.maxMessageBytes, 65536);
  assert.deepEqual([...p.allowedStreams], defaultPolicy.allowed_streams);
  assert.equal(sandbox.summarizePolicy(null), null);
  assert.equal(sandbox.summarizePolicy({}), null);
  assert.equal(sandbox.summarizePolicy({ format: 'other' }), null);
});

test('unavailable policy is honest, never invented', () => {
  sandbox.live.policy = null;
  assert.match(sandbox.policyPanel(), /Network policy unavailable/);
  assert.match(sandbox.policyPanel(), /GET \/api\/policy/);
});

test('panel labels streams, flags disabled policy and empty allowlist', () => {
  sandbox.live.policy = defaultPolicy;
  const html = sandbox.policyPanel();
  assert.match(html, /Stream 206<\/span><b>Peer identity gossip/);
  assert.match(html, /Stream 200<\/span><b>Storage</);
  assert.match(html, /Stream 208<\/span><b>ONECOIN consensus/);
  assert.match(html, /4\.00 GiB/);
  assert.match(html, /64\.0 KiB/);
  assert.match(html, /Read-only here/);

  sandbox.live.policy = { ...defaultPolicy, enabled: false, allowed_streams: [] };
  const off = sandbox.policyPanel();
  assert.match(off, /NO — policy-controlled operations are refused/);
  assert.match(off, /No streams are allowed/);
});

test('duplicate stream ids from the node are shown once', () => {
  // Pre-renumber node defaults listed 200 twice (storage + consensus
  // shared id 200); duplicates from the node are still shown once.
  const p = sandbox.summarizePolicy({ ...defaultPolicy, allowed_streams: [100, 200, 200, 201] });
  assert.deepEqual([...p.allowedStreams], [100, 200, 201]);
});

test('unknown stream ids are shown as unknown, not guessed', () => {
  sandbox.live.policy = { ...defaultPolicy, allowed_streams: [999] };
  assert.match(sandbox.policyPanel(), /Stream 999<\/span><b>unknown stream/);
});
