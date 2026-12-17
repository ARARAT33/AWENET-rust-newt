const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'app.js'), 'utf8');
const start = source.indexOf('function summarizeManifestReplication(result) {');
const end = source.indexOf('\nfunction summarizeStorageUpload(', start);
assert.ok(start >= 0 && end > start, 'manifests renderer must exist');

const sandbox = {};
vm.runInNewContext(
  source.slice(start, end) + '\nglobalThis.renderStorageManifests = renderStorageManifests; globalThis.summarizeManifestReplication = summarizeManifestReplication;',
  sandbox
);
const render = sandbox.renderStorageManifests;
const summarize = sandbox.summarizeManifestReplication;

test('not-connected state invents no stored objects', () => {
  for (const bad of [null, undefined, {}, { status: 'error', manifests: [] }, { status: 'ok' }]) {
    const html = render(bad);
    assert.match(html, /unavailable/);
    assert.doesNotMatch(html, /list-row/);
  }
});

test('empty export is an honest empty state', () => {
  const html = render({ status: 'ok', manifests: [], count: 0, invalid: 0, truncated: false, limit: 256 });
  assert.match(html, /No stored objects yet/);
  assert.doesNotMatch(html, /list-row/);
});

test('real manifests render escaped with invalid/truncated notices', () => {
  const html = render({
    status: 'ok', count: 1, invalid: 2, truncated: true, limit: 256,
    manifests: [{
      file_id: 'a'.repeat(64), filename: '<script>x</script>.txt',
      original_size: 12, shards: 6, placements_confirmed: 3
    }]
  });
  assert.match(html, /&lt;script&gt;/);
  assert.doesNotMatch(html, /<script>/);
  assert.match(html, /12 bytes/);
  assert.match(html, /3 confirmed placements/);
  assert.match(html, /2 persisted manifest\(s\) were invalid/);
  assert.match(html, /truncated at the node export limit of 256/);
});

test('missing fields are shown as unknown, not fabricated', () => {
  const html = render({ status: 'ok', manifests: [{ file_id: 'b'.repeat(64), filename: null, original_size: null, shards: null, placements_confirmed: null }], invalid: 0, truncated: false });
  assert.match(html, /\(unnamed\)/);
  assert.match(html, /size unknown/);
  assert.match(html, /placements unknown/);
});

const peer = { id: 'uid-awe-msg-aaaaaaaa-bbbbbbbb', awe_id: 'c'.repeat(64) };
const oneManifest = { status: 'ok', invalid: 0, truncated: false,
  manifests: [{ file_id: 'a'.repeat(64), filename: 'f.txt', original_size: 1, shards: 2, placements_confirmed: 0 }] };

test('replicate action offered only with a known peer and valid file id', () => {
  const withPeer = render(oneManifest, [peer]);
  assert.match(withPeer, /replicate-manifest/);
  assert.match(withPeer, new RegExp('value="' + 'c'.repeat(64) + '"'));
  const noPeer = render(oneManifest, []);
  assert.match(noPeer, /no known peers/);
  assert.doesNotMatch(noPeer, /replicate-manifest/);
  const badPeer = render(oneManifest, [{ id: 'x', awe_id: 'not-hex' }]);
  assert.match(badPeer, /no known peers/);
  const badId = render({ ...oneManifest, manifests: [{ ...oneManifest.manifests[0], file_id: 'zz' }] }, [peer]);
  assert.match(badId, /invalid file ID/);
  assert.doesNotMatch(badId, /replicate-manifest/);
});

test('replication summary claims confirmation only on a peer ACK', () => {
  const sent = summarize({ status: 'sent', confirmed: false, ack_status: 'timeout', recipient: 'c'.repeat(64), rtt_ms: 7 });
  assert.match(sent, /NOT confirmed/);
  assert.match(sent, /RTT 7 ms/);
  const accepted = summarize({ status: 'sent', confirmed: true, ack_status: 'accepted', recipient: 'c'.repeat(64), rtt_ms: 7 });
  assert.match(accepted, /ACKed that it stored/);
  assert.doesNotMatch(accepted, /NOT confirmed/);
  const present = summarize({ status: 'sent', confirmed: true, ack_status: 'already_present', recipient: 'c'.repeat(64) });
  assert.match(present, /already holds a manifest/);
  const rejected = summarize({ status: 'rejected', confirmed: false, ack_status: 'rejected', ack_reason: 'manifest store is full', recipient: 'c'.repeat(64) });
  assert.match(rejected, /rejected the manifest: manifest store is full/);
  assert.match(rejected, /NOT stored/);
  // A confirmed flag without a recognized ACK status is not trusted.
  assert.match(summarize({ status: 'sent', confirmed: true, recipient: 'c'.repeat(64) }), /NOT confirmed/);
  assert.match(summarize({ status: 'error', error: 'recipient is not a known peer' }), /not sent/);
  assert.match(summarize(null), /not sent/);
});

test('UI posts to the real replicate endpoint', () => {
  assert.match(source, /\/api\/storage\/manifests\/replicate/);
});
