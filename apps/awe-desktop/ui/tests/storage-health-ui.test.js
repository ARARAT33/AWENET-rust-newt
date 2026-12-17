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
const sandbox = { live: { storageHealth: null } };
vm.runInNewContext(
  grab('function esc(', '\nfunction card(') +
  grab('function panel(', '\nfunction peerRows(') +
  grab('function summarizeStorageHealth(', '\nfunction summarizeTopology(') +
  '\nglobalThis.summarizeStorageHealth=summarizeStorageHealth;globalThis.storageHealthPanel=storageHealthPanel;',
  sandbox
);

test('refresh wires the real storage health endpoint', () => {
  assert.match(source, /api\("\/api\/storage\/health"\)/);
  assert.match(source, /storageHealthPanel\(\)\+/);
});

test('summarizeStorageHealth maps the real endpoint fields', () => {
  const h = sandbox.summarizeStorageHealth({ files: 3, healthy_files: 2, degraded_files: 1, known_nodes: 4, online_nodes: 4 });
  assert.deepEqual([h.files, h.healthy, h.degraded, h.knownNodes], [3, 2, 1, 4]);
  assert.equal(sandbox.summarizeStorageHealth(null), null);
  assert.equal(sandbox.summarizeStorageHealth('nope'), null);
});

test('unavailable health is honest, never invented', () => {
  sandbox.live.storageHealth = null;
  assert.match(sandbox.storageHealthPanel(), /Storage health unavailable/);
});

test('panel shows live counts with the known-node caveat', () => {
  sandbox.live.storageHealth = { files: 3, healthy_files: 2, degraded_files: 1, known_nodes: 4 };
  const html = sandbox.storageHealthPanel();
  assert.match(html, /Healthy files<\/span><b>2<\/b>/);
  assert.match(html, /Degraded files<\/span><b>1<\/b>/);
  assert.match(html, /GET \/api\/storage\/health/);
  assert.match(html, /not proof a peer is online/);
});
