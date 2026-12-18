const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'app.js'), 'utf8');
const start = source.indexOf('function summarizeStorageUpload(result) {');
const end = source.indexOf('\nfunction toast(', start);
assert.ok(start >= 0 && end > start, 'storage upload summary helper must exist');

const sandbox = {};
vm.runInNewContext(
  source.slice(start, end) + '\nglobalThis.summarizeStorageUpload = summarizeStorageUpload;',
  sandbox
);
const summarize = sandbox.summarizeStorageUpload;

test('missing application ACK is never presented as a confirmed remote placement', () => {
  const summary = summarize({
    status: 'stored_unconfirmed',
    file_id: 'a'.repeat(64),
    stored_local: 4,
    sent_remote: 2,
    confirmed_remote: 0,
    unconfirmed_remote: 2,
    failures: [{ warning: 'remote storage ACK not confirmed' }]
  });
  assert.match(summary, /unverified remote state/);
  assert.match(summary, /0 peer-bound durable remote shard placements confirmed/);
  assert.match(summary, /2 remote shard placements unconfirmed/);
  assert.doesNotMatch(summary, /^Upload stored:/);
});

test('peer-bound durable ACKs are displayed as confirmed remote shard placements', () => {
  const summary = summarize({
    status: 'stored',
    file_id: 'b'.repeat(64),
    stored_local: 3,
    sent_remote: 2,
    confirmed_remote: 2,
    unconfirmed_remote: 0,
    failures: []
  });
  assert.match(summary, /^Upload stored:/);
  assert.match(summary, /2 peer-bound durable remote shard placements confirmed/);
  assert.match(summary, /0 remote shard placements unconfirmed/);
  assert.doesNotMatch(summary, /not peer-bound|verified remote replicas: not established/);
});

test('local-only success is distinguished from remote durability', () => {
  const summary = summarize({
    status: 'stored',
    file_id: 'c'.repeat(64),
    stored_local: 12,
    sent_remote: 0,
    confirmed_remote: 0,
    unconfirmed_remote: 0,
    failures: []
  });
  assert.match(summary, /^Stored locally:/);
  assert.match(summary, /no remote durability is confirmed/);
});

test('transfer failures remain partial and preserve confirmed versus unconfirmed counts', () => {
  const summary = summarize({
    status: 'partial',
    file_id: 'd'.repeat(64),
    stored_local: 4,
    sent_remote: 2,
    confirmed_remote: 1,
    unconfirmed_remote: 1,
    failures: [
      { error: 'peer disconnected' },
      { warning: 'remote storage ACK not confirmed' }
    ]
  });
  assert.match(summary, /^Partial upload:/);
  assert.match(summary, /1 peer-bound durable remote shard placements confirmed/);
  assert.match(summary, /1 remote shard placements unconfirmed/);
  assert.match(summary, /1 transfer failures/);
});

test('legacy responses without confirmation fields fail closed', () => {
  const summary = summarize({
    status: 'stored',
    file_id: 'e'.repeat(64),
    stored_local: 1,
    sent_remote: 2,
    failures: []
  });
  assert.match(summary, /0 peer-bound durable remote shard placements confirmed/);
  assert.match(summary, /2 remote shard placements unconfirmed/);
  assert.match(summary, /unverified remote state/);
});

test('upload result is restored after refresh re-renders the storage screen', () => {
  const handlerStart = source.indexOf('const up=');
  const handlerEnd = source.indexOf('const dl=', handlerStart);
  assert.ok(handlerStart >= 0 && handlerEnd > handlerStart, 'upload handler must exist');
  const handler = source.slice(handlerStart, handlerEnd);
  assert.match(handler, /const resultText=summarizeStorageUpload\(r\)/);
  assert.match(
    handler,
    /await refresh\(\);render\("storage"\);const resultBox=document\.getElementById\("storageUploadResult"\);if\(resultBox\)resultBox\.textContent=resultText/
  );
  assert.doesNotMatch(handler, /remote replica transfers/);
});

test('manifest auto-replication counts only ACK-confirmed peers', () => {
  const summary = summarize({
    status: 'stored', file_id: 'b'.repeat(64), stored_local: 1,
    sent_remote: 2, confirmed_remote: 2, unconfirmed_remote: 0, failures: [],
    manifest_replication: [
      { confirmed: true, ack_status: 'accepted' },
      { confirmed: false, ack_status: 'timeout' },
      { confirmed: true, ack_status: 'rejected' }
    ]
  });
  assert.match(summary, /Manifest auto-replication ACK-confirmed by 1\/3 placement peers/);
  const none = summarize({
    status: 'stored', file_id: 'b'.repeat(64),
    stored_local: 1, sent_remote: 0, confirmed_remote: 0,
    unconfirmed_remote: 0, failures: []
  });
  assert.match(none, /no remote placement peers reported/);
});
