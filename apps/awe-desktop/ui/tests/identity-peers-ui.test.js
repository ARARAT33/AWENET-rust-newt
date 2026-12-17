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
const sandbox = { live: { identityPeers: null } };
vm.runInNewContext(
  grab('function esc(', '\nfunction card(') +
  grab('function panel(', '\nfunction peerRows(') +
  grab('function summarizeIdentityPeers(', '\nfunction render(k){') +
  '\nglobalThis.summarizeIdentityPeers=summarizeIdentityPeers;' +
  'globalThis.identityPeersPanel=identityPeersPanel;' +
  'globalThis.extractAnnouncementsForSync=extractAnnouncementsForSync;' +
  'globalThis.summarizePeerSyncReport=summarizePeerSyncReport;',
  sandbox
);

test('summarizeIdentityPeers reads the real GET shape', () => {
  const peers = sandbox.summarizeIdentityPeers({ peers: [
    { identityId: '33id:ed25519:abc', project: 'AWENET', subjectKind: 'node',
      status: 'local-unapproved', capabilities: ['storage'], issuedAtEpoch: 1, expiresAtEpoch: 1893456000 }
  ]});
  assert.equal(peers.length, 1);
  assert.equal(peers[0].project, 'AWENET');
  assert.equal(peers[0].status, 'local-unapproved');
  assert.deepEqual([...peers[0].capabilities], ['storage']);
  assert.equal(sandbox.summarizeIdentityPeers(null), null);
  assert.equal(sandbox.summarizeIdentityPeers({}), null);
});

test('unavailable and empty registries are honest', () => {
  sandbox.live.identityPeers = null;
  assert.match(sandbox.identityPeersPanel(), /Peer identities unavailable/);
  sandbox.live.identityPeers = { peers: [] };
  assert.match(sandbox.identityPeersPanel(), /No peer identity announcements/);
});

test('panel escapes ids and never upgrades local-unapproved to trust', () => {
  sandbox.live.identityPeers = { peers: [
    { identityId: '<script>x</script>', project: '33ID', subjectKind: 'account',
      status: 'local-unapproved', capabilities: [], expiresAtEpoch: null }
  ]};
  const html = sandbox.identityPeersPanel();
  assert.ok(!html.includes('<script>x</script>'));
  assert.match(html, /local-unapproved/);
  assert.match(html, /grants no trust or approval/);
  assert.match(html, /GET \/api\/identity\/peers/);
});

test('export/sync controls are wired to the real endpoints', () => {
  sandbox.live.identityPeers = { peers: [] };
  const html = sandbox.identityPeersPanel();
  assert.match(html, /id="ipExport"/);
  assert.match(html, /id="ipImportFile"/);
  assert.match(html, /GET \/api\/identity\/peers\/export/);
  assert.match(html, /POST \/api\/identity\/peers\/sync/);
  assert.match(html, /grants no trust/);
});

test('extractAnnouncementsForSync accepts export shape and bare array only', () => {
  assert.deepEqual([...sandbox.extractAnnouncementsForSync({ announcements: [{ a: 1 }] })], [{ a: 1 }]);
  assert.deepEqual([...sandbox.extractAnnouncementsForSync([{ b: 2 }])], [{ b: 2 }]);
  assert.deepEqual([...sandbox.extractAnnouncementsForSync({ peers: [] })], []);
  assert.deepEqual([...sandbox.extractAnnouncementsForSync(null)], []);
  assert.deepEqual([...sandbox.extractAnnouncementsForSync('x')], []);
});

test('summarizePeerSyncReport reports recorded/rejected honestly', () => {
  assert.deepEqual(
    { ...sandbox.summarizePeerSyncReport({ status: 'synced', recorded: ['33id:ed25519:a', '33id:ed25519:b'], rejected: [{ index: 1, error: 'expired' }] }) },
    { recorded: 2, rejected: 1, firstError: 'expired' });
  assert.equal(sandbox.summarizePeerSyncReport({ status: 'error', error: 'x' }), null);
  assert.equal(sandbox.summarizePeerSyncReport(null), null);
});
