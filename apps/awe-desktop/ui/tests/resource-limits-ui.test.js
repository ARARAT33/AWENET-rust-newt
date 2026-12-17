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
const sandbox = { live: { resourceLimits: null } };
vm.runInNewContext(
  grab('function esc(', '\nfunction card(') +
  grab('function panel(', '\nfunction peerRows(') +
  grab('function summarizeResourceLimits(', '\nfunction render(k){') +
  '\nglobalThis.summarizeResourceLimits=summarizeResourceLimits;' +
  'globalThis.parseResourceLimitsForm=parseResourceLimitsForm;' +
  'globalThis.resourceLimitsPanel=resourceLimitsPanel;',
  sandbox
);

test('summarizeResourceLimits reads the real GET shape', () => {
  const s = sandbox.summarizeResourceLimits({
    sharing_enabled: true,
    limits: { sharing_enabled: true, max_cpu_percent: 25, max_ram_mb: 512,
      max_storage_mb: 2048, max_bandwidth_kbps: 1000 }
  });
  assert.deepEqual(JSON.parse(JSON.stringify(s)), { sharing: true, cpu: 25, ramMb: 512, storageMb: 2048, bandwidthKbps: 1000 });
  assert.equal(sandbox.summarizeResourceLimits(null), null);
  assert.equal(sandbox.summarizeResourceLimits({}), null);
});

test('unavailable limits are honest, never editable-invented', () => {
  sandbox.live.resourceLimits = null;
  const html = sandbox.resourceLimitsPanel();
  assert.match(html, /Resource limits unavailable/);
  assert.ok(!html.includes('rlSave'));
});

test('panel prefills real caps and states sharing on/off plainly', () => {
  sandbox.live.resourceLimits = { limits: { sharing_enabled: false, max_cpu_percent: 0,
    max_ram_mb: 0, max_storage_mb: 0, max_bandwidth_kbps: 0 } };
  let html = sandbox.resourceLimitsPanel();
  assert.match(html, /Sharing is currently DISABLED/);
  assert.ok(!html.includes('checked'));
  sandbox.live.resourceLimits = { limits: { sharing_enabled: true, max_cpu_percent: 40,
    max_ram_mb: 1024, max_storage_mb: 4096, max_bandwidth_kbps: 2000 } };
  html = sandbox.resourceLimitsPanel();
  assert.match(html, /Sharing is currently ENABLED/);
  assert.match(html, /id="rlCpu"[^>]*value="40"/);
  assert.match(html, /GET \/api\/resources\/limits/);
});

test('form parsing mirrors backend validation (cpu 0..100, non-negative ints)', () => {
  assert.deepEqual(
    JSON.parse(JSON.stringify(sandbox.parseResourceLimitsForm({ sharing: true, cpu: '10', ramMb: '256', storageMb: '0', bandwidthKbps: '500' }))),
    { sharing_enabled: true, max_cpu_percent: 10, max_ram_mb: 256, max_storage_mb: 0, max_bandwidth_kbps: 500 });
  assert.throws(() => sandbox.parseResourceLimitsForm(
    { sharing: true, cpu: '101', ramMb: '0', storageMb: '0', bandwidthKbps: '0' }), /between 0 and 100/);
  assert.throws(() => sandbox.parseResourceLimitsForm(
    { sharing: false, cpu: '0', ramMb: '-1', storageMb: '0', bandwidthKbps: '0' }), /non-negative/);
  assert.throws(() => sandbox.parseResourceLimitsForm(
    { sharing: false, cpu: '0', ramMb: '1.5', storageMb: '0', bandwidthKbps: '0' }), /whole number/);
});
