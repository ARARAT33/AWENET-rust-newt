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
const sandbox = { live: { topology: null } };
vm.runInNewContext(
  grab('function esc(', '\nfunction card(') +
  grab('function panel(', '\nfunction peerRows(') +
  grab('function summarizeTopology(', '\nfunction render(k){') +
  '\nglobalThis.summarizeTopology=summarizeTopology;globalThis.topologyPanel=topologyPanel;',
  sandbox
);

test('summarizeTopology counts real centres/nodes/links', () => {
  const s = sandbox.summarizeTopology({
    sequence: 7, founder_awe_id: 'f'.repeat(64),
    topology: {
      centres: {
        'dc-b': { nodes: { n1: { alive: true }, n2: { alive: false } }, links: ['dc-a'] },
        'dc-a': { nodes: { n3: { alive: true } }, links: ['dc-b'] }
      },
      data_groups: { g1: {} }, centre_groups: {}
    }
  });
  assert.deepEqual(
    { c: s.centres, n: s.nodes, a: s.alive, o: s.offline, l: s.links, g: s.groups, seq: s.sequence },
    { c: 2, n: 3, a: 2, o: 1, l: 2, g: 1, seq: 7 });
  assert.equal(s.rows[0].id, 'dc-a');
});

test('unavailable and empty topology are honest, never drawn', () => {
  assert.equal(sandbox.summarizeTopology(null), null);
  assert.equal(sandbox.summarizeTopology({}), null);
  sandbox.live.topology = null;
  assert.match(sandbox.topologyPanel(), /Topology unavailable/);
  sandbox.live.topology = { sequence: 0, topology: { centres: {}, data_groups: {}, centre_groups: {} } };
  assert.match(sandbox.topologyPanel(), /no data centres yet/);
});

test('panel escapes centre ids and shows admitted membership', () => {
  sandbox.live.topology = { sequence: 1, topology: {
    centres: { '<script>': { nodes: { n: { alive: true } }, links: [] } },
    data_groups: {}, centre_groups: {} } };
  const html = sandbox.topologyPanel();
  assert.ok(!html.includes('<script>'));
  assert.match(html, /1 node\(s\), 1 alive/);
  assert.match(html, /GET \/api\/network\/topology/);
});
