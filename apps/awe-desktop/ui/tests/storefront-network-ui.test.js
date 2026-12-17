const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'storefront.js'), 'utf8');

// Extract the shipped esc/coins helpers and the pure network renderer so
// the tests exercise the real code, not a copy of it.
const escStart = source.indexOf('const esc=');
const coinsEnd = source.indexOf('\n', source.indexOf('const coins='));
assert.ok(escStart >= 0 && coinsEnd > escStart, 'esc/coins helpers must exist');
const fnStart = source.indexOf('function renderNetworkHtml(');
const fnEnd = source.indexOf('\nasync function loadNetwork(', fnStart);
assert.ok(fnStart >= 0 && fnEnd > fnStart, 'network renderer must exist');

const sandbox = {
  Date,
  // Catalog stub: echo the key plus interpolated args so tests can see
  // exactly which strings/values the renderer chose.
  T: (key, args) => (args ? `${key}(${Object.values(args).join('|')})` : key)
};
vm.runInNewContext(
  source.slice(escStart, coinsEnd) + '\n' + source.slice(fnStart, fnEnd) +
    '\nglobalThis.renderNetworkHtml = renderNetworkHtml;',
  sandbox
);
const render = sandbox.renderNetworkHtml;

// Shape mirrors GET /api/storefront/network in
// apps/awe-node/src/economy_api.rs (network_catalog).
const sample = {
  status: 'ok',
  count: 1,
  notice: 'listings are announced by their seller nodes; not an order route',
  listings: [{
    id: 7,
    seller: 'ab'.repeat(32),
    seller_node_address: '127.0.0.1:46202',
    title: 'AWE <Theme> Pack',
    description: 'Dark & light themes',
    kind: 'digital',
    category: 'themes',
    price: { atoms: 250, coins: 0.00025 },
    stock: null,
    listed_at_unix: 1000,
    last_seen_unix: 1700000000
  }]
};

test('network tab is wired to the real storefront network endpoint', () => {
  assert.match(source, /data-tab=\\"network\\"/);
  assert.match(source, /id=\\"mkt-network\\"/);
  assert.match(source, /get\("\/api\/storefront\/network"/);
  assert.match(source, /netBrowse\.q/);
  assert.match(source, /netBrowse\.kind/);
  assert.match(source, /netBrowse\.category/);
  // Tab click reloads from the node instead of showing stale listings.
  assert.match(source, /b\.dataset\.tab==="network"\)b\.addEventListener\("click",loadNetwork\)/);
  // Honest discovery-only notice is part of the rendered panel.
  assert.match(source, /T\("mkt_network_notice"\)/);
});

test('renderer shows the announced listing fields, escaped', () => {
  const html = render(sample);
  assert.match(html, /mkt_network_count\(1\)/);
  assert.match(html, /AWE &lt;Theme&gt; Pack/);
  assert.match(html, /Dark &amp; light themes/);
  assert.match(html, /kind_digital/);
  assert.match(html, /themes/);
  assert.match(html, /ONECOIN/);
  assert.match(html, /mkt_unlimited/);
  assert.match(html, /mkt_seller ababababab…/);
  assert.match(html, /mkt_seller_node\(127\.0\.0\.1:46202\)/);
  assert.match(html, /mkt_last_seen\(/);
  // Discovery only: no buy/order control for a remote listing.
  assert.doesNotMatch(html, /mkt-buy|mkt_buy|button/);
});

test('empty network catalog is shown as empty, not hidden or faked', () => {
  const html = render({ status: 'ok', count: 0, listings: [] });
  assert.match(html, /mkt_network_count\(0\)/);
  assert.match(html, /mkt_empty_network/);
  assert.doesNotMatch(html, /product-card/);
});

test('shapeless payload renders the unavailable state, never invented listings', () => {
  for (const bad of [null, undefined, 'nope', {}, { listings: 'x' }]) {
    const html = render(bad);
    assert.match(html, /mkt_network_unavailable/);
    assert.doesNotMatch(html, /product-card/);
  }
  // The fetch failure path clears the box to the same honest state.
  assert.match(source, /catch\(e\)\{box\.innerHTML="<div class=\\"empty\\">"\s*\+T\("mkt_network_unavailable"/);
});
